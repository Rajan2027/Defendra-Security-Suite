"""User-defined detection rules (JSON files in ~/.defendra/rules/).

Sigma-*inspired*, not Sigma-compatible: real Sigma needs YAML and a large specification. These rules use the same ideas
(field + modifier + value lists, all/any/not logic) in plain JSON so Defendra stays dependency-free.

    [{"title": "Certutil downloading a file", "severity": "HIGH", "technique": "T1105", "tactic": "Command and Control",
      "all": [{"field": "name", "op": "equals", "value": "certutil.exe"},
              {"field": "command_line", "op": "contains", "value": ["-urlcache", "-split"]}]}]

fields: command_line, image, name, parent_image, parent_name, user
ops:    contains, startswith, endswith, equals, regex     (case-insensitive; a list of values means "any of")
logic:  "all" (every condition), "any" (at least one), "not" (none may match); at least one of all/any is required.

A rule with severity HIGH or CRITICAL triggers the response engine in auto mode exactly like a built-in rule, including
all its guard-rails. Bad rules are skipped and reported on the dashboard, never silently ignored.
"""
import json
import re
from pathlib import Path

from . import attack

FIELDS = ("command_line", "image", "name", "parent_image", "parent_name", "user")
OPS = ("contains", "startswith", "endswith", "equals", "regex")
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
MAX_FILE, MAX_RULES, MAX_PATTERN, MAX_VALUES, MAX_INPUT = 256_000, 500, 300, 50, 4000
MAX_REGEX_INPUT = 2000          # regexes see at most this many characters
MAX_UNBOUNDED = 2               # at most this many +, * or {n,} per pattern: matching time stays polynomial and small
_QUANTIFIED_GROUP = re.compile(r"\)\s*[+*{]")
_BACKREF = re.compile(r"\\[1-9]|\(\?P=|\(\?\(")
_UNBOUNDED = re.compile(r"(?<!\\)(?:[+*]|\{\d+,\})")
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


class RuleError(ValueError):
    pass


def _condition(c):
    if not isinstance(c, dict):
        raise RuleError("condition must be an object")
    field, op, value = c.get("field"), c.get("op"), c.get("value")
    if field not in FIELDS:
        raise RuleError(f"unknown field {field!r}")
    if op not in OPS:
        raise RuleError(f"unknown op {op!r}")
    values = value if isinstance(value, list) else [value]
    if not values or len(values) > MAX_VALUES or not all(isinstance(v, str) and v for v in values):
        raise RuleError("value must be a non-empty string or a list of up to %d non-empty strings" % MAX_VALUES)
    if any(len(v) > MAX_PATTERN for v in values):
        raise RuleError(f"value longer than {MAX_PATTERN} characters")
    if op == "regex":
        compiled = []
        for v in values:
            if _QUANTIFIED_GROUP.search(v):
                raise RuleError("regex repeats a group with + * or {n,}; use a character class like [ab]+ instead")
            if _BACKREF.search(v):
                raise RuleError("regex backreferences and conditionals are not allowed")
            if len(_UNBOUNDED.findall(v)) > MAX_UNBOUNDED:
                raise RuleError(f"regex has more than {MAX_UNBOUNDED} open-ended repeats (+, *, {{n,}}); simplify it")
            try:
                compiled.append(re.compile(v, re.I))
            except re.error as e:
                raise RuleError(f"invalid regex: {e}") from None
        return field, op, compiled
    return field, op, [v.lower() for v in values]


def _test(op, needle, hay):
    if op == "regex":
        return needle.search(hay) is not None
    return {"contains": needle in hay, "startswith": hay.startswith(needle), "endswith": hay.endswith(needle),
            "equals": hay == needle}[op]


def _holds(cond, fields):
    field, op, needles = cond
    hay = fields.get(field) or ""
    hay = hay if op == "regex" else hay.lower()
    return any(_test(op, n, hay[:MAX_REGEX_INPUT] if op == "regex" else hay) for n in needles)


class Rule:
    def __init__(self, raw):
        if not isinstance(raw, dict):
            raise RuleError("rule must be an object")
        self.title = str(raw.get("title") or "").strip()
        if not self.title or len(self.title) > 200:
            raise RuleError("title is required (max 200 characters)")
        self.severity = str(raw.get("severity", "")).upper()
        if self.severity not in SEVERITIES:
            raise RuleError(f"severity must be one of {', '.join(SEVERITIES)}")
        for key in ("all", "any", "not"):
            if not isinstance(raw.get(key, []), list):
                raise RuleError(f"'{key}' must be a list")
        self.all = [_condition(c) for c in raw.get("all", [])]
        self.any = [_condition(c) for c in raw.get("any", [])]
        self.none = [_condition(c) for c in raw.get("not", [])]
        if not (self.all or self.any):
            raise RuleError("needs a non-empty 'all' or 'any'")
        self.technique = raw.get("technique")
        if self.technique is not None and not _TECHNIQUE.match(str(self.technique)):
            raise RuleError("technique must look like T1059 or T1059.001")
        self.tactic = raw.get("tactic") or (attack.tactic_of(self.technique) if self.technique else None)

    def matches(self, fields):
        return (all(_holds(c, fields) for c in self.all)
                and (not self.any or any(_holds(c, fields) for c in self.any))
                and not any(_holds(c, fields) for c in self.none))


class RuleSet:
    def __init__(self, rules=None, problems=None):
        self.rules, self.problems = rules or [], problems or []

    @classmethod
    def load(cls, directory):
        rules, problems = [], []
        d = Path(directory)
        if not d.is_dir():
            return cls()
        for f in sorted(d.glob("*.json")):
            try:
                if f.stat().st_size > MAX_FILE:
                    raise RuleError("file larger than %d KB" % (MAX_FILE // 1000))
                data = json.loads(f.read_text(encoding="utf-8"))
                if not isinstance(data, list):
                    raise RuleError("top level must be a list of rules")
            except (OSError, ValueError, RecursionError) as e:
                problems.append(f"{f.name}: {type(e).__name__}")
                continue
            for i, raw in enumerate(data, 1):
                if len(rules) >= MAX_RULES:
                    problems.append(f"{f.name}: more than {MAX_RULES} rules; the rest were ignored")
                    break
                try:
                    r = Rule(raw)
                except RuleError as e:
                    problems.append(f"{f.name} rule {i}: {e}")
                    continue
                except Exception as e:                                  # wrong JSON types etc.: skip the rule, never crash start-up
                    problems.append(f"{f.name} rule {i}: invalid ({type(e).__name__})")
                    continue
                if r.technique and r.tactic:
                    attack.register(r.title, r.technique, r.title, r.tactic)
                rules.append(r)
        return cls(rules, problems)

    def match(self, fields):
        fields = {k: (v[:MAX_INPUT] if isinstance(v, str) else v) for k, v in fields.items()}
        return [r for r in self.rules if r.matches(fields)]

    @property
    def note(self):
        if not self.problems:
            return None
        return f"{len(self.problems)} custom rule problem(s); first: {self.problems[0]}"
