# Builds a single-folder Windows app with PyInstaller. NOT yet run on Windows by the author - test before relying on it.
# Usage (PowerShell, from the repository root):  .\packaging\build_windows.ps1
$ErrorActionPreference = "Stop"
pip install pyinstaller psutil pystray pillow
pyinstaller --noconfirm --name Defendra --windowed --collect-submodules defendra main.py
Write-Host "Built dist\Defendra\Defendra.exe"
Write-Host "Sign the executable with your own code-signing certificate before distributing it:"
Write-Host "  signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256 /a dist\Defendra\Defendra.exe"
