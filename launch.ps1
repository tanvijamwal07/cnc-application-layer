# NetLayer Lab - one-click launcher for Windows PowerShell
#   .\launch.ps1            start the desktop GUI
#   .\launch.ps1 -Tests     run the regression tests instead
param([switch]$Tests)
Set-Location $PSScriptRoot
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment..."
    python -m venv .venv
    & .\.venv\Scripts\python.exe -m pip install --quiet -r requirements.txt
}
if ($Tests) { & .\.venv\Scripts\python.exe -m unittest discover -s tests -v }
else        { & .\.venv\Scripts\python.exe netlayer_gui.py }
