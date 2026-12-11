# OPTIONAL: build a single-folder Windows executable with PyInstaller.
# Not required for the submission - running from source is the supported path.
# The packaged build has not been validated on every machine; test it locally.
Set-Location $PSScriptRoot
& .\.venv\Scripts\python.exe -m pip install --quiet pyinstaller
& .\.venv\Scripts\python.exe -m PyInstaller --noconfirm --windowed --name NetLayerLab `
    --collect-all customtkinter --add-data "www;www" --add-data "ftproot;ftproot" netlayer_gui.py
Write-Host "Output: dist\NetLayerLab\NetLayerLab.exe"
