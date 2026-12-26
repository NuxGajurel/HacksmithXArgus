# Packs the Python engine into desktop/engine/argus-engine. Usage: engine.ps1 [output folder]
param([string]$Out = $PSScriptRoot)
$src = Split-Path $PSScriptRoot
py -m PyInstaller --noconfirm --clean --onedir --console --name argus-engine --distpath "$Out\engine" --workpath "$Out\build" --specpath "$Out\build" --add-data "$src\dashboard.html;." --add-data "$src\stage.js;." --add-data "$src\vendor;vendor" --add-data "$src\rules;rules" --exclude-module pytest --exclude-module fastmcp --exclude-module tkinter "$src\argus.py"
exit $LASTEXITCODE
