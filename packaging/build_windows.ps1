# Сборка одиночного ProverCheck.exe на Windows (PowerShell).
# Запуск из корня репозитория:  powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1
#
# Что делает:
#   1. ставит PyInstaller в текущее окружение Python;
#   2. собирает gui_app.py в dist\ProverCheck.exe (оконный режим);
#   3. прикладывает signatures.json рядом с exe (программа ищет его и там);
#   4. пакует всё в dist-release\ProverCheck-vX.Y.Z-win64.zip + SHA-256.
# Подписанного сертификата у самодельной сборки нет: SmartScreen может
# показать предупреждение — это ожидаемо, сверяйтесь с SHA-256 из релиза.

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

python -m pip install --upgrade pyinstaller psutil
python -m PyInstaller --onefile --windowed --name ProverCheck `
  --add-data "signatures;signatures" `
  --collect-submodules prover_check `
  gui_app.py

New-Item -ItemType Directory -Force dist-release | Out-Null
Copy-Item -Force signatures\signatures.json dist\signatures.json

$version = (Select-String -Path prover_check\__init__.py -Pattern '__version__\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$zip = "dist-release\ProverCheck-v$version-win64.zip"
Compress-Archive -Path dist\ProverCheck.exe, dist\signatures.json, README.md, PLAN.md -DestinationPath $zip -Force

$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
"$hash  $(Split-Path $zip -Leaf)" | Set-Content -Encoding ascii "$zip.sha256"

Write-Host "Готово: $zip"
Write-Host "SHA256: $hash"
