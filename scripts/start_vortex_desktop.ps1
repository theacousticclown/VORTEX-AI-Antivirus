$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$Python = (Get-Command python).Source
Set-Location $ProjectRoot
& $Python desktop_app.py
