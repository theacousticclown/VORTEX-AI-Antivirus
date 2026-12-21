$ErrorActionPreference = "Stop"
$TaskName = "VORTEX User File Protection"
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Write-Output "VORTEX startup protection task removed."
