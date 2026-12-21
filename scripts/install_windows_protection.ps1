$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$Python = (Get-Command python).Source
$WatchPath = Join-Path $env:USERPROFILE "Downloads"
$TaskName = "VORTEX User File Protection"
$Action = New-ScheduledTaskAction -Execute $Python -Argument ('-m vortex.agent --watch "' + $WatchPath + '"') -WorkingDirectory $ProjectRoot
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Description "Runs VORTEX directory monitoring for the current user at logon." -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Output "VORTEX protection task installed for $WatchPath"
