<#
  Registers (or re-registers) ONE per-user Scheduled Task "nir-sync" that runs nir-sync.ps1:
    - at logon of the current user,
    - when a network connects (NetworkProfile event 10000),
    - every 2 hours while logged on.
  Runs only as the current user, without admin rights, hidden window.
  Re-running this script replaces the task, so there are never duplicates.
  NOT TESTED ON WINDOWS.
#>
$ErrorActionPreference = 'Stop'
$taskName = 'nir-sync'
$script = (Resolve-Path (Join-Path $PSScriptRoot 'nir-sync.ps1')).Path
$user = "$env:USERDOMAIN\$env:USERNAME"

$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`" -Quiet"

$logon = New-ScheduledTaskTrigger -AtLogOn -User $user
$repeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) `
    -RepetitionInterval (New-TimeSpan -Hours 2) -RepetitionDuration (New-TimeSpan -Days 3650)

# Event trigger: network connected (Microsoft-Windows-NetworkProfile/Operational, ID 10000).
$cimClass = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace Root/Microsoft/Windows/TaskScheduler
$netTrigger = New-CimInstance -CimClass $cimClass -ClientOnly
$netTrigger.Enabled = $true
$netTrigger.Delay = 'PT1M'
$netTrigger.Subscription = @'
<QueryList><Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"><Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[(EventID=10000)]]</Select></Query></QueryList>
'@

$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited

if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
}
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger @($logon, $netTrigger, $repeat) `
    -Settings $settings -Principal $principal -Description 'Fast-forward-only sync of the nir project from GitHub (see docs/archive/SYNC_README.md)' | Out-Null

Write-Host "Scheduled Task '$taskName' installed for $user."
Write-Host "Disable: run scripts\windows\uninstall-sync-task.ps1, or Task Scheduler > nir-sync > Disable."
