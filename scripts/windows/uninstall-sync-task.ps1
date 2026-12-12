# Removes the per-user "nir-sync" Scheduled Task. Leaves the project and its logs untouched.
# NOT TESTED ON WINDOWS.
$taskName = 'nir-sync'
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Write-Host "Removed Scheduled Task '$taskName'. Manual sync still works: SYNC_NOW.bat"
} else {
    Write-Host "No Scheduled Task named '$taskName' was found."
}
