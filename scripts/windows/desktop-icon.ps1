<#
  Puts a "Stallmark" icon on the desktop that starts START_NIR.bat in this folder.
  Safe to run again: it replaces its own icon and touches nothing else. No admin rights.
  -Folder  put the icon in another folder (used by the tests).
  -Remove  take the icon away again.
#>
param([string]$Folder, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
# Asked from Windows, not guessed: OneDrive often moves the desktop to another folder.
if (-not $Folder) { $Folder = [Environment]::GetFolderPath('Desktop') }
if (-not $Folder -or -not (Test-Path -LiteralPath $Folder)) {
    Write-Host 'Windows did not say where your desktop is, so no icon was made.' -ForegroundColor Red
    exit 1
}
$link = Join-Path $Folder 'Stallmark.lnk'
if ($Remove) {
    if (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link }
    Write-Host "Removed: $link"
    exit 0
}
$start = Join-Path $root 'START_NIR.bat'
$icon = Join-Path $root 'nir\static\stallmark.ico'
foreach ($needed in $start, $icon) {
    if (-not (Test-Path -LiteralPath $needed)) {
        Write-Host "Missing file: $needed. Run SYNC_NOW.bat, then try again." -ForegroundColor Red
        exit 1
    }
}
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($link)
$shortcut.TargetPath = $start
$shortcut.WorkingDirectory = $root
$shortcut.IconLocation = "$icon,0"
$shortcut.Description = 'Stallmark: find where the delay started'
$shortcut.Save()

# Read it back: say it is there only when it really points at this folder.
$check = $shell.CreateShortcut($link)
if ($check.TargetPath -ne $start) {
    Write-Host "The icon was not saved correctly: $link" -ForegroundColor Red
    exit 1
}
Write-Host "Done. The Stallmark icon is on your desktop: $link" -ForegroundColor Green
exit 0
