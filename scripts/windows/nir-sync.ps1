<#
.SYNOPSIS
  Safe, fast-forward-only sync of the local nir project from the private GitHub repo.

.DESCRIPTION
  - Checks internet connectivity (github.com:443).
  - Checks that the folder is the nir repository and that 'origin' points at the expected repo.
  - Fetches origin.
  - Never resets, never force-pushes, never discards or overwrites local changes,
    never runs any downloaded project code.
  - If the working tree has local changes, or local and remote have diverged, it only reports.
  - Otherwise it fast-forwards the local branch with `git merge --ff-only`.
  - Logs to .nir-sync\sync.log, writes .nir-sync\last-success.txt and .nir-sync\status.txt.
  - A lock file prevents two runs at once. It holds the process id of the running sync, so a lock
    left behind by a closed window or a crash is recognised and removed at the next start.

  Run on Windows 11 with PowerShell 5.1 on 2026-12-13. The lock handling was rewritten on
  2026-12-22 and is covered by tests/test_sync_script.py (PowerShell 7 on Linux so far).

.PARAMETER RepoPath   Project folder (default: the repo containing this script).
.PARAMETER Branch     Remote branch to follow (default: cloud-dev).
.PARAMETER Quiet      No console output (for the Scheduled Task).
#>
[CmdletBinding()]
param(
    [string]$RepoPath,
    [string]$Branch = 'cloud-dev',
    [string]$ExpectedRemote = 'github.com[:/]ahmedshaaban57/network-incident-recorder(\.git)?$',
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'
# Not a param() default: $PSScriptRoot is still empty there in Windows PowerShell 5.1 with -File.
if (-not $RepoPath) { $RepoPath = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path }
$stateDir = Join-Path $RepoPath '.nir-sync'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$logFile  = Join-Path $stateDir 'sync.log'
$lockFile = Join-Path $stateDir 'sync.lock'
$statusFile = Join-Path $stateDir 'status.txt'
$okFile   = Join-Path $stateDir 'last-success.txt'

function Log([string]$msg) {
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Add-Content -Path $logFile -Value $line -Encoding UTF8
    if (-not $Quiet) { Write-Host $line }
}
function Finish([string]$status, [int]$code) {
    Set-Content -Path $statusFile -Value ('{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $status) -Encoding UTF8
    Log "RESULT: $status"
    Remove-Item -Path $lockFile -ErrorAction SilentlyContinue
    exit $code
}
function Invoke-Git([string[]]$gitArgs) {
    # Windows PowerShell 5.1 turns native stderr into error records; with 'Stop' git's progress
    # output on stderr would abort the script, so relax it inside this function only.
    $ErrorActionPreference = 'Continue'
    $out = & git -C $RepoPath @gitArgs 2>&1 | ForEach-Object { "$_" }
    return @{ Code = $LASTEXITCODE; Out = ($out | Out-String).Trim() }
}

# Keep the log small (last ~2000 lines).
if ((Test-Path $logFile) -and ((Get-Item $logFile).Length -gt 512KB)) {
    Get-Content $logFile -Tail 2000 | Set-Content "$logFile.tmp" -Encoding UTF8
    Move-Item "$logFile.tmp" $logFile -Force
}

# 1. Single instance. The lock holds the id of the sync that made it. It is left over when that
#    process is gone, when the id now belongs to a process started after the lock was written
#    (Windows reuses ids), or when it is older than 30 minutes.
function Get-LockOwner {
    $lock = Get-Item $lockFile -ErrorAction SilentlyContinue
    if (-not $lock) { return $null }
    if (((Get-Date) - $lock.LastWriteTime).TotalMinutes -ge 30) { return $null }
    $id = 0
    $text = "$(Get-Content $lockFile -TotalCount 1 -ErrorAction SilentlyContinue)".Trim()
    if (-not [int]::TryParse($text, [ref]$id)) {
        # Empty for a moment while another sync is writing it; otherwise damaged.
        if (((Get-Date) - $lock.LastWriteTime).TotalSeconds -lt 10) { return 'unknown' }
        return $null
    }
    $p = Get-Process -Id $id -ErrorAction SilentlyContinue
    if (-not $p) { return $null }
    try { if ($p.StartTime -gt $lock.LastWriteTime) { return $null } } catch { }
    return "$id"
}
if (Test-Path $lockFile) {
    $owner = Get-LockOwner
    if ($owner) {
        Log "BUSY: another sync is running right now (process $owner). Nothing changed."
        if (-not $Quiet) {
            Write-Host 'Wait one minute, then double-click SYNC_NOW.bat again.'
            Write-Host 'If you still see this after 30 minutes, restart the computer and try again.'
        }
        exit 10
    }
    Log 'Removed the lock of an earlier sync that was closed before it finished.'
    Remove-Item -Path $lockFile -Force -ErrorAction SilentlyContinue
}
try { New-Item -ItemType File -Path $lockFile -Value "$PID" | Out-Null }
catch { Log 'BUSY: another sync started at the same moment. Nothing changed.'; exit 10 }

# An unexpected error must not leave the lock behind.
trap { Finish "ERROR: unexpected problem: $($_.Exception.Message) Nothing was overwritten." 1 }

# The background task has no window, so a GitHub sign-in prompt would wait there unseen and block
# every later sync. Fail instead; SYNC_NOW.bat still shows the sign-in.
if ($Quiet) { $env:GIT_TERMINAL_PROMPT = '0'; $env:GCM_INTERACTIVE = 'never' }

Log "Sync start. Repo: $RepoPath  Branch: $Branch"

# 2. git available?
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Finish 'ERROR: git is not installed or not on PATH.' 2 }

# 3. Connectivity.
$online = $false
try { $online = (Test-NetConnection -ComputerName 'github.com' -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue) } catch { $online = $false }
if (-not $online) { Finish 'OFFLINE: github.com:443 not reachable. Nothing changed.' 3 }

# 4. Correct repository?
$top = Invoke-Git @('rev-parse', '--show-toplevel')
if ($top.Code -ne 0) { Finish "ERROR: $RepoPath is not a git repository." 4 }
$url = Invoke-Git @('remote', 'get-url', 'origin')
if ($url.Code -ne 0 -or $url.Out -notmatch $ExpectedRemote) { Finish "ERROR: origin is '$($url.Out)', expected the private nir repo. Nothing changed." 4 }
if (-not (Test-Path (Join-Path $RepoPath 'nir\__init__.py'))) { Finish 'ERROR: folder does not look like the nir project. Nothing changed.' 4 }

# 5. Fetch (read-only on the working tree).
$f = Invoke-Git @('fetch', '--prune', 'origin')
if ($f.Code -ne 0) { Finish "ERROR: git fetch failed: $($f.Out)" 5 }
$remoteRef = "origin/$Branch"
$rr = Invoke-Git @('rev-parse', '--verify', '--quiet', $remoteRef)
if ($rr.Code -ne 0) { Finish "ERROR: remote branch $remoteRef does not exist." 5 }

# 6. Which local branch are we on?
$cur = (Invoke-Git @('rev-parse', '--abbrev-ref', 'HEAD')).Out
if ($cur -ne $Branch) {
    Finish "SKIPPED: local branch is '$cur', not '$Branch'. Switch with: git switch $Branch (only when your work is committed). Nothing changed." 6
}

# 7. Local changes? Never touch them.
$dirty = (Invoke-Git @('status', '--porcelain', '--untracked-files=no')).Out
if ($dirty) {
    Log "Local uncommitted changes:`n$dirty"
    Finish 'SKIPPED: you have uncommitted local changes. Commit or stash them, then run SYNC_NOW.bat. Nothing changed.' 7
}

# 8. Relationship between HEAD and remote.
$counts = (Invoke-Git @('rev-list', '--left-right', '--count', "HEAD...$remoteRef")).Out -split '\s+'
$ahead = [int]$counts[0]; $behind = [int]$counts[1]
if ($behind -eq 0 -and $ahead -eq 0) {
    Set-Content -Path $okFile -Value (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') -Encoding UTF8
    Finish "UP TO DATE at $((Invoke-Git @('rev-parse','--short','HEAD')).Out)." 0
}
if ($behind -eq 0) { Finish "LOCAL AHEAD by $ahead commit(s); nothing to download. Push them yourself when ready." 0 }
if ($ahead -gt 0) {
    Finish "DIVERGED: local has $ahead commit(s), cloud has $behind. Not merging automatically. See docs/archive/SYNC_README.md, 'If a sync reports a problem'. Nothing changed." 8
}

# 9. Clean fast-forward only.
$m = Invoke-Git @('merge', '--ff-only', $remoteRef)
if ($m.Code -ne 0) { Finish "ERROR: fast-forward refused, nothing overwritten: $($m.Out)" 9 }
$head = (Invoke-Git @('rev-parse', '--short', 'HEAD')).Out
Set-Content -Path $okFile -Value ('{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $head) -Encoding UTF8
Finish "UPDATED: fast-forwarded $behind commit(s) to $head. No project code was run." 0
