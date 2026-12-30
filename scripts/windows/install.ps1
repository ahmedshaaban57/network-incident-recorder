<#
  Installs nir for the current user, inside this project folder. No admin rights needed.
    1. Finds Python 3.10+ (the "py" launcher or "python").
    2. Creates .venv\ in the project folder and installs nir into it in editable mode, so a
       git sync (SYNC_NOW.bat / the Scheduled Task) updates the installed code too.
    3. Finds TShark (Wireshark). If it is not on PATH but in the usual Wireshark folder, it saves
       NIR_TSHARK for your user (setx), so pcap import works in new windows.
    4. Checks that the "nir" command runs. With -RunTests it also runs the test suite.
  Safe to run again: it reuses .venv and only re-installs nir.
  Usage: INSTALL.bat   (or: powershell -ExecutionPolicy Bypass -File scripts\windows\install.ps1 -RunTests)
#>
param([switch]$RunTests, [switch]$NoTShark)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $root
$env:PYTHONUTF8 = '1'
# Native programs (python, pip) report through exit codes; Windows PowerShell 5.1 would turn
# their stderr output into terminating errors under 'Stop'.
$ErrorActionPreference = 'Continue'

function Say($msg, $color = 'Gray') { Write-Host $msg -ForegroundColor $color }

# 1. Python
$py = $null
$candidates = @(
    @{ Exe = 'py'; Pre = @('-3') },
    @{ Exe = 'python'; Pre = @() }
)
foreach ($c in $candidates) {
    if (-not (Get-Command $c.Exe -ErrorAction SilentlyContinue)) { continue }
    # No double quotes inside the -c code: Windows PowerShell 5.1 drops them when calling programs.
    $pyArgs = $c.Pre + @('-c', 'import sys; print(sys.version_info[0] * 100 + sys.version_info[1])')
    $out = (& $c.Exe @pyArgs 2>$null) -join ''
    if ($LASTEXITCODE -eq 0 -and $out -match '^\d+$' -and [int]$out -ge 310) {
        $ver = '{0}.{1}' -f [math]::Floor([int]$out / 100), ([int]$out % 100)
        $py = $c
        break
    }
}
if (-not $py) {
    Say 'Python 3.10 or newer was not found. Install it from https://www.python.org/downloads/ and double-click this file again.' Red
    Say 'If the installer shows the box "Add python.exe to PATH", tick it.' Red
    exit 1
}
Say "Python $ver found ($($py.Exe) $($py.Pre -join ' '))." Green

# 2. Virtual environment + editable install
$venvPy = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPy)) {
    Say 'Creating .venv ...'
    $venvArgs = $py.Pre + @('-m', 'venv', '.venv')
    & $py.Exe @venvArgs
    if ($LASTEXITCODE -ne 0) { Say 'Could not create .venv.' Red; exit 1 }
}
Say 'Installing nir into .venv (needs internet the first time, for setuptools) ...'
& $venvPy -m pip install --disable-pip-version-check --quiet -e $root
if ($LASTEXITCODE -ne 0) { Say 'pip install failed (see the messages above).' Red; exit 1 }

# 3. TShark
if (-not $NoTShark) {
    $ts = Get-Command tshark -ErrorAction SilentlyContinue
    if ($ts) {
        Say "TShark on PATH: $($ts.Source)" Green
    } else {
        $guess = Join-Path $env:ProgramFiles 'Wireshark\tshark.exe'
        if (Test-Path $guess) {
            [Environment]::SetEnvironmentVariable('NIR_TSHARK', $guess, 'User')
            $env:NIR_TSHARK = $guess
            Say "TShark found at $guess; saved NIR_TSHARK for your user (new windows will see it)." Green
        } else {
            Say 'TShark not found. pcap files need Wireshark (https://www.wireshark.org/download.html); everything else works without it.' Yellow
        }
    }
}

# 4. Check
$nir = Join-Path $root '.venv\Scripts\nir.exe'
& $nir --help > $null
if ($LASTEXITCODE -ne 0) { Say 'The nir command did not start.' Red; exit 1 }
Say 'nir is installed. Use NIR.bat (for example: NIR.bat add capture.pcapng --branch cairo-office --service web) or START_NIR.bat for the viewer.' Green
if ($RunTests) {
    & $venvPy -m unittest discover -s tests
    exit $LASTEXITCODE
}
exit 0
