<#
  The first start of Stallmark from its zip, as a stranger would do it. Only for a throw-away Windows
  computer (GitHub's): it takes Python away, then installs Python and Wireshark from their own sites.
    -Zip     address of the zip     -Python  manager (python.org's main button) or installer (the classic .exe)
  Prints PASS or FAIL for each step and saves pictures of the screen in -Shots.
#>
param([Parameter(Mandatory)][string]$Zip, [ValidateSet('manager', 'installer')][string]$Python = 'manager',
      [string]$Shots = "$PWD\shots", [string]$PythonVersion = '3.15.3', [string]$ManagerVersion = '26.5')
if (-not $env:GITHUB_ACTIONS) { throw 'This script removes Python. It runs only on a throw-away GitHub computer.' }
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:bad = 0
$arm = $env:PROCESSOR_ARCHITECTURE -eq 'ARM64'
$me = $PSScriptRoot
New-Item -ItemType Directory -Force $Shots | Out-Null
Add-Type -AssemblyName System.Windows.Forms, System.Drawing

function Check($name, $ok, $seen = '') {
    if (-not $ok) { $script:bad++ }
    Write-Host ("{0} {1}{2}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $name, $(if ($seen) { " | $seen" }))
}
function Note($text) { Write-Host "NOTE $text" }
function Shot($name) {
    try {
        $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
        $bmp = New-Object Drawing.Bitmap $b.Width, $b.Height
        [Drawing.Graphics]::FromImage($bmp).CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
        $bmp.Save("$Shots\$name.png"); $bmp.Dispose()
    } catch { Note "no picture $name : $_" }
}
function Windows() { Get-Process | Where-Object MainWindowTitle | ForEach-Object { "$($_.ProcessName): $($_.MainWindowTitle)" } }
function Fresh-Path { $env:PATH = [Environment]::GetEnvironmentVariable('PATH', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('PATH', 'User') }
function Stop-Stallmark {
    Get-Process nir -ErrorAction SilentlyContinue | ForEach-Object { taskkill /T /F /PID $_.Id 2>$null | Out-Null }
    Get-CimInstance Win32_Process -Filter "Name='cmd.exe'" | Where-Object { $_.CommandLine -match 'START_NIR' } |
        ForEach-Object { taskkill /T /F /PID $_.ProcessId 2>$null | Out-Null }
    Start-Sleep 2
}
# A real double-click: Explorer opens the file in its own window. Then wait for the page.
function Double-Click($file, $name, $seconds = 240) {
    $t = [Diagnostics.Stopwatch]::StartNew()
    Start-Process explorer.exe "`"$file`""
    Start-Sleep 5
    Shot "$name-1"
    Windows | ForEach-Object { Note "window: $_" }
    $shell = New-Object -ComObject WScript.Shell
    if ($shell.AppActivate('Open File - Security Warning')) {
        Note 'Windows asked "Open File - Security Warning"; pressing Run'
        Start-Sleep 1; $shell.SendKeys('%r')
    }
    while ($t.Elapsed.TotalSeconds -lt $seconds) {
        try { $r = Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8765/ -TimeoutSec 5
              Note ("page after {0:n0} s" -f $t.Elapsed.TotalSeconds); Start-Sleep 5; Shot "$name-2"; return $r.StatusCode -eq 200 } catch { Start-Sleep 2 }
    }
    Shot "$name-2"; Windows | ForEach-Object { Note "window: $_" }
    return $false
}
# The same file with its words kept in a text file, for what a picture cannot prove.
function Run-Text($file, $seconds = 240) {
    $out = "$env:TEMP\out-$(Get-Random).txt"
    $env:NIR_NO_PAUSE = '1'
    $p = Start-Process cmd.exe -ArgumentList '/c', "`"`"$file`" > `"$out`" 2>&1`"" -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit($seconds * 1000)) { taskkill /T /F /PID $p.Id 2>$null | Out-Null; Note "stopped after $seconds s" }
    Remove-Item Env:NIR_NO_PAUSE
    [pscustomobject]@{ Code = $p.ExitCode; Text = (Get-Content -Raw $out) }
}

Write-Host "== This computer"
$os = Get-CimInstance Win32_OperatingSystem
Note "$($os.Caption) $($os.Version), $env:PROCESSOR_ARCHITECTURE, user $env:USERNAME, Explorer running: $([bool](Get-Process explorer -ErrorAction SilentlyContinue))"

Write-Host "== Take Python away"
$env:npm_config_yes = 'true'; $env:PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD = '1'
$tools = "$env:TEMP\pages"; New-Item -ItemType Directory -Force $tools | Out-Null
Copy-Item "$me\pages.js" $tools
$node = (Get-Command node).Source
Push-Location $tools; npm init -y | Out-Null; npm install --silent playwright | Out-Null; Pop-Location
foreach ($scope in 'Machine', 'User') {
    $keep = [Environment]::GetEnvironmentVariable('PATH', $scope) -split ';' | Where-Object { $_ -and -not (Test-Path "$_\python.exe") -and -not (Test-Path "$_\py.exe") -or $_ -match '^C:\\Windows\\?$' }
    [Environment]::SetEnvironmentVariable('PATH', ($keep -join ';'), $scope)
}
Remove-Item -Force C:\Windows\py.exe, C:\Windows\pyw.exe -ErrorAction SilentlyContinue
foreach ($k in 'HKLM:\Software\Python', 'HKCU:\Software\Python', 'HKLM:\Software\WOW6432Node\Python') { Remove-Item -Recurse -Force $k -ErrorAction SilentlyContinue }
$cache = 'C:\hostedtoolcache\windows\Python'
if (Test-Path $cache) { Rename-Item $cache 'Python-away' }
Fresh-Path
foreach ($c in 'python', 'py', 'tshark') { $f = Get-Command $c -ErrorAction SilentlyContinue; Check "no $c here" (-not $f) $f.Source }
Check 'no Wireshark here' (-not (Test-Path "$env:ProgramFiles\Wireshark"))

Write-Host "== Download the zip and Extract All"
$down = "$env:USERPROFILE\Downloads"; New-Item -ItemType Directory -Force $down | Out-Null
$file = "$down\network-incident-recorder.zip"
Invoke-WebRequest -UseBasicParsing $Zip -OutFile $file
Set-Content $file -Stream Zone.Identifier "[ZoneTransfer]`r`nZoneId=3"   # what a browser adds to a download
Note ("zip {0:n1} MB" -f ((Get-Item $file).Length / 1MB))
$to = "$down\network-incident-recorder"; New-Item -ItemType Directory -Force $to | Out-Null
$sh = New-Object -ComObject Shell.Application
$sh.Namespace($to).CopyHere($sh.Namespace($file).Items(), 0x14)
$root = $null
foreach ($i in 1..60) { $root = Get-ChildItem $to -Directory | Select-Object -First 1; if ($root -and (Test-Path "$($root.FullName)\START_NIR.bat")) { break }; Start-Sleep 1 }
$last = -1; while ($true) { $n = (Get-ChildItem $to -Recurse -File).Count; if ($n -eq $last) { break }; $last = $n; Start-Sleep 3 }
$root = $root.FullName; $start = "$root\START_NIR.bat"
Check 'extracted' (Test-Path $start) "$n files in $root"
Note "marked as downloaded: $([bool](Get-Item $start -Stream Zone.Identifier -ErrorAction SilentlyContinue))"

Write-Host "== Start without Python"
$r = Run-Text $start 120
Check 'without Python: stops, and says what to install' ($r.Code -eq 1 -and $r.Text -match 'python\.org/downloads') "exit $($r.Code)"
Write-Host $r.Text

Write-Host "== Install Python ($Python)"
if ($Python -eq 'manager') {
    $f = "$env:TEMP\python-manager.msix"
    Invoke-WebRequest -UseBasicParsing "https://www.python.org/ftp/python/pymanager/python-manager-$ManagerVersion.msix" -OutFile $f
    powershell.exe -NoProfile -Command "Add-AppxPackage '$f'"
    $apps = "$env:LOCALAPPDATA\Microsoft\WindowsApps"
    if (([Environment]::GetEnvironmentVariable('PATH', 'User') -split ';') -notcontains $apps) {
        Note 'WindowsApps was not on PATH here (it is on a normal Windows); added'
        [Environment]::SetEnvironmentVariable('PATH', [Environment]::GetEnvironmentVariable('PATH', 'User') + ";$apps", 'User')
    }
} else {
    $f = "$env:TEMP\python-setup.exe"
    Invoke-WebRequest -UseBasicParsing "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-$(if ($arm) { 'arm64' } else { 'amd64' }).exe" -OutFile $f
    $p = Start-Process $f -ArgumentList '/quiet', 'PrependPath=1' -Wait -PassThru; Check 'the Python installer finished' ($p.ExitCode -eq 0) "exit $($p.ExitCode)"
}
Fresh-Path
foreach ($c in 'python', 'py') { Note "$c is now: $((Get-Command $c -ErrorAction SilentlyContinue).Source)" }

Write-Host "== First start: a double-click"
Check 'the page opens after a double-click' (Double-Click $start 'first-start')
Start-Sleep 10; Shot 'first-start-3'; Windows | ForEach-Object { Note "window: $_" }
$browser = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^(msedge|chrome|firefox)' -and $_.CommandLine -match '127\.0\.0\.1:8765' })
Check 'the browser opened by itself on the page' ($browser.Count -gt 0) (($browser | Select-Object -First 1).Name)
if (-not (Test-Path "$root\.venv\Scripts\nir.exe")) {
    Stop-Stallmark; Write-Host '-- the same start, as text:'; Write-Host (Run-Text $start 120).Text
    Note 'going on after one normal start of Python'
    py -3 --version; Check 'the page opens at the second try' (Double-Click $start 'second-try')
}
$listen = Get-NetTCPConnection -State Listen -LocalPort 8765 -ErrorAction SilentlyContinue
Check 'listens on this computer only' ($listen -and -not ($listen | Where-Object LocalAddress -ne '127.0.0.1')) (($listen.LocalAddress | Sort-Object -Unique) -join ', ')

Write-Host "== Every page, the 14 examples, and a capture without Wireshark"
$capture = "$root\fixtures\lab-capture\capture.pcap"
& $node "$tools\pages.js" http://127.0.0.1:8765 $Shots no-tshark $capture; if ($LASTEXITCODE) { $script:bad++ }

Write-Host "== Install Wireshark, start again"
Stop-Stallmark
$f = "$env:TEMP\wireshark.exe"
Invoke-WebRequest -UseBasicParsing "https://www.wireshark.org/download/win64/Wireshark-latest-x64.exe" -OutFile $f
$p = Start-Process $f -ArgumentList '/S' -Wait -PassThru
$tshark = "$env:ProgramFiles\Wireshark\tshark.exe"
Check 'Wireshark installed' (Test-Path $tshark) "exit $($p.ExitCode)"
Note ((& $tshark --version) | Select-Object -First 1)
Check 'opens again' (Double-Click $start 'with-wireshark' 60)
& $node "$tools\pages.js" http://127.0.0.1:8765 $Shots tshark $capture; if ($LASTEXITCODE) { $script:bad++ }

Write-Host "== The desktop icon"
Stop-Stallmark
$r = Run-Text "$root\DESKTOP_ICON.bat" 60; Write-Host $r.Text
$link = [Environment]::GetFolderPath('Desktop') + '\Stallmark.lnk'
Check 'the icon is on the desktop' (Test-Path $link)
Check 'the icon opens Stallmark' (Double-Click $link 'icon' 60)
& $node "$tools\pages.js" http://127.0.0.1:8765 $Shots again $capture; if ($LASTEXITCODE) { $script:bad++ }
Stop-Stallmark

Write-Host "== A folder with spaces and Arabic letters"
$other = "$env:USERPROFILE\Documents\" + -join [char[]](0x0645, 0x0634, 0x0631, 0x0648, 0x0639) + ' my project (1)'
New-Item -ItemType Directory -Force $other | Out-Null
Get-ChildItem -Force $root | Where-Object Name -notin '.venv', 'incidents.db', 'incidents.db.evidence' | Copy-Item -Destination $other -Recurse
Check 'opens from that folder' (Double-Click "$other\START_NIR.bat" 'arabic-folder')
Stop-Stallmark

Write-Host "== The tests, from the extracted folder"
$env:NIR_TSHARK = $tshark
Push-Location $root
$log = "$Shots\tests.txt"
cmd /c "`"$root\.venv\Scripts\python.exe`" -m unittest discover -s tests -v > `"$log`" 2>&1"
Check 'all tests' ($LASTEXITCODE -eq 0) ((Get-Content $log | Select-Object -Last 3) -join ' ')
Get-Content $log | Select-String '^(ERROR|FAIL):|skipped' -Context 0, 14 | ForEach-Object { if ($_.Line -match '^(ERROR|FAIL):') { Write-Host $_ } else { Write-Host $_.Line } }
Pop-Location

Write-Host "== $script:bad failed"
exit $(if ($script:bad) { 1 } else { 0 })
