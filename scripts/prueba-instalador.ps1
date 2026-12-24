# =============================================================================
# End-to-end check of the Windows installer on a DISPOSABLE machine (CI only):
# it installs and uninstalls rud1 and creates network adapters.
#
#   1. published version on a clean Windows
#   2. upgrade to the version just built -> rud1-tap must appear
#   3. openvpn can open that adapter
#   4. reinstall on top -> same adapter, untouched
#   5. uninstall next to another VPN's adapter -> only rud1-tap goes away
#   6. fresh install -> rud1-tap is back, the other adapter is still there
#
# Keep this file pure ASCII (Windows PowerShell 5.1).
# =============================================================================
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Only for disposable CI machines.' }

$repo      = Split-Path -Parent $PSScriptRoot
$installed = Join-Path $env:ProgramFiles 'rud1'
$ovpn      = Join-Path $installed 'resources\bin\openvpn'
$failures  = New-Object System.Collections.ArrayList

function Check([string]$what, [bool]$ok) {
    if ($ok) { Write-Host "  OK    $what" } else { Write-Host "  FALLO $what"; [void]$failures.Add($what) }
}
function Get-Tap { @(Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -match 'TAP-Windows' -or $_.Name -in 'rud1-tap', 'Otra VPN' -or $_.InterfaceDescription -eq 'rud1' }) }
function Get-Rud1Tap { Get-Tap | Where-Object { $_.Name -eq 'rud1-tap' } }
function Show-State {
    foreach ($a in Get-Tap) { Write-Host "        [$($a.Name)] desc='$($a.InterfaceDescription)' status=$($a.Status) $($a.InterfaceGuid)" }
}
function Test-Driver { ((& "$env:SystemRoot\System32\pnputil.exe" /enum-drivers | Out-String) -match 'TAP-Windows Provider V9') }

function Invoke-Setup([string]$file, [string]$label) {
    Write-Host "`n== $label"
    $t = Get-Date
    $p = Start-Process -FilePath $file -ArgumentList '/S', '/allusers' -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(300000)) {
        Write-Host '  still running after 300 s. Processes:'
        Get-Process | Where-Object { $_.Name -match 'rud1|tap|rundll|drvinst|powershell' } | Format-Table Id, Name, MainWindowTitle | Out-String | Write-Host
        throw "$label did not finish"
    }
    Write-Host "  exit $($p.ExitCode) in $([int]((Get-Date) - $t).TotalSeconds) s"
    Check "$label finishes with 0" ($p.ExitCode -eq 0)
    Show-State
}

Write-Host '== Clean machine'
Write-Host "  $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
Check 'no TAP adapters at the start' (@(Get-Tap).Count -eq 0)
Check 'no TAP driver at the start' (-not (Test-Driver))

$published = Join-Path $env:RUNNER_TEMP 'publicada.exe'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
(New-Object Net.WebClient).DownloadFile('https://github.com/arugerdev/rud1-desktop/releases/latest/download/rud1-Setup.exe', $published)
Invoke-Setup $published 'Install the published version'
Check 'rud1.exe installed' (Test-Path (Join-Path $installed 'rud1.exe'))
Write-Host "  published: $((Get-Item (Join-Path $installed 'rud1.exe')).VersionInfo.ProductVersion), rud1-tap present: $([bool](Get-Rud1Tap))"

$setup = (Get-ChildItem (Join-Path $repo 'release\*Setup*.exe') | Select-Object -First 1).FullName
Invoke-Setup $setup 'Upgrade to the new version'
$tap = Get-Rud1Tap
Check 'rud1-tap created by the installer' ([bool]$tap)
if (-not $tap) {
    Write-Host '  -- setup-tap.ps1 by hand, to see why:'
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $ovpn 'setup-tap.ps1') | Out-Host
    Write-Host "  -- exit $LASTEXITCODE"
    Show-State
    throw 'without rud1-tap the rest makes no sense'
}
Check 'driver in the store' (Test-Driver)
Check 'adapter shown as rud1' ($tap.InterfaceDescription -like 'rud1*')
Check 'adapter enabled' ($tap.Status -in 'Up', 'Disconnected')
Check "no leftover adapter from the driver installer" (@(Get-Tap).Count -eq 1)

Write-Host "`n== openvpn opens the adapter"
$log = Join-Path $env:RUNNER_TEMP 'ovpn.log'
$key = Join-Path $env:RUNNER_TEMP 'static.key'
& (Join-Path $ovpn 'openvpn.exe') --genkey secret $key
$o = Start-Process -FilePath (Join-Path $ovpn 'openvpn.exe') -PassThru -WindowStyle Hidden -ArgumentList @(
    '--dev', 'tap', '--dev-node', 'rud1-tap', '--proto', 'udp', '--remote', '127.0.0.1', '--port', '11999',
    '--ifconfig', '10.250.0.1', '255.255.255.0', '--secret', "`"$key`"",
    '--cipher', 'AES-256-CBC', '--verb', '4', '--log', "`"$log`"")
Start-Sleep -Seconds 12
if (-not $o.HasExited) { Stop-Process -Id $o.Id -Force }
$text = Get-Content $log -Raw -ErrorAction SilentlyContinue
Check 'openvpn opened rud1-tap' ($text -match 'device \[rud1-tap\] opened')
if ($text -notmatch 'device \[rud1-tap\] opened') { Get-Content $log -Tail 25 -ErrorAction SilentlyContinue | Out-Host }
Start-Sleep -Seconds 2

$guid = $tap.InterfaceGuid
Invoke-Setup $setup 'Reinstall on top'
$tap = Get-Rud1Tap
Check 'same adapter as before' ($tap -and $tap.InterfaceGuid -eq $guid)
Check 'adapter still enabled' ($tap -and $tap.Status -in 'Up', 'Disconnected')

Write-Host "`n== Another VPN's adapter"
& (Join-Path $ovpn 'tapctl.exe') create --hwid 'root\tap0901' --name 'Otra VPN' | Out-Host
Start-Sleep -Seconds 3
$other = Get-Tap | Where-Object { $_.Name -eq 'Otra VPN' }
Check 'the other adapter exists' ([bool]$other)
Show-State

Write-Host "`n== Uninstall"
$t = Get-Date
Start-Process -FilePath (Join-Path $installed 'Uninstall rud1.exe') -ArgumentList '/allusers', '/S' -Wait
for ($i = 0; $i -lt 60 -and ((Get-Rud1Tap) -or (Test-Path (Join-Path $installed 'rud1.exe'))); $i++) { Start-Sleep -Seconds 1 }
Write-Host "  $([int]((Get-Date) - $t).TotalSeconds) s"
Show-State
Check 'rud1 removed' (-not (Test-Path (Join-Path $installed 'rud1.exe')))
Check 'rud1-tap removed' (-not (Get-Rud1Tap))
Check "the other VPN's adapter is still there" (@(Get-Tap | Where-Object { $_.InterfaceGuid -eq $other.InterfaceGuid }).Count -eq 1)
Check 'driver still in the store' (Test-Driver)

Invoke-Setup $setup 'Fresh install next to another VPN'
$tap = Get-Rud1Tap
Check 'rud1-tap is back' ([bool]$tap)
Check 'adapter shown as rud1' ($tap -and $tap.InterfaceDescription -like 'rud1*')
Check "the other VPN's adapter is still there" (@(Get-Tap | Where-Object { $_.InterfaceGuid -eq $other.InterfaceGuid }).Count -eq 1)
Check 'no extra adapters' (@(Get-Tap).Count -eq 2)

Write-Host ''
if ($failures.Count) { Write-Host "FALLAN $($failures.Count):"; $failures | ForEach-Object { Write-Host "  - $_" }; exit 1 }
Write-Host 'TODO BIEN'
