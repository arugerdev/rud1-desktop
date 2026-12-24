# =============================================================================
# rud1-desktop setup-time TAP-Windows provisioning.
#
# Invoked by build/installer.nsh on every install AND every upgrade. If
# rud1-tap already exists it is left exactly as it is: whatever it needs
# (label, re-enable, back to DHCP) the app does on the next Connect.
#
# Steps, only when rud1-tap is missing:
#   1. Install the TAP-Windows V9 kernel driver into the Windows driver store
#      if it's missing (via the bundled tap-windows-installer.exe /S).
#   2. Create the `rud1-tap` adapter via `tapctl create`.
#   3. Re-skin the adapter's user-visible labels to "rud1" so engineering
#      tools (TIA Portal, Codesys, Set PG/PC Interface) show a friendly name.
#
# Same steps as ensureTapDriverInstalled() in src/main/openvpn-installer.ts,
# which is the fallback when this script fails.
#
# Exit codes (none of them aborts the install):
#   0 - rud1-tap is ready, or was already there.
#   1 - tapctl.exe is missing.
#   2 - tap-windows-installer.exe is missing AND driver isn't in store.
#   3 - tapctl create failed.
#   4 - adapter created, but the rename or the re-enable did not complete.
#   5 - not elevated ("only for me" install); the app does it at Connect.
#   6 - the driver installer did not finish in time.
#   7 - the network adapters could not be listed.
#
# Keep this file pure ASCII: Windows PowerShell 5.1 reads BOM-less files as
# ANSI and a UTF-8 dash inside a string breaks the whole script.
# =============================================================================

$ErrorActionPreference = 'Continue'
Set-StrictMode -Version 3.0

# This script lives next to the binaries in
# <INSTDIR>\resources\bin\openvpn\, so PSScriptRoot points there.
$ovpnDir       = $PSScriptRoot
$tapctl        = Join-Path $ovpnDir 'tapctl.exe'
$tapInstaller  = Join-Path $ovpnDir 'driver\tap-windows-installer.exe'
$INSTALLER_TIMEOUT_MS = 120000

function Write-Step($msg) { Write-Host "[rud1-setup] $msg" }

# By provider name: the signer changes between driver versions, and eCatcher's
# own driver shares the old one. The name comes from the .inf, untranslated.
function Test-DriverInStore {
    $pnpOutput = & "$env:SystemRoot\System32\pnputil.exe" /enum-drivers 2>&1
    return (($pnpOutput | Out-String) -match 'TAP-Windows Provider V9')
}

# TAP-Windows V9 adapters other than ours. Throws if they can't be listed.
function Get-OtherTapAdapters {
    Get-NetAdapter -IncludeHidden -ErrorAction Stop |
        Where-Object { $_.InterfaceDescription -match '^TAP-Windows Adapter V9' -and $_.Name -ne 'rud1-tap' }
}

# Runs the bundled driver installer and deletes the default adapter it creates
# ("Ethernet N"). Only adapters that appeared during this run are deleted: one
# that was already there may belong to another VPN client on this computer.
# Returns $false when the installer could not start or did not finish in time.
function Install-TapDriver {
    $known = $null
    try { $known = @(Get-OtherTapAdapters | ForEach-Object { $_.InterfaceGuid }) } catch { }

    try {
        $proc = Start-Process -FilePath $tapInstaller -ArgumentList '/S' -PassThru -WindowStyle Hidden -ErrorAction Stop
        $null = $proc.Handle   # without this, ExitCode comes back empty
        if (-not $proc.WaitForExit($INSTALLER_TIMEOUT_MS)) {
            Write-Step "WARN: driver installer still running after $($INSTALLER_TIMEOUT_MS / 1000)s - giving up."
            return $false
        }
        Write-Step "Driver installer exited $($proc.ExitCode)."
    } catch {
        Write-Step "WARN: driver installer did not start: $($_.Exception.Message)"
        return $false
    }

    if ($null -eq $known) { return $true }
    try {
        # Windows takes a moment to list the new adapter.
        for ($i = 0; $i -lt 10; $i++) {
            $new = @(Get-OtherTapAdapters | Where-Object { $known -notcontains $_.InterfaceGuid })
            if ($new.Count -gt 0) { break }
            Start-Sleep -Milliseconds 300
        }
        foreach ($a in $new) {
            Write-Step "Deleting default TAP adapter '$($a.Name)' created by the driver installer..."
            & $tapctl delete $a.InterfaceGuid 2>&1 | Out-Null
        }
    } catch {
        Write-Step "WARN: default adapter cleanup failed: $($_.Exception.Message)"
    }
    return $true
}

if (-not (Test-Path -LiteralPath $tapctl)) {
    Write-Step "ERROR: tapctl.exe not found at $tapctl"
    exit 1
}

# ---- Step 0: an existing rud1-tap is never touched ----

try {
    $rud1Tap = Get-NetAdapter -IncludeHidden -ErrorAction Stop |
        Where-Object { $_.Name -eq 'rud1-tap' } | Select-Object -First 1
} catch {
    Write-Step "ERROR: could not list network adapters: $($_.Exception.Message)"
    exit 7
}
if ($rud1Tap) {
    Write-Step "rud1-tap already present (status=$($rud1Tap.Status), desc=$($rud1Tap.InterfaceDescription)) - left untouched."
    exit 0
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Step "Not elevated - rud1 will create the adapter on the first Connect."
    exit 5
}

# ---- Step 1: ensure TAP-Windows V9 driver is in the Windows driver store ----

# Tracks whether we actually ran the bundled installer in this pass. When the
# store probe is a false positive (the driver is listed but root\tap0901 isn't
# really registered) we skip the installer here; Step 2 forces it on a create
# failure only when this stayed $false.
$installerRan = $false

Write-Step "Probing Windows driver store for TAP-Windows V9..."
if (Test-DriverInStore) {
    Write-Step "TAP-Windows V9 driver already in store - skipping installer."
} else {
    if (-not (Test-Path -LiteralPath $tapInstaller)) {
        Write-Step "ERROR: driver not in store AND tap-windows-installer.exe missing at $tapInstaller"
        exit 2
    }
    Write-Step "Running tap-windows-installer.exe /S (silent)..."
    $installerRan = $true
    if (-not (Install-TapDriver)) { exit 6 }
    # The installer occasionally returns non-zero even when the driver landed,
    # so the store decides, not the exit code. tapctl create is the final word.
    if (-not (Test-DriverInStore)) {
        Write-Step "WARN: driver still not in store after running its installer."
    }
}

# ---- Step 2: create rud1-tap ----

Write-Step "Creating rud1-tap adapter via tapctl..."
$createOutput = & $tapctl create --hwid 'root\tap0901' --name 'rud1-tap' 2>&1
$createExit = $LASTEXITCODE
if ($createExit -ne 0 -and -not $installerRan -and (Test-Path -LiteralPath $tapInstaller)) {
    # Step 1's store probe was a false positive. Force our bundled tap0901
    # driver in and retry the create once before giving up.
    Write-Step "tapctl create failed (exit $createExit) - forcing bundled installer and retrying..."
    if (-not (Install-TapDriver)) { exit 6 }
    $createOutput = & $tapctl create --hwid 'root\tap0901' --name 'rud1-tap' 2>&1
    $createExit = $LASTEXITCODE
}
if ($createExit -ne 0) {
    Write-Step "ERROR: tapctl create failed (exit $createExit): $createOutput"
    exit 3
}
Write-Step "Adapter created: $createOutput"

# ---- Step 3: rewrite the adapter's user-visible labels to "rud1" ----

# tapctl returns before NDIS publishes the new device, hence the retries.
$NEW_NAME = 'rud1'
$adapter = $null
for ($i = 0; $i -lt 25; $i++) {
    try {
        $adapter = Get-NetAdapter -Name 'rud1-tap' -IncludeHidden -ErrorAction Stop
        if ($adapter) { break }
    } catch { }
    Start-Sleep -Milliseconds 200
}

if (-not $adapter) {
    Write-Step "WARN: rud1-tap adapter not found after creation - skipping rename."
    exit 4
}

$guid = $adapter.InterfaceGuid
$classRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}'
$match = Get-ChildItem $classRoot -ErrorAction SilentlyContinue | Where-Object {
    try { (Get-ItemProperty $_.PsPath -Name NetCfgInstanceId -ErrorAction Stop).NetCfgInstanceId -eq $guid } catch { $false }
} | Select-Object -First 1

if (-not $match) {
    Write-Step "WARN: class subkey for rud1-tap not found - skipping rename."
    exit 4
}

Write-Step "Renaming rud1-tap labels (current InterfaceDescription: '$($adapter.InterfaceDescription)') -> '$NEW_NAME'..."

# --- Class subkey (driver layer - Device Manager "Controlador" tab) ---
Set-ItemProperty -Path $match.PsPath -Name 'DriverDesc'   -Value $NEW_NAME -Force
Set-ItemProperty -Path $match.PsPath -Name 'FriendlyName' -Value $NEW_NAME -Force
Set-ItemProperty -Path $match.PsPath -Name 'ProviderName' -Value $NEW_NAME -Force
if (Get-ItemProperty -Path $match.PsPath -Name '*IfDescription' -ErrorAction SilentlyContinue) {
    Set-ItemProperty -Path $match.PsPath -Name '*IfDescription' -Value $NEW_NAME -Force
}

# --- PnP Enum subkey (device layer - what NDIS reads to set IfDescr) ---
# This is the load-bearing one. Without it Get-NetAdapter's
# InterfaceDescription stays at the INF default no matter how many Class
# subkey values we rewrite. Admins have write access by default to TAP-
# Windows V9 entries under ROOT\NET - no take-ownership dance needed
# (confirmed empirically on Spanish-locale Win 10 19045).
$driverRef = "{4D36E972-E325-11CE-BFC1-08002BE10318}\$($match.PSChildName)"
$enum = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ROOT\NET' -ErrorAction SilentlyContinue | Where-Object {
    try { (Get-ItemProperty $_.PsPath -Name Driver -ErrorAction Stop).Driver -eq $driverRef } catch { $false }
} | Select-Object -First 1
if ($enum) {
    try {
        Set-ItemProperty -Path $enum.PsPath -Name 'DeviceDesc'   -Value $NEW_NAME -Force -ErrorAction Stop
        Set-ItemProperty -Path $enum.PsPath -Name 'FriendlyName' -Value $NEW_NAME -Force -ErrorAction Stop
        Set-ItemProperty -Path $enum.PsPath -Name 'Mfg'          -Value $NEW_NAME -Force -ErrorAction Stop
        Write-Step "Enum entry updated."
    } catch {
        Write-Step "WARN: could not write Enum entry: $($_.Exception.Message)"
    }
} else {
    Write-Step "WARN: PnP Enum entry for driverRef='$driverRef' not found."
}

# --- NetworkCards legacy table (some older Siemens tools read this) ---
$ncRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards'
$ncMatch = Get-ChildItem $ncRoot -ErrorAction SilentlyContinue | Where-Object {
    try { (Get-ItemProperty $_.PsPath -Name ServiceName -ErrorAction Stop).ServiceName -eq $guid } catch { $false }
} | Select-Object -First 1
if ($ncMatch) {
    Set-ItemProperty -Path $ncMatch.PsPath -Name 'Description' -Value $NEW_NAME -Force
}

# Disable+Enable so PnP re-publishes DeviceDesc -> NDIS IfDescr. The enable is
# retried and verified: openvpn can't open an adapter left disabled (errno=2).
try { Disable-NetAdapter -Name 'rud1-tap' -Confirm:$false -ErrorAction Stop } catch { }
Start-Sleep -Milliseconds 1200
$post = $null
$enabled = $false
for ($i = 0; $i -lt 10; $i++) {
    try { Enable-NetAdapter -Name 'rud1-tap' -Confirm:$false -ErrorAction Stop } catch { }
    Start-Sleep -Milliseconds 300
    $post = Get-NetAdapter -Name 'rud1-tap' -IncludeHidden -ErrorAction SilentlyContinue
    if ($post -and ($post.Status -eq 'Up' -or $post.Status -eq 'Disconnected')) { $enabled = $true; break }
}
if (-not $enabled) {
    if ($post -and $post.PnpDeviceID) {
        try { Enable-PnpDevice -InstanceId $post.PnpDeviceID -Confirm:$false -ErrorAction Stop } catch { }
    }
    Write-Step "WARN: rud1-tap did not come back after the rename; the app re-enables it on Connect."
    exit 4
}

Write-Step "rud1-tap ready: InterfaceDescription='$($post.InterfaceDescription)', status=$($post.Status)."
exit 0
