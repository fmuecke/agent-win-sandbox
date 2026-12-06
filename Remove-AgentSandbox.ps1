# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of agent-win-sandbox: https://github.com/fmuecke/agent-win-sandbox

#Requires -Version 7.0
<#
.SYNOPSIS
    Removes AgentSandbox account state and installed components.

.DESCRIPTION
    This is the teardown counterpart to Setup-AgentSandbox.ps1. It removes the
    fixed AgentSandbox local user, that user's Windows profile,
    the hidden-login-screen registry value, files under
    Program Files\agent-win-sandbox, including the network executables,
    and the Public Desktop shortcut. It also uninstalls launch-as when no other
    broker accounts remain.

    Requests administrator elevation when needed and keeps the new window
    open for result review.

    It deliberately does NOT delete or modify the shared sandbox workspace
    directory. Delete the workspace manually if it is no longer needed.

.PARAMETER Force
    Skip the interactive confirmation prompt.

.PARAMETER NetworkLockRemoved
    Skip removing the AgentSandbox network lock. Use only after removing it
    yourself, when removal refuses to run wfp-lock.exe.

.EXAMPLE
    .\Remove-AgentSandbox.ps1
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Force,
    [switch]$NetworkLockRemoved,
    [Parameter(DontShow)][switch]$KeepWindowOpen # set by the elevation relaunch
)

$ErrorActionPreference = 'Stop'

# --- Elevation ---------------------------------------------------------------
function Wait-WindowClose {
    param([Parameter(Mandatory)][string]$Message, [string]$Color = 'Cyan')

    if (-not $KeepWindowOpen) { return }
    Write-Host $Message -ForegroundColor $Color
    $null = Read-Host
}

trap {
    if (-not $KeepWindowOpen) { break }
    Write-Host ($_ | Out-String) -ForegroundColor Red
    Wait-WindowClose -Message 'Removal failed. Press Enter to close this window.' -Color Red
    exit 1
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# A caller started in the installation can hold both working directories there.
function Leave-InstallDirectory {
    param([string]$Path)

    $installPrefix = "$($Path.TrimEnd('\'))\"
    $parent = Split-Path $Path -Parent
    $location = Get-Location
    if ($location.Provider.Name -eq 'FileSystem' -and
        "$($location.ProviderPath.TrimEnd('\'))\".StartsWith($installPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        Set-Location -LiteralPath $parent
    }
    $workingDirectory = [Environment]::CurrentDirectory
    if ("$($workingDirectory.TrimEnd('\'))\".StartsWith($installPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        [Environment]::CurrentDirectory = $parent
    }
}

$InstallRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox'    # baked in; not configurable
if (-not (Test-Administrator)) {
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -KeepWindowOpen"
    foreach ($name in 'Force', 'NetworkLockRemoved', 'WhatIf', 'Confirm') {
        if ($PSBoundParameters.ContainsKey($name)) {
            $value = if ($PSBoundParameters[$name]) { '$true' } else { '$false' }
            $arguments += " -${name}:$value"
        }
    }
    if ($WhatIfPreference -and -not $PSBoundParameters.ContainsKey('WhatIf')) { $arguments += ' -WhatIf' }
    $powerShell = Join-Path $PSHOME 'pwsh.exe'
    if (-not (Test-Path -LiteralPath $powerShell -PathType Leaf)) {
        throw "PowerShell 7 executable not found at $powerShell."
    }
    # The waiting parent must release its working directory before the elevated
    # child can delete it. Preview and confirmation apply to the child only.
    if (-not $WhatIfPreference) { Leave-InstallDirectory -Path $InstallRoot }
    $process = Start-Process -FilePath $powerShell `
        -ArgumentList $arguments -Verb RunAs -Wait -PassThru -WhatIf:$false -Confirm:$false
    $exitCode = $process.ExitCode
    if ($exitCode -eq 0) {
        Write-Host 'Elevated removal completed successfully (exit code 0).' -ForegroundColor Green
    }
    elseif ($exitCode -eq 1223) {
        Write-Host 'Elevated removal was cancelled (exit code 1223).' -ForegroundColor Yellow
    }
    else {
        Write-Host "Elevated removal failed (exit code $exitCode). See the elevated window for details." -ForegroundColor Red
    }
    exit $exitCode
}

$UserName = 'AgentSandbox'   # baked in; not configurable
$ConfigFile = Join-Path $InstallRoot 'config.json'
$LaunchAsAdminExe = Join-Path (Join-Path $env:ProgramFiles 'launch-as') 'launch-as-admin.exe'
$LaunchAsVersion = 'v1.5.0'
$SupportedLaunchAsVersions = @('v1.5.0')
$ToolsRoot = $InstallRoot
$WfpLockExe = Join-Path $ToolsRoot 'wfp-lock.exe'
$AllowProxyStateRoot = Join-Path $InstallRoot 'allowproxy'
$AllowProxyExe = Join-Path $AllowProxyStateRoot 'allowproxy.exe'
$ShortcutPaths = @(
    (Join-Path (Join-Path $env:PUBLIC 'Desktop') 'Agent Sandbox.lnk')
)

. (Join-Path (Join-Path $PSScriptRoot 'bootstrap') 'AgentSandboxConfig.ps1')

function Write-Step { param($m) Write-Host "`n==> $m" -ForegroundColor Cyan }
function Write-Removed { param($m) Write-Host "  removed $m" -ForegroundColor Green }
function Write-Skipped { param($m) Write-Host "  skipped $m" -ForegroundColor Yellow }
# Removal runs elevated and acts on config.json only if administrators alone
# can change it. Returns the parsed config, or $null if it is missing or
# untrusted. Executables are checked separately before they run.
function Read-TrustedConfig {
    if (-not (Test-Path -LiteralPath $ConfigFile)) { return $null }
    $issue = (Get-AgentSandboxAdminItemIssue -Path $InstallRoot),
    (Get-AgentSandboxAdminItemIssue -Path $ConfigFile -File) | Where-Object { $_ } | Select-Object -First 1
    if (-not $issue) {
        try { $config = Get-Content -LiteralPath $ConfigFile -Raw | ConvertFrom-Json }
        catch { $config = $null }
        if ($config -is [pscustomobject]) { return $config }
        $issue = "$ConfigFile does not hold a JSON object."
    }
    Write-Warning "Not trusting ${ConfigFile}: $issue Removal ignores it."
    return $null
}

# 'sandboxPath' is the name used before the shared configuration.
function Get-ConfiguredSandboxPath {
    $workspace = if ($TrustedConfig.workspace) { $TrustedConfig.workspace } else { $TrustedConfig.sandboxPath }
    if ([string]::IsNullOrWhiteSpace($workspace)) { return $null }
    return [string]$workspace
}

# Returns the launch-as version the installation uses. If config.json cannot be
# trusted, the version comes from the installed launch-as-admin.exe instead,
# read without running it and only if administrators alone can change it.
function Get-ConfiguredLaunchAsVersion {
    if ($TrustedConfig) { return [string]$TrustedConfig.setup.launchAsVersion }
    $issue = Get-LaunchAsAdminIssue
    if ($issue) { throw "Cannot determine the launch-as version: $issue" }
    return 'v' + (Get-Item -LiteralPath $LaunchAsAdminExe).VersionInfo.ProductVersion
}

# Removal runs launch-as-admin.exe elevated, so only administrators may be able
# to change it or its folder. Returns why not, or $null.
function Get-LaunchAsAdminIssue {
    return (Get-AgentSandboxAdminItemIssue -Path (Split-Path $LaunchAsAdminExe -Parent)),
    (Get-AgentSandboxAdminItemIssue -Path $LaunchAsAdminExe -File) | Where-Object { $_ } | Select-Object -First 1
}

# Setup writes config.json before it installs launch-as and creates the account,
# so a failed setup leaves config.json with or without the other two.
function Stop-IfLegacyInstallationPresent {
    $hasConfig = Test-Path -LiteralPath $ConfigFile -PathType Leaf
    $hasInstalledClient = Test-Path -LiteralPath (Join-Path (Join-Path $env:ProgramFiles 'launch-as') 'launch-as.exe') -PathType Leaf
    $hasUser = $null -ne (Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue)

    if (-not $hasConfig -and -not $hasUser) {
        return
    }
    if (-not $hasConfig -or ($hasUser -and -not $hasInstalledClient)) {
        throw "An incomplete Agent Sandbox installation was found. This removal script supports only launch-as $LaunchAsVersion and will not alter the account or files. Uninstall the matching earlier Agent Sandbox version first."
    }
    # An interrupted removal may leave only Program Files; no launch-as step remains.
    if (-not $hasUser -and -not (Test-Path -LiteralPath $LaunchAsAdminExe -PathType Leaf)) {
        return
    }

    try {
        $installedVersion = Get-ConfiguredLaunchAsVersion
    }
    catch {
        throw "Cannot verify which launch-as version Agent Sandbox uses, so this removal script will not alter it: $($_.Exception.Message)"
    }

    if ($installedVersion -notin $SupportedLaunchAsVersions) {
        throw "Installed Agent Sandbox uses launch-as '$installedVersion'. This removal script supports only launch-as $LaunchAsVersion and will not alter it. Uninstall the matching earlier Agent Sandbox version first."
    }
}

function Remove-SandboxLoginScreenEntry {
    $ualPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    if (-not (Test-Path $ualPath)) {
        Write-Skipped "hidden-login-screen registry cleanup (key not found)"
        return
    }

    $value = Get-ItemProperty -Path $ualPath -Name $UserName -ErrorAction SilentlyContinue
    if (-not $value) {
        Write-Skipped "hidden-login-screen registry cleanup (value not found)"
        return
    }

    if ($PSCmdlet.ShouldProcess("$ualPath\$UserName", 'Remove registry value')) {
        Remove-ItemProperty -Path $ualPath -Name $UserName
        Write-Removed "hidden-login-screen registry value"
    }
}

function Remove-SandboxShortcut {
    foreach ($shortcutPath in $ShortcutPaths) {
        if (-not (Test-Path $shortcutPath)) {
            Write-Skipped "desktop shortcut ($shortcutPath not found)"
            continue
        }

        if ($PSCmdlet.ShouldProcess($shortcutPath, 'Remove desktop shortcut')) {
            Remove-Item -LiteralPath $shortcutPath -Force
            Write-Removed "desktop shortcut: $shortcutPath"
        }
    }
}

# The network lock is found by account name, so it must go before the account.
# Removal runs wfp-lock.exe elevated, so it and its folder must be admin-only;
# then no one else can add, replace or delete it before it runs. Without the
# file, only a trusted config.json that says no policy was applied will do.
function Assert-NetworkLockRemovable {
    if (-not $user -or $NetworkLockRemoved) { return }
    $issue = Get-AgentSandboxAdminItemIssue -Path $InstallRoot
    if (-not $issue) {
        if (Test-Path -LiteralPath $WfpLockExe) { $issue = Get-AgentSandboxAdminItemIssue -Path $WfpLockExe -File }
        elseif (-not $NetworkLockNeverApplied) { $issue = "$WfpLockExe is missing, but a network lock may exist." }
    }
    if ($issue) {
        throw "Cannot remove the network lock for '$UserName' safely: $issue From an elevated prompt, run 'wfp-lock.exe remove --user $UserName' with a trusted copy of wfp-lock.exe, then run removal again with -NetworkLockRemoved."
    }
}

# --- 0. Resolve current state -------------------------------------------------
$TrustedConfig = Read-TrustedConfig
Stop-IfLegacyInstallationPresent
# Past the preflight, config.json marks an installation with a supported
# launch-as version. Without it, the account is gone too.
$InstallationFound = Test-Path -LiteralPath $ConfigFile -PathType Leaf
$ResolvedSandboxPath = Get-ConfiguredSandboxPath
$user = Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue
# Setup records installedLaunchAs and networkLockApplied before the actions;
# earlier versions lack them. Explicit $false only: a missing field means unknown.
$TrustedSetup = $TrustedConfig.setup
$NetworkLockNeverApplied = $TrustedSetup -and $TrustedSetup.networkLockApplied -eq $false
$SetupSkippedLaunchAs = $TrustedSetup -and $TrustedSetup.installedLaunchAs -eq $false
Assert-NetworkLockRemovable
$NetworkLockCleared = $NetworkLockRemoved -or -not $user
$AccountRemoved = -not $user
$sid = if ($user) { $user.SID.Value } else { $null }
$profile = if ($sid) {
    Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue
}
else {
    $null
}

# Returns the accounts launch-as manages.
function Get-LaunchAsAccountNames {
    $issue = Get-LaunchAsAdminIssue
    if ($issue) { throw "Refusing to run launch-as-admin.exe: $issue" }
    $accounts = @(& $LaunchAsAdminExe list 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "Could not list launch-as accounts: $($accounts -join ' ')"
    }
    $registered = @($accounts | ForEach-Object { ([string]$_).Trim() })
    if ($registered.Count -eq 0 -or @($registered | Where-Object { -not $_ }).Count -gt 0) {
        throw 'launch-as returned an empty account list.'
    }
    if ($registered.Count -eq 1 -and $registered[0] -eq 'No broker accounts are registered.') {
        return , @()
    }
    if ($registered -contains 'No broker accounts are registered.') {
        throw 'launch-as returned an inconsistent account list.'
    }
    return , $registered
}

function Unenroll-SandboxBrokerAccount {
    if (-not $InstallationFound) { return }
    if (-not (Test-Path -LiteralPath $LaunchAsAdminExe -PathType Leaf)) {
        if ($user) {
            throw "launch-as broker administration tool is missing: $LaunchAsAdminExe. Refusing to delete broker-managed '$UserName' without unenrolling it."
        }
        Write-Skipped 'launch-as broker enrollment (launch-as not installed)'
        return
    }
    # A failed setup may have installed launch-as without enrolling the account.
    if ($UserName -notin (Get-LaunchAsAccountNames)) {
        Write-Skipped "launch-as broker enrollment ('$UserName' not enrolled)"
        return
    }
    if ($PSCmdlet.ShouldProcess("broker-managed account '$UserName'", 'Unenroll')) {
        & $LaunchAsAdminExe forget $UserName --force
        if ($LASTEXITCODE -ne 0) {
            throw "Could not unenroll broker-managed '$UserName' (exit code $LASTEXITCODE)."
        }
        Write-Removed "launch-as broker enrollment for '$UserName'"
    }
}
function Remove-LaunchAsInstallation {
    if (-not (Test-Path -LiteralPath $LaunchAsAdminExe -PathType Leaf)) {
        Write-Skipped 'launch-as installation (admin tool not found)'
        return
    }
    # Only a trusted config.json can show that setup installed launch-as.
    if (-not $TrustedConfig) {
        Write-Skipped 'launch-as installation (no trusted config.json records whether setup installed it)'
        return
    }
    # Setup may have enrolled the account in an existing broker; leave that installed.
    if ($SetupSkippedLaunchAs) {
        Write-Skipped 'launch-as installation (setup did not install it)'
        return
    }

    try { $registered = Get-LaunchAsAccountNames }
    catch { throw "$($_.Exception.Message) Leaving the shared launch-as installed." }
    if ($WhatIfPreference) {
        $registered = @($registered | Where-Object { $_ -ne $UserName })
    }
    elseif ($registered -contains $UserName) {
        throw "launch-as still lists '$UserName' after unenrollment; leaving the shared component installed."
    }
    if ($registered.Count -gt 0) {
        Write-Warning "Keeping shared launch-as installation; other broker accounts remain: $($registered -join ', ')"
        return
    }
    $installRoot = Split-Path $LaunchAsAdminExe -Parent
    if ($PSCmdlet.ShouldProcess($installRoot, 'Uninstall launch-as broker and executables')) {
        # Get-LaunchAsAccountNames verified that only administrators can change
        # this folder. The uninstaller deletes launch-as-admin.exe. Run a protected sibling
        # copy so Windows does not keep the installed executable open.
        $uninstaller = Join-Path $installRoot "launch-as-uninstall-$([guid]::NewGuid().ToString('N')).exe"
        Copy-Item -LiteralPath $LaunchAsAdminExe -Destination $uninstaller
        try {
            for ($attempt = 1; $attempt -le 10; $attempt++) {
                & $uninstaller uninstall --force
                $uninstallExit = $LASTEXITCODE
                if ($uninstallExit -eq 0) { break }
                # A just-stopped broker or console host can briefly keep its
                # image open. Retry only file access/sharing failures.
                if ($uninstallExit -notin @(5, 32) -or $attempt -eq 10) {
                    throw "Could not uninstall launch-as (exit code $uninstallExit)."
                }
                Start-Sleep -Milliseconds 500
            }
            if (Test-Path -LiteralPath $LaunchAsAdminExe -PathType Leaf) {
                throw "launch-as reported uninstall success but its admin executable remains: $LaunchAsAdminExe"
            }
        }
        finally {
            Remove-Item -LiteralPath $uninstaller -Force
        }
        if (@(Get-ChildItem -LiteralPath $installRoot -Force).Count -eq 0) {
            Remove-Item -LiteralPath $installRoot -Force
        }
        else {
            Write-Warning "Keeping $installRoot because it contains other files."
        }
        Write-Removed 'launch-as broker service and installed executables'
    }
}

if ($profile -and $profile.Loaded) {
    Write-Host "Cannot remove '$UserName' while its profile is loaded: $($profile.LocalPath)" -ForegroundColor Red
    Write-Host 'Close all Agent Sandbox terminals and retry.' -ForegroundColor Yellow
    Wait-WindowClose -Message 'Press Enter to close this window.' -Color Yellow
    exit 1
}

Write-Step "Removal target summary"
Write-Host "  user: $UserName"
if ($profile) {
    Write-Host "  profile: $($profile.LocalPath)"
}
else {
    Write-Host "  profile: not found" -ForegroundColor Yellow
}
Write-Host "  Program Files: $InstallRoot"
Write-Host "  shared broker: $(Split-Path $LaunchAsAdminExe -Parent) (removed when no other accounts remain)"
Write-Host "  shortcuts: $($ShortcutPaths -join ', ')"
if ([string]::IsNullOrWhiteSpace($ResolvedSandboxPath)) {
    Write-Host "  workspace: unknown (not modified by this script)" -ForegroundColor Yellow
}
else {
    Write-Host "  workspace: $ResolvedSandboxPath (not modified by this script)" -ForegroundColor Yellow
}

if (-not $Force -and -not $WhatIfPreference) {
    Write-Host ''
    Write-Host 'This removes the sandbox user, profile, Program Files state, shortcuts, and installed network components.' -ForegroundColor Yellow
    Write-Host 'It also uninstalls launch-as if no other broker accounts remain.' -ForegroundColor Yellow
    Write-Host 'The shared workspace directory and its ACLs are left intact for manual review.' -ForegroundColor Yellow
    Write-Host ''
    $answer = Read-Host "Type REMOVE to continue"
    if ($answer -ne 'REMOVE') {
        Write-Host 'Cancelled.' -ForegroundColor Yellow
        Wait-WindowClose -Message 'Press Enter to close this window.' -Color Yellow
        exit 1
    }
}

# --- 0b. Remove the account network lock and proxy ---------------------------
Write-Step "Removing AgentSandbox network controls"
# The launcher can write files beside the proxy: end its process instead of
# running it.
if ($PSCmdlet.ShouldProcess('Agent Sandbox network proxy', 'Stop process') -and
    (Stop-AgentSandboxProxyProcess -Exe $AllowProxyExe)) {
    Write-Removed 'network proxy process'
}
if (-not $NetworkLockCleared) {
    Assert-NetworkLockRemovable
    if (-not (Test-Path -LiteralPath $WfpLockExe -PathType Leaf)) {
        Write-Skipped 'network lock (setup never applied one)'
        $NetworkLockCleared = $true
    }
    elseif ($PSCmdlet.ShouldProcess("network lock for '$UserName'", 'Remove')) {
        & $WfpLockExe remove --user $UserName
        if ($LASTEXITCODE -ne 0) { throw "Could not remove the network lock for '$UserName'." }
        Write-Removed "network lock for '$UserName'"
        $NetworkLockCleared = $true
    }
}
elseif (-not $user -and (Test-Path -LiteralPath $WfpLockExe -PathType Leaf)) {
    Write-Warning "Cannot check for an orphaned network lock because '$UserName' no longer exists."
}
# --- 1. Unenroll the broker-managed account ----------------------------------
Write-Step "Unenrolling broker-managed account '$UserName'"
Unenroll-SandboxBrokerAccount

# --- 2. Remove account-scoped hardening artifacts ----------------------------
Write-Step "Removing login-screen hiding entry"
Remove-SandboxLoginScreenEntry

# --- 3. Remove launcher shortcut ---------------------------------------------
Write-Step "Removing desktop shortcut"
Remove-SandboxShortcut

# --- 4. Remove sandbox user profile ------------------------------------------
Write-Step "Removing user profile for '$UserName'"
if (-not $profile) {
    Write-Skipped "user profile (not found)"
}
elseif ($PSCmdlet.ShouldProcess("user profile '$($profile.LocalPath)'", 'Remove')) {
    $profile | Remove-CimInstance
    Write-Removed "user profile: $($profile.LocalPath)"
}

# --- 5. Remove the local sandbox user ----------------------------------------
Write-Step "Removing local user '$UserName'"
if ($user) {
    if ($PSCmdlet.ShouldProcess("local user '$UserName'", 'Remove')) {
        # Without the account, its network lock can no longer be found by name.
        if (-not $NetworkLockCleared) {
            throw "Keeping '$UserName' because its network lock was not removed. Run removal again and allow removing the network lock."
        }
        Remove-LocalUser -Name $UserName
        Write-Removed "local user '$UserName'"
        $AccountRemoved = $true
    }
}
else {
    Write-Skipped "local user '$UserName' (not found)"
}
# A retry needs config.json, wfp-lock and launch-as while the account exists.
$KeepForRetry = -not $AccountRemoved -and -not $WhatIfPreference

# --- 6. Remove the shared broker when unused ---------------------------------
# Before Program Files: a retry needs config.json to tell whether setup
# installed launch-as.
Write-Step 'Removing launch-as when it has no other accounts'
if ($KeepForRetry) { Write-Skipped "launch-as installation (kept until '$UserName' is removed)" }
else { Remove-LaunchAsInstallation }

# --- 7. Remove installed sandbox files ---------------------------------------
Write-Step "Removing Program Files sandbox files"
if ($KeepForRetry) {
    Write-Skipped "$InstallRoot (kept until '$UserName' is removed)"
}
elseif (Test-Path $InstallRoot) {
    if ($PSCmdlet.ShouldProcess($InstallRoot, 'Remove installed sandbox files recursively')) {
        $expectedRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox'
        if ([IO.Path]::GetFullPath($InstallRoot) -ine [IO.Path]::GetFullPath($expectedRoot) -or
            ((Get-Item -LiteralPath $InstallRoot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Refusing to remove an unexpected or linked Program Files directory: $InstallRoot"
        }
        Leave-InstallDirectory -Path $InstallRoot
        Remove-Item -LiteralPath $InstallRoot -Recurse -Force
        Write-Removed $InstallRoot
    }
}
else {
    Write-Skipped "$InstallRoot (not found)"
}

# --- 8. Done ------------------------------------------------------------------
if ($KeepForRetry) {
    Write-Warning "Removal incomplete: '$UserName' still exists. Run removal again to finish."
    Wait-WindowClose -Message 'Press Enter to close this window.' -Color Yellow
    exit 1
}
Write-Step "Removal complete"
$workspaceMessage = if ([string]::IsNullOrWhiteSpace($ResolvedSandboxPath)) {
    '  (unknown - config was missing, unreadable or untrusted before Program Files cleanup)'
}
else {
    "  $ResolvedSandboxPath"
}
Write-Host @"
The shared sandbox workspace was not deleted or modified:

$workspaceMessage

Delete that directory manually if it is no longer needed. It is a shared working
area, so this script leaves its contents and ACLs for human review.

"@
Wait-WindowClose -Message 'Press Enter to close this window.'
