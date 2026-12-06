# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of agent-win-sandbox: https://github.com/fmuecke/agent-win-sandbox

#Requires -Version 7.0
<#
.SYNOPSIS
    Applies the installed Agent Sandbox configuration to the network proxy
    policy and the AgentSandbox network lock.

.DESCRIPTION
    Part of agent-win-sandbox. Reads
    C:\Program Files\agent-win-sandbox\config.json, validates it,
    stops the running proxy, and replaces the wfp-lock policy
    with the proxy endpoint plus the configured directEndpoints. The launcher
    restarts the proxy as the launcher account on the next start.

    Setup calls this script. Run it yourself after editing
    config.json; the launcher refuses to start until settings are applied.
    Requests administrator elevation when needed.
    Close all AgentSandbox sessions first.

    Workspace changes are not applied here; run Setup-AgentSandbox.ps1.

.EXAMPLE
    & "$env:ProgramFiles\agent-win-sandbox\Apply-Config.ps1"
#>

[CmdletBinding()]
param(
    [Parameter(DontShow)][switch]$PauseOnError # set by the elevation relaunch
)

$ErrorActionPreference = 'Stop'

# --- Elevation ---------------------------------------------------------------
# The relaunched elevated window closes on exit. Keep it open after an
# unhandled error so the message can be read.
trap {
    if (-not $PauseOnError) { break }
    Write-Host ($_ | Out-String) -ForegroundColor Red
    Write-Host 'Configuration failed. Press Enter to close this window.' -ForegroundColor Red
    $null = Read-Host
    exit 1
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -PauseOnError"
    $powerShell = Join-Path $PSHOME 'pwsh.exe'
    if (-not (Test-Path -LiteralPath $powerShell -PathType Leaf)) {
        throw "PowerShell 7 executable not found at $powerShell."
    }
    $process = Start-Process -FilePath $powerShell `
        -ArgumentList $arguments -Verb RunAs -Wait -PassThru
    $exitCode = $process.ExitCode
    if ($exitCode -eq 0) {
        Write-Host 'Elevated configuration applied successfully (exit code 0).' -ForegroundColor Green
    }
    elseif ($exitCode -eq 1223) {
        Write-Host 'Elevated configuration was cancelled (exit code 1223).' -ForegroundColor Yellow
    }
    else {
        Write-Host "Elevated configuration failed (exit code $exitCode). See the elevated window for details." -ForegroundColor Red
    }
    exit $exitCode
}

$UserName = 'AgentSandbox'
$InstallRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox'
$ConfigFile = Join-Path $InstallRoot 'config.json'
$WfpLockExe = Join-Path $InstallRoot 'wfp-lock.exe'
$AllowProxyStateRoot = Join-Path $InstallRoot 'allowproxy'
$AllowProxyExe = Join-Path $AllowProxyStateRoot 'allowproxy.exe'
$ConfigFunctionsSource = Join-Path (Join-Path $PSScriptRoot 'bootstrap') 'AgentSandboxConfig.ps1'

function Write-Step { param($m) Write-Host "`n==> $m" -ForegroundColor Cyan }

# This script runs elevated, so everything it loads or runs must be changeable
# only by administrators. Returns why $Path is not, or $null. It checks the
# shared functions before they load and so repeats Get-AgentSandboxAdminItemIssue.
function Get-AdminOnlyIssue {
    param([string]$Path)

    $adminSids = @(
        'S-1-5-32-544',    # Administrators
        'S-1-5-18',        # SYSTEM
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'    # TrustedInstaller
    )
    $rights = [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        return "$Path is a link."
    }
    $acl = Get-Acl -LiteralPath $Path
    $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($ownerSid -notin $adminSids) { return "$Path is owned by $ownerSid." }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $adminSids) { continue }
        if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if (($rule.FileSystemRights -band $rights) -or ([int64]$rule.FileSystemRights -band 0x50000000)) {
            return "$($rule.IdentityReference.Value) can change $Path or its entries."
        }
    }
    return $null
}

# --- Pre-flight ---------------------------------------------------------------
foreach ($required in $ConfigFile, $WfpLockExe, $AllowProxyExe) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Missing $required. Run Setup-AgentSandbox.ps1 first."
    }
}
$sandboxUser = Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue
if (-not $sandboxUser) { throw "User '$UserName' does not exist. Run Setup-AgentSandbox.ps1 first." }
$sandboxProfile = Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$($sandboxUser.SID.Value)'"
if ($sandboxProfile -and $sandboxProfile.Loaded) {
    throw "Close all '$UserName' sessions before applying the configuration."
}

function Assert-AdminOnly {
    param([object[]]$Issues)

    $issue = $Issues | Where-Object { $_ } | Select-Object -First 1
    if ($issue) {
        throw "Refusing to apply the configuration: $issue Uninstall with Remove-AgentSandbox.ps1, then run setup again."
    }
}

# Setup runs this script from its source folder, which the installing
# administrator already trusts; the installed copy loads its functions from
# Program Files. The proxy is only stopped, never run, so it needs no check.
if ([IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\') -ieq [IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')) {
    Assert-AdminOnly @(foreach ($path in $InstallRoot, (Split-Path $ConfigFunctionsSource -Parent), $ConfigFunctionsSource) {
            Get-AdminOnlyIssue -Path $path
        })
}
. $ConfigFunctionsSource
Assert-AdminOnly @(
    Get-AgentSandboxAdminItemIssue -Path $InstallRoot
    Get-AgentSandboxAdminItemIssue -Path $ConfigFile -File
    Get-AgentSandboxAdminItemIssue -Path $WfpLockExe -File
)

$config = Read-AgentSandboxConfig -Path $ConfigFile
$settings = Get-AgentSandboxSettings -Config $config
$warnings = Test-AgentSandboxSettings -Settings $settings
foreach ($warning in $warnings) { Write-Warning $warning }
$setup = $config['setup']
if ($setup -isnot [Collections.IDictionary]) {
    throw "Config has no setup section. Run Setup-AgentSandbox.ps1."
}
if ($setup['updateInProgress']) {
    throw 'The installation update is incomplete. Run Setup-AgentSandbox.ps1 -Update again before applying settings.'
}
if ($settings.workspace -ne $setup['provisionedWorkspace']) {
    throw "workspace changed from '$($setup['provisionedWorkspace'])' to '$($settings.workspace)'. Run Setup-AgentSandbox.ps1 to provision a new workspace."
}
$proxyPort = [int]$settings.proxy.port
$lockEndpoints = Get-AgentSandboxLockEndpoints -Settings $settings

# --- Proxy policy -------------------------------------------------------------
# The launcher starts the proxy as the launcher account; a proxy started here
# would run with this elevated token. The launcher can write the runtime files,
# so end the process without reading them or running the proxy.
Write-Step "Stopping the network proxy"
$null = Stop-AgentSandboxProxyProcess -Exe $AllowProxyExe
$listeners = @(Get-NetTCPConnection -State Listen -LocalPort $proxyPort -ErrorAction SilentlyContinue)
if ($listeners.Count -gt 0) {
    throw "TCP port $proxyPort is in use (PID: $(($listeners.OwningProcess | Sort-Object -Unique) -join ', ')). Choose another proxy.port in $ConfigFile."
}

foreach ($allowedHost in $settings.proxy.allowedHosts) {
    Write-Host "  proxy allows $allowedHost" -ForegroundColor Green
}

# --- Network lock -------------------------------------------------------------
Write-Step "Applying the network lock for '$UserName'"
# From here on a policy may exist; removal then needs wfp-lock.exe while the
# account still exists.
if ($setup['networkLockApplied'] -ne $true) {
    $setup['networkLockApplied'] = $true
    Install-AgentSandboxProtectedFile -Destination $ConfigFile -Content ($config | ConvertTo-Json -Depth 10) -UsersRights 'RX'
}
& $WfpLockExe apply --user $UserName --allow $lockEndpoints
if ($LASTEXITCODE -ne 0) { throw "Could not apply wfp-lock for '$UserName'." }
& $WfpLockExe verify --user $UserName --allow $lockEndpoints
if ($LASTEXITCODE -ne 0) { throw "Could not verify wfp-lock for '$UserName'." }
Write-Host "  allowed 127.0.0.1:$proxyPort (proxy)" -ForegroundColor Green
foreach ($entry in $settings.directEndpoints) {
    Write-Host "  allowed $(ConvertTo-AgentSandboxEndpoint -Endpoint $entry.endpoint) ($($entry.label))" -ForegroundColor Green
}

# --- Record the applied settings ---------------------------------------------
$setup['appliedSettingsHash'] = Get-AgentSandboxSettingsHash -Config $config
$setup['appliedAtUtc'] = (Get-Date).ToUniversalTime().ToString('o')
Install-AgentSandboxProtectedFile -Destination $ConfigFile -Content ($config | ConvertTo-Json -Depth 10) -UsersRights 'RX'

Write-Step "Configuration applied"
Write-Host 'The launcher starts the proxy on the next Agent Sandbox start.'
