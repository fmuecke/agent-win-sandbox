# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of agent-win-sandbox: https://github.com/fmuecke/agent-win-sandbox

#Requires -Version 7.0

<#
.SYNOPSIS
    Verifies an agent-win-sandbox installation: user, hardening, ACLs, policy,
    toolchain, and the assumptions the boundary depends on. Read-only - makes no
    changes. Safe to run anytime, including as a post-launch diagnostic.

.PARAMETER UserName
    Low-privilege sandbox user. Default: AgentSandbox.

.PARAMETER ShellInitScript
    Shell initializer written by Setup-AgentSandbox.ps1.

.PARAMETER DevShellScript
    Developer Shell command written by Setup-AgentSandbox.ps1.

.PARAMETER ClaudeWrapperScript
    Claude Code command wrapper written by Setup-AgentSandbox.ps1.

.PARAMETER CopilotWrapperScript
    GitHub Copilot CLI command wrapper written by Setup-AgentSandbox.ps1.

.PARAMETER LauncherScript
    Installed launcher written by Setup-AgentSandbox.ps1.

.PARAMETER LaunchAsExe
    launch-as executable installed by Setup-AgentSandbox.ps1.

.PARAMETER LaunchAsAdminExe
    launch-as broker administration executable installed by Setup-AgentSandbox.ps1.

.PARAMETER InstalledCheckScript
    Installed checker written by Setup-AgentSandbox.ps1.

.PARAMETER ManagedSettings
    Claude Code enterprise policy file.

.PARAMETER ManagedSettingsRegistryPath
    Machine-wide Claude Code policy registry key.

.PARAMETER ConfigFile
    agent-win-sandbox Program Files config file.

.EXAMPLE
    & "$env:ProgramFiles\agent-win-sandbox\Check-AgentSandbox.ps1"
    Runs all checks and prints a PASS/WARN/FAIL summary.

.NOTES
    Exit code 0 if no FAILs, 1 if any FAIL. WARN does not fail the run.
    Some checks need elevation to read fully (e.g. user-rights, HKLM, other
    users' profiles); run elevated for complete results - the script notes where
    it's degraded.
#>

[CmdletBinding()]
param(
    [string]$UserName = 'AgentSandbox',
    [string]$ShellInitScript = (Join-Path (Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox') 'bootstrap') 'Initialize-AgentSandboxShell.ps1'),
    [string]$DevShellScript = (Join-Path (Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox') 'bootstrap') 'Enter-DevShell.ps1'),
    [string]$ClaudeWrapperScript = (Join-Path (Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox') 'bootstrap') 'claude-wrapper.ps1'),
    [string]$CopilotWrapperScript = (Join-Path (Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox') 'bootstrap') 'copilot-wrapper.ps1'),
    [string]$LauncherScript = (Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox') 'Start-AgentSandbox.ps1'),
    [string]$LaunchAsExe = (Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles'))'launch-as') 'launch-as.exe'),
    [string]$LaunchAsAdminExe = (Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles'))'launch-as') 'launch-as-admin.exe'),
    [string]$InstalledCheckScript = (Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox') 'Check-AgentSandbox.ps1'),
    [string]$ManagedSettings = (Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles'))'ClaudeCode') 'managed-settings.json'),
    [string]$ManagedSettingsRegistryPath = 'HKLM:\SOFTWARE\Policies\ClaudeCode',
    [string]$ManagedSettingsRegistryValue = 'Settings',
    [string]$ConfigFile = (Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox') 'config.json')
)

$Version = '1.0.0'
$LaunchAsVersion = 'v1.5.0'
$WfpLockVersion = 'v0.10.0'
$AllowProxyVersion = 'v0.4.0'
$ToolsRoot = Split-Path $ConfigFile -Parent
$ConfigFunctionsScript = Join-Path (Join-Path $ToolsRoot 'bootstrap') 'AgentSandboxConfig.ps1'
$ApplyConfigScript = Join-Path $ToolsRoot 'Apply-Config.ps1'
$RemoveScript = Join-Path $ToolsRoot 'Remove-AgentSandbox.ps1'
$WfpLockExe = Join-Path $ToolsRoot 'wfp-lock.exe'
$AllowProxyStateRoot = Join-Path $ToolsRoot 'allowproxy'
$AllowProxyExe = Join-Path $AllowProxyStateRoot 'allowproxy.exe'
$BuiltinAdministratorsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$BuiltinUsersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
$LocalSystemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$TrustedInstallerSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$EveryoneSid = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$AuthenticatedUsersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-11')
$RemoteDesktopUsersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-555')
$BackupOperatorsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-551')
$PowerUsersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-547')
$AdminWriteSidValues = @($BuiltinAdministratorsSid.Value, $LocalSystemSid.Value, $TrustedInstallerSid.Value)
$BroadReadSidValues = @($BuiltinUsersSid.Value, $EveryoneSid.Value, $AuthenticatedUsersSid.Value)
$RiskyGroupChecks = @(
    [pscustomobject]@{ Description = 'Remote Desktop Users'; Sid = $RemoteDesktopUsersSid },
    [pscustomobject]@{ Description = 'Backup Operators'; Sid = $BackupOperatorsSid },
    [pscustomobject]@{ Description = 'Power Users'; Sid = $PowerUsersSid }
)

$script:fails = 0
$script:warns = 0

function Pass { param($m) Write-Host "  [PASS] $m" -ForegroundColor Green }
function Info { param($m) Write-Host "  [INFO] $m" -ForegroundColor DarkGray }
function Warn { param($m) Write-Host "  [WARN] $m" -ForegroundColor Yellow; $script:warns++ }
function Fail { param($m) Write-Host "  [FAIL] $m" -ForegroundColor Red; $script:fails++ }
function Section { param($m) Write-Host "`n== $m ==" -ForegroundColor Cyan }
function Get-IdentitySidValue {
    param([Security.Principal.IdentityReference]$Identity)

    try {
        if ($Identity -is [Security.Principal.SecurityIdentifier]) {
            return $Identity.Value
        }
        return $Identity.Translate([Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        return $null
    }
}
function Test-IdentitySidIn {
    param(
        [Security.Principal.IdentityReference]$Identity,
        [string[]]$SidValues
    )

    $sidValue = Get-IdentitySidValue -Identity $Identity
    return $sidValue -and ($sidValue -in $SidValues)
}
function Get-NonAdminWritableAce {
    param(
        [System.Security.AccessControl.FileSystemSecurity]$Acl,
        [string]$UserName
    )
    $Acl.Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        $_.PropagationFlags -notmatch 'InheritOnly' -and
        $_.FileSystemRights -match 'Write|Modify|FullControl|Delete|ChangePermissions|TakeOwnership' -and
        -not (Test-IdentitySidIn -Identity $_.IdentityReference -SidValues $AdminWriteSidValues)
    }
}
function Test-AdminWriteOnlyPath {
    param(
        [string]$Path,
        [string]$Description,
        [string]$UserName
    )
    if (-not (Test-Path $Path)) {
        Fail "$Description missing: $Path"
        return
    }

    $acl = Get-Acl $Path
    $writable = Get-NonAdminWritableAce -Acl $acl -UserName $UserName
    if ($writable) {
        $principals = ($writable.IdentityReference | Sort-Object -Unique) -join ', '
        Fail "$Description is writable by non-admin principals: $principals"
    }
    else {
        Pass "$Description is admin-write-only."
    }
}
function Test-AdminOwner {
    param([string]$Path, [string]$Description)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try {
        $ownerSid = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        Fail "Could not read $Description owner: $($_.Exception.Message)"
        return
    }
    if ($ownerSid -eq $BuiltinAdministratorsSid.Value) {
        Pass "$Description is owned by Administrators."
    }
    else {
        Fail "$Description owner is $ownerSid, expected Administrators."
    }
}
function Test-ManagedPolicyContent {
    param(
        [string]$Description,
        [string]$JsonText
    )

    try {
        $json = $JsonText | ConvertFrom-Json
        if ($json.permissions.disableBypassPermissionsMode -eq 'disable') {
            Pass "$Description disables bypass-permissions mode."
        }
        else {
            Warn "$Description does NOT disable bypass-permissions mode."
        }
        if ($json.permissions.deny) {
            Pass "$Description has deny rules ($($json.permissions.deny.Count) entries)."
        }
        else {
            Warn "$Description has no deny rules."
        }
        if ($json.allowedMcpServers -is [array] -and $json.allowedMcpServers.Count -eq 0 -and
            $json.allowManagedMcpServersOnly -eq $true) {
            Pass "$Description locks MCP servers to an empty managed allowlist."
        }
        else {
            Warn "$Description does not lock MCP servers to an empty managed allowlist."
        }
    }
    catch {
        Fail "$Description is not valid JSON: $($_.Exception.Message)"
    }
}
function Test-ConfigSetupField {
    param(
        [object]$Setup,
        [string]$Field,
        [string]$Expected,
        [string]$Description
    )
    $property = $Setup.PSObject.Properties[$Field]
    if (-not $property -or [string]::IsNullOrWhiteSpace([string]$property.Value)) {
        Fail "$Description missing in config setup section."
        return
    }
    if ([string]$property.Value -ine $Expected) {
        Fail "$Description drift: config '$($property.Value)', expected '$Expected'."
    }
    else {
        Pass "$Description matches config setup section."
    }
}
function Test-ConfigSetupRequiredField {
    param(
        [object]$Setup,
        [string]$Field,
        [string]$Description
    )
    $property = $Setup.PSObject.Properties[$Field]
    if (-not $property -or [string]::IsNullOrWhiteSpace([string]$property.Value)) {
        Fail "$Description missing in config setup section."
    }
    else {
        Pass "$Description is present in config setup section."
    }
}
function Test-LaunchAsBrokerService {
    $scExe = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    $serviceOutput = @(& $scExe query 'launch-as-broker' 2>&1)
    $serviceExitCode = $LASTEXITCODE

    if ($serviceExitCode -eq 0) {
        Pass 'launch-as-broker service is installed and queryable.'
    }
    elseif ($serviceExitCode -eq 1060) {
        Fail 'launch-as-broker service is not installed. Run Setup-AgentSandbox.ps1.'
    }
    elseif ($serviceExitCode -eq 5) {
        Warn 'launch-as-broker service query was denied. Its installation could not be confirmed from this token.'
    }
    else {
        Warn "Could not query launch-as-broker service (exit code $serviceExitCode): $($serviceOutput -join ' ')"
    }
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Note: not elevated - some checks (user-rights, HKLM, other profiles) may be limited." -ForegroundColor DarkYellow
}

# --- 0. Program Files config -------------------------------------------------
Section "Sandbox configuration"
$SandboxPath = $null
if (-not (Test-Path $ConfigFile)) {
    Fail "Config missing: $ConfigFile - run setup."
    Section "Summary"
    Write-Host "  $script:fails FAIL, $script:warns WARN." -ForegroundColor Red
    exit 1
}
else {
    Pass "Config present: $ConfigFile"
    try {
        . $ConfigFunctionsScript
        $configTable = Read-AgentSandboxConfig -Path $ConfigFile
        $settings = Get-AgentSandboxSettings -Config $configTable
        try {
            foreach ($warning in (Test-AgentSandboxSettings -Settings $settings)) { Warn $warning }
            $SandboxPath = $settings.workspace
            $proxyPort = [int]$settings.proxy.port
            $lockEndpoints = Get-AgentSandboxLockEndpoints -Settings $settings
            Pass "Configured sandbox path: $SandboxPath"
            Pass "Configured proxy port: $proxyPort"
            Info "Proxy allowed hosts: $(@($settings.proxy.allowedHosts) -join ', ')"
            foreach ($entry in $settings.directEndpoints) {
                Info "Direct endpoint: $($entry.endpoint) ($($entry.label))"
            }
        }
        catch {
            Fail "Config settings are invalid: $($_.Exception.Message)"
        }
        $appliedHash = if ($configTable['setup'] -is [Collections.IDictionary]) { $configTable['setup']['appliedSettingsHash'] }
        if ($appliedHash -and $appliedHash -eq (Get-AgentSandboxSettingsHash -Config $configTable)) {
            Pass 'Config settings match the last applied settings.'
        }
        else {
            Fail 'Config settings changed since they were last applied. Run Apply-Config.ps1 elevated.'
        }

        $config = Get-Content $ConfigFile -Raw | ConvertFrom-Json

        $setupProperty = $config.PSObject.Properties['setup']
        $setup = if ($setupProperty) { $setupProperty.Value } else { $null }
        if (-not $setup) {
            Fail 'Config does not define setup metadata. Run setup with the current script.'
        }
        else {
            $versionProperty = $setup.PSObject.Properties['version']
            if ($versionProperty -and -not [string]::IsNullOrWhiteSpace([string]$versionProperty.Value)) {
                Info "Installed version: $($versionProperty.Value). Current checker version: $Version."
            }
            else {
                Info "Installed version metadata is not present. Current checker version: $Version."
            }
            Test-ConfigSetupRequiredField -Setup $setup -Field 'createdAtUtc' -Description 'Setup timestamp'
            Test-ConfigSetupField -Setup $setup -Field 'userName' -Expected $UserName -Description 'Sandbox user'
            Test-ConfigSetupRequiredField -Setup $setup -Field 'installedByUser' -Description 'Installing user'
            Test-ConfigSetupField -Setup $setup -Field 'launchAsVersion' -Expected $LaunchAsVersion -Description 'launch-as version'
            Test-ConfigSetupField -Setup $setup -Field 'wfpLockVersion' -Expected $WfpLockVersion -Description 'wfp-lock version'
            Test-ConfigSetupField -Setup $setup -Field 'allowProxyVersion' -Expected $AllowProxyVersion -Description 'allowproxy version'
            Test-ConfigSetupRequiredField -Setup $setup -Field 'proxyOwnerSid' -Description 'Proxy launcher account SID'
            if ($setup['updateInProgress']) { Fail 'Installation update is incomplete. Run Setup-AgentSandbox.ps1 -Update again.' }
        }
    }
    catch {
        Fail "Config file could not be read: $($_.Exception.Message)"
    }

    $installRoot = Split-Path $ConfigFile -Parent
    Test-AdminWriteOnlyPath -Path $installRoot -Description 'Program Files sandbox directory' -UserName $UserName
    Test-AdminWriteOnlyPath -Path $ConfigFile -Description 'Sandbox config file' -UserName $UserName
    Test-AdminWriteOnlyPath -Path $ConfigFunctionsScript -Description 'Config functions script' -UserName $UserName
    Test-AdminWriteOnlyPath -Path $ApplyConfigScript -Description 'Apply-Config script' -UserName $UserName

    if ([string]::IsNullOrWhiteSpace($SandboxPath) -or ((Split-Path $SandboxPath -Leaf) -ne 'AgentSandbox')) {
        Section "Summary"
        Write-Host "  $script:fails FAIL, $script:warns WARN." -ForegroundColor Red
        exit 1
    }

}

# --- 1. User exists and is not admin -----------------------------------------
Section "User account"
$u = Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue
if (-not $u) {
    Fail "User '$UserName' does not exist. Run Setup-AgentSandbox.ps1."
    # Nothing else is meaningful without the user; print summary and exit.
    Write-Host "`nAborting remaining checks." -ForegroundColor Red
    exit 1
}
Pass "User '$UserName' exists."

if (-not $u.Enabled) { Warn "Account is disabled - launcher won't work until enabled." }
else { Pass "Account is enabled." }

$adminMembers = Get-LocalGroupMember -SID $BuiltinAdministratorsSid -ErrorAction SilentlyContinue
if ($adminMembers | Where-Object { $_.SID -and ($_.SID.Value -eq $u.SID.Value) }) { Fail "'$UserName' is in Administrators - should be Standard only." }
else { Pass "Not a member of Administrators." }

$riskyGroups = foreach ($groupCheck in $RiskyGroupChecks) {
    $members = Get-LocalGroupMember -SID $groupCheck.Sid -ErrorAction SilentlyContinue
    if ($members | Where-Object { $_.SID -and ($_.SID.Value -eq $u.SID.Value) }) {
        $groupCheck.Description
    }
}
if ($riskyGroups) { Warn "Member of elevated/remote groups: $($riskyGroups -join ', ')" }
else { Pass "No risky group memberships." }

# --- 2. Account hardening -----------------------------------------------------
Section "Account hardening"
if ($u.PasswordExpires) { Warn "Password is set to expire - may break launcher unexpectedly." }
else { Pass "Password never expires." }

if ($u.UserMayChangePassword) { Warn "User may change own password (no self-service needed)." }
else { Pass "User cannot change own password." }

# Deny network + RDP logon rights (read via secedit export; needs elevation).
if ($isAdmin) {
    try {
        $sid = $u.SID.Value
        $tmp = Join-Path $env:TEMP "agent_win_sandbox_check_secpol.inf"
        secedit /export /cfg $tmp /areas USER_RIGHTS /quiet | Out-Null
        $pol = Get-Content $tmp
        Remove-Item $tmp -ErrorAction SilentlyContinue

        # secedit may record the account as *SID or by bare name - match either.
        $sidForm = [regex]::Escape("*$sid")
        $nameForm = "(^|[=,\s])$([regex]::Escape($UserName))([,\s]|$)"
        function Test-RightIncludesAccount {
            param([string]$Line, [string]$SidPattern, [string]$NamePattern)
            if (-not $Line) { return $false }
            $val = ($Line -split '=', 2)[1]
            return ($val -match $SidPattern) -or ($val -match $NamePattern)
        }

        foreach ($right in 'SeDenyNetworkLogonRight', 'SeDenyRemoteInteractiveLogonRight') {
            $line = $pol | Where-Object { $_ -match "^$right\s*=" }
            if (Test-RightIncludesAccount -Line $line -SidPattern $sidForm -NamePattern $nameForm) {
                Pass "$right includes the account."
            }
            else {
                Warn "$right does NOT include the account (run setup to apply)."
            }
        }
        # Sanity: interactive must NOT be denied, or the launcher breaks.
        $denyInteractive = $pol | Where-Object { $_ -match '^SeDenyInteractiveLogonRight\s*=' }
        if (Test-RightIncludesAccount -Line $denyInteractive -SidPattern $sidForm -NamePattern $nameForm) {
            Fail "Interactive logon is DENIED for the account - the launcher will not work."
        }
        else {
            Pass "Interactive logon is allowed (required by the launcher)."
        }
    }
    catch {
        Warn "Could not read user-rights policy: $($_.Exception.Message)"
    }
}
else {
    Warn "Skipped logon-rights checks (need elevation)."
}

# Hidden from login screen
$ualPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
$hidden = (Get-ItemProperty -Path $ualPath -Name $UserName -ErrorAction SilentlyContinue).$UserName
if ($hidden -eq 0) { Pass "Hidden from the login screen." }
else { Warn "Not hidden from the login screen (cosmetic)." }

# --- 4. Workspace ACLs --------------------------------------------------------
Section "Workspace permissions"
if (-not (Test-Path $SandboxPath)) {
    Fail "Sandbox path does not exist: $SandboxPath"
}
else {
    $installerSid = [string]$configTable['setup']['proxyOwnerSid']
    $workspaceIssue = Get-AgentSandboxWorkspaceIssue -Path $SandboxPath -InstallerSid $installerSid -RequireProvisionedAcl
    if ($workspaceIssue) {
        Fail "Workspace root is not as provisioned: $workspaceIssue Remove Agent Sandbox, then run setup again."
    }
    else {
        Pass "Workspace is a plain directory protected from deletion, renaming, relinking and permission changes by '$UserName'."
    }
    $acl = Get-Acl $SandboxPath
    $userAce = $acl.Access | Where-Object { (Get-IdentitySidValue -Identity $_.IdentityReference) -eq $u.SID.Value }
    if ($userAce | Where-Object { $_.FileSystemRights -match 'Modify|FullControl|Write' }) {
        Pass "'$UserName' has write access to workspace contents via inheritance."
    }
    else {
        Fail "'$UserName' lacks write access to the workspace - Claude can't edit code."
    }
}

# --- 5. Caller profile not world-readable ------------------------------------
Section "Your profile is not exposed"
$callingProfile = $env:USERPROFILE
$acl = Get-Acl $callingProfile
$risky = $acl.Access | Where-Object {
    $_.AccessControlType -eq 'Allow' -and
    $_.FileSystemRights -match 'Read|FullControl|Modify' -and
    (Test-IdentitySidIn -Identity $_.IdentityReference -SidValues $BroadReadSidValues)
}
if ($risky) {
    Fail "Your profile grants broad read access: $(($risky.IdentityReference | Sort-Object -Unique) -join ', '). Fix the profile ACL."
}
else {
    Pass "Profile not readable by Users/Everyone - '$UserName' is denied by default."
}

# --- 6. Installed scripts + tooling ------------------------------------------
Section "Installed scripts & toolchain"
$installRoot = Split-Path $ConfigFile -Parent
Test-AdminWriteOnlyPath -Path $installRoot -Description 'Program Files sandbox directory' -UserName $UserName

if (Test-Path $LauncherScript) {
    Pass "Launcher present: $LauncherScript"
    Test-AdminWriteOnlyPath -Path $LauncherScript -Description 'Launcher script' -UserName $UserName
}
else {
    Fail "Launcher missing: $LauncherScript - run setup."
}

if (Test-Path -LiteralPath $RemoveScript -PathType Leaf) {
    Pass "Removal script present: $RemoveScript"
    Test-AdminWriteOnlyPath -Path $RemoveScript -Description 'Removal script' -UserName $UserName
    Test-AdminOwner -Path $RemoveScript -Description 'Removal script'
}
else {
    Fail "Removal script missing: $RemoveScript"
}

if (Test-Path $LaunchAsExe) {
    Pass "launch-as present: $LaunchAsExe"
    Test-AdminWriteOnlyPath -Path (Split-Path -Path $LaunchAsExe -Parent) -Description 'launch-as installation directory' -UserName $UserName
    Test-AdminWriteOnlyPath -Path $LaunchAsExe -Description 'launch-as executable' -UserName $UserName
}
else {
    Fail "launch-as missing: $LaunchAsExe - run setup."
}

if (Test-Path $LaunchAsAdminExe) {
    Pass "launch-as administration tool present: $LaunchAsAdminExe"
    Test-AdminWriteOnlyPath -Path $LaunchAsAdminExe -Description 'launch-as administration tool' -UserName $UserName
}
else {
    Fail "launch-as administration tool missing: $LaunchAsAdminExe - run setup."
}
Test-LaunchAsBrokerService

Section "Network proxy and lock"
foreach ($component in @(
        [pscustomobject]@{ Description = 'wfp-lock'; Path = $WfpLockExe },
        [pscustomobject]@{ Description = 'allowproxy'; Path = $AllowProxyExe },
        [pscustomobject]@{ Description = 'exposure checker'; Path = (Join-Path $installRoot 'Test-AgentSandboxExposure.ps1') }
    )) {
    if (Test-Path -LiteralPath $component.Path -PathType Leaf) {
        Pass "$($component.Description) present: $($component.Path)"
        Test-AdminWriteOnlyPath -Path $component.Path -Description $component.Description -UserName $UserName
        if ($component.Description -ne 'exposure checker') {
            Test-AdminOwner -Path $component.Path -Description $component.Description
        }
    }
    else {
        Fail "$($component.Description) missing: $($component.Path)"
    }
}
Test-AdminWriteOnlyPath -Path $ToolsRoot -Description 'Network tools directory' -UserName $UserName
Test-AdminOwner -Path $ToolsRoot -Description 'Network tools directory'
$proxyStateRoot = $AllowProxyStateRoot
if (Test-Path -LiteralPath $proxyStateRoot -PathType Container) {
    Test-AdminOwner -Path $proxyStateRoot -Description 'Proxy state directory'
    $sandboxSid = (Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue).SID.Value
    $blockedWriterSids = @($sandboxSid, $BuiltinUsersSid.Value, $EveryoneSid.Value, $AuthenticatedUsersSid.Value)
    $writeMask = [Security.AccessControl.FileSystemRights]::Write -bor
    [Security.AccessControl.FileSystemRights]::Delete -bor
    [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
    [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [Security.AccessControl.FileSystemRights]::TakeOwnership
    $unsafeAce = @(Get-Acl -LiteralPath $proxyStateRoot).Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.PropagationFlags -notmatch 'InheritOnly' -and
        ($_.FileSystemRights -band $writeMask) -ne 0 -and
        (Test-IdentitySidIn -Identity $_.IdentityReference -SidValues $blockedWriterSids)
    }
    if ($unsafeAce) { Fail 'Proxy state directory allows AgentSandbox or a broad group to write.' }
    else { Pass 'Proxy state directory excludes AgentSandbox from write access.' }
}
else { Fail "Proxy state directory missing: $proxyStateRoot" }
if ((Test-Path -LiteralPath $AllowProxyExe -PathType Leaf) -and $proxyPort -ge 1 -and $proxyPort -le 65535) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $runtimeConfig = Join-Path $AllowProxyStateRoot "allowproxy.inline-$proxyPort.json"
    $proxyStatus = @(& $AllowProxyExe status -config $runtimeConfig 2>&1)
    if ($LASTEXITCODE -eq 0 -and ($proxyStatus -join ' ') -match "127\.0\.0\.1:$proxyPort(?!\d)") {
        Pass "Proxy running on 127.0.0.1:$proxyPort"
    }
    elseif ($u -and $identity.User.Value -eq $u.SID.Value) {
        $client = $null
        $reachable = $false
        try {
            $client = [Net.Sockets.TcpClient]::new()
            $connection = $client.ConnectAsync('127.0.0.1', $proxyPort)
            $reachable = $connection.Wait(2000) -and $client.Connected
        }
        catch { }
        finally { if ($client) { $client.Dispose() } }
        if ($reachable) {
            Warn 'Proxy port is reachable, but process identity is unavailable from the sandbox account.'
        }
        else {
            Fail "Proxy is not reachable on 127.0.0.1:$proxyPort"
        }
    }
    else {
        Fail "Proxy is not running on 127.0.0.1:$proxyPort"
    }
}
if ((Test-Path -LiteralPath $WfpLockExe -PathType Leaf) -and $proxyPort -ge 1 -and $proxyPort -le 65535) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (($u -and $identity.User.Value -eq $u.SID.Value) -or
        $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        & $WfpLockExe verify --user $UserName --allow $lockEndpoints
        if ($LASTEXITCODE -eq 0) { Pass "Network lock verified for '$UserName'" }
        else { Fail "Network lock verification failed for '$UserName'" }
    }
    else {
        Warn "Network lock verification requires '$UserName' or an elevated administrator token."
    }
}

if (Test-Path $InstalledCheckScript) {
    Pass "Installed checker present: $InstalledCheckScript"
    Test-AdminWriteOnlyPath -Path $InstalledCheckScript -Description 'Installed checker script' -UserName $UserName
}
else {
    Fail "Installed checker missing: $InstalledCheckScript - run setup."
}

$bootstrapDir = Split-Path $ShellInitScript -Parent
Test-AdminWriteOnlyPath -Path $bootstrapDir -Description 'Bootstrap directory' -UserName $UserName
foreach ($scriptArtifact in @(
        [pscustomobject]@{ Description = 'Shell initializer'; Path = $ShellInitScript },
        [pscustomobject]@{ Description = 'Developer Shell command'; Path = $DevShellScript },
        [pscustomobject]@{ Description = 'Claude command wrapper'; Path = $ClaudeWrapperScript },
        [pscustomobject]@{ Description = 'Copilot command wrapper'; Path = $CopilotWrapperScript }
    )) {
    if (Test-Path $scriptArtifact.Path) {
        Pass "$($scriptArtifact.Description) present: $($scriptArtifact.Path)"
        Test-AdminWriteOnlyPath -Path $scriptArtifact.Path -Description $scriptArtifact.Description -UserName $UserName
    }
    else {
        Fail "$($scriptArtifact.Description) missing: $($scriptArtifact.Path) - run setup."
    }
}

$pwshExe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell\7\pwsh.exe'
if (Test-Path $pwshExe -PathType Leaf) { Pass "PowerShell 7 found: $pwshExe" }
else { Fail "PowerShell 7 not found at $pwshExe." }

$vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path $vswhere) {
    $vsPath = & $vswhere -latest -property installationPath 2>$null
    if ($vsPath -and (Test-Path (Join-Path $vsPath 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll'))) {
        Pass "VS Developer Shell found: $vsPath"
    }
    else { Warn "VS found but DevShell module missing." }
}
else { Warn "vswhere not found - is Visual Studio installed machine-wide?" }

if (Get-Command git.exe -ErrorAction SilentlyContinue) { Pass "git on machine PATH." }
else { Warn "git not on machine PATH." }

# --- 7. Claude Code install location -----------------------------------------
# The boundary depends on AgentSandbox running ITS OWN per-user copy, not one
# from your profile or a machine-wide install: either of those could be picked
# up off the machine PATH, pulling binary/config from outside the sandbox.
Section "Claude Code install"
$expected = "C:\Users\$UserName\.local\bin\claude.exe"
$expectedCheckFailed = $false
try {
    $expectedExists = Test-Path -LiteralPath $expected -ErrorAction Stop
}
catch {
    $expectedExists = $false
    $expectedCheckFailed = $true
    Warn "Could not verify per-user Claude for ${UserName}: $expected ($($_.Exception.Message))"
}
if ($expectedExists) { Pass "Claude Code installed for ${UserName}: $expected" }
elseif (-not $expectedCheckFailed) { Warn "No per-user Claude for $UserName at $expected - run 'claude' inside Agent Sandbox." }

# Flag installs OUTSIDE the sandbox user that could leak in via machine PATH.
$leaks = @()

# Other user profiles (needs elevation to traverse other users' dirs).
if ($isAdmin) {
    Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne $UserName } |
    ForEach-Object {
        $p = Join-Path $_.FullName '.local\bin\claude.exe'
        if (Test-Path $p) { $leaks += $p }
    }
}
else {
    Warn "Skipped other-profile scan (need elevation) - may under-report leaks."
}

# Machine-wide / common locations.
foreach ($m in @(
        (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Claude\claude.exe'),
        (Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Claude\claude.exe'),
        (Join-Path ([IO.Path]::GetPathRoot([Environment]::SystemDirectory)) 'ProgramData\Claude\claude.exe')
    )) {
    if (Test-Path $m) { $leaks += $m }
}

# Anything resolvable on the check process's PATH that isn't the sandbox copy.
# (Resolves against you/admin, not AgentSandbox - catches machine/your-PATH leaks.)
$onPath = (Get-Command claude.exe -All -ErrorAction SilentlyContinue).Source |
Where-Object { $_ -and $_ -ne $expected }
if ($onPath) { $leaks += $onPath }

$leaks = $leaks | Sort-Object -Unique
if ($leaks) {
    Warn "Claude installed outside $UserName (could leak in via machine PATH):"
    $leaks | ForEach-Object { Warn "    $_" }
}
else {
    Pass "No Claude installs outside $UserName."
}

# --- 8. GitHub Copilot CLI install location ---------------------------------
Section "GitHub Copilot CLI install"
$expectedCopilot = "C:\Users\$UserName\.local\bin\copilot.exe"
try {
    if (Test-Path -LiteralPath $expectedCopilot -ErrorAction Stop) {
        Pass "GitHub Copilot CLI installed for ${UserName}: $expectedCopilot"
    }
    else {
        Warn "No per-user GitHub Copilot CLI for $UserName at $expectedCopilot - run 'copilot' inside Agent Sandbox."
    }
}
catch {
    Warn "Could not verify per-user GitHub Copilot CLI for ${UserName}: $expectedCopilot ($($_.Exception.Message))"
}

# --- 9. Claude Code managed policy -------------------------------------------
Section "Claude Code managed policy"
if (-not (Test-Path $ManagedSettings)) {
    Warn "File-based managed settings not found: $ManagedSettings - run setup and choose managed settings deployment."
}
else {
    Pass "File-based policy present: $ManagedSettings"
    Test-ManagedPolicyContent -Description 'File-based policy' -JsonText (Get-Content $ManagedSettings -Raw)

    # Policy location should be admin-write-only.
    $policyDir = Split-Path $ManagedSettings -Parent
    Test-AdminWriteOnlyPath -Path $policyDir -Description 'ClaudeCode policy directory' -UserName $UserName
    Test-AdminWriteOnlyPath -Path $ManagedSettings -Description 'Policy file' -UserName $UserName
}

$registryPolicy = $null
try {
    $registryPolicy = (Get-ItemProperty -Path $ManagedSettingsRegistryPath -Name $ManagedSettingsRegistryValue -ErrorAction SilentlyContinue).$ManagedSettingsRegistryValue
}
catch {
    Warn "Could not read HKLM managed settings registry policy: $($_.Exception.Message)"
}

if ([string]::IsNullOrWhiteSpace($registryPolicy)) {
    Info "No HKLM registry policy found at $ManagedSettingsRegistryPath\$ManagedSettingsRegistryValue."
}
else {
    Pass "HKLM registry policy present: $ManagedSettingsRegistryPath\$ManagedSettingsRegistryValue"
    Info "HKLM policy has higher precedence than the file-based managed settings."
    Test-ManagedPolicyContent -Description 'HKLM registry policy' -JsonText $registryPolicy
}

# --- Summary ------------------------------------------------------------------
Section "Summary"
if ($script:fails -eq 0 -and $script:warns -eq 0) {
    Write-Host "  All checks passed." -ForegroundColor Green
}
else {
    Write-Host "  $script:fails FAIL, $script:warns WARN." -ForegroundColor $(if ($script:fails) { 'Red' }else { 'Yellow' })
}
exit ([int]($script:fails -gt 0))
