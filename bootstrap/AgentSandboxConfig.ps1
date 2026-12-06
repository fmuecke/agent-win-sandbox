# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of agent-win-sandbox: https://github.com/fmuecke/agent-win-sandbox

# Shared configuration functions. Dot-sourced by setup, Apply-Config, the
# launcher, the shell initializer, and the checker.
#
# config.json holds the user settings (workspace, proxy, directEndpoints) and a
# generated 'setup' section. Settings are validated strictly: unknown or
# duplicate keys are rejected so a typo cannot silently drop a restriction.

$AgentSandboxSettingKeys = @('workspace', 'proxy', 'directEndpoints')
$AgentSandboxProxyKeys = @('port', 'allowedHosts')
$AgentSandboxEndpointKeys = @('endpoint', 'label')
$AgentSandboxMaxLockEndpoints = 32    # wfp-lock policy limit

# --- Reading ------------------------------------------------------------------
function Assert-AgentSandboxUniqueJsonKeys {
    param([System.Text.Json.JsonElement]$Element, [string]$Path)

    if ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
        $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($property in $Element.EnumerateObject()) {
            if (-not $keys.Add($property.Name)) {
                throw "Duplicate config key: $Path$($property.Name)"
            }
            Assert-AgentSandboxUniqueJsonKeys -Element $property.Value -Path "$Path$($property.Name)."
        }
    }
    elseif ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
        foreach ($item in $Element.EnumerateArray()) {
            Assert-AgentSandboxUniqueJsonKeys -Element $item -Path $Path
        }
    }
}

function Read-AgentSandboxConfig {
    param([string]$Path)

    $item = Get-Item -LiteralPath $Path -Force
    if ($item.LinkType -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing to read linked config: $Path"
    }
    $text = Get-Content -LiteralPath $Path -Raw
    $document = [System.Text.Json.JsonDocument]::Parse($text)
    try { Assert-AgentSandboxUniqueJsonKeys -Element $document.RootElement -Path '' }
    finally { $document.Dispose() }
    $config = $text | ConvertFrom-Json -AsHashtable
    if ($config -isnot [Collections.IDictionary]) {
        throw "Config must be a JSON object: $Path"
    }
    return $config
}

# --- Merging ------------------------------------------------------------------
# Objects merge key by key; lists and values in Override replace those in Base.
function Merge-AgentSandboxSettings {
    param([Collections.IDictionary]$Base, [Collections.IDictionary]$Override)

    $result = [ordered]@{}
    foreach ($key in $Base.Keys) { $result[$key] = $Base[$key] }
    foreach ($key in $Override.Keys) {
        if ($result[$key] -is [Collections.IDictionary] -and $Override[$key] -is [Collections.IDictionary]) {
            $result[$key] = Merge-AgentSandboxSettings -Base $result[$key] -Override $Override[$key]
        }
        else {
            $result[$key] = $Override[$key]
        }
    }
    return $result
}

function Get-AgentSandboxSettings {
    param([Collections.IDictionary]$Config)

    $settings = [ordered]@{}
    foreach ($key in $Config.Keys) {
        if ($key -cne 'setup') { $settings[$key] = $Config[$key] }
    }
    return $settings
}

# --- Validation ---------------------------------------------------------------
function Test-AgentSandboxInteger {
    param($Value, [int]$Minimum, [int]$Maximum)

    return ($Value -is [int] -or $Value -is [long]) -and $Value -ge $Minimum -and $Value -le $Maximum
}

function Assert-AgentSandboxKeys {
    param([Collections.IDictionary]$Object, [string[]]$Allowed, [string]$Name)

    foreach ($key in $Object.Keys) {
        if ($key -cnotin $Allowed) {
            throw "Unknown $Name setting '$key'. Allowed: $($Allowed -join ', ')."
        }
    }
    foreach ($key in $Allowed) {
        if (-not $Object.Contains($key)) {
            throw "Missing $Name setting '$key'."
        }
    }
}

# Returns the normalized endpoint, e.g. '10.0.0.5:1433' or '[2001:db8::5]:443'.
function ConvertTo-AgentSandboxEndpoint {
    param([string]$Endpoint)

    if ($Endpoint -match '^\[(?<ip>[0-9A-Fa-f:.]+)\]:(?<port>\d{1,5})$') {
        $family = [Net.Sockets.AddressFamily]::InterNetworkV6
    }
    elseif ($Endpoint -match '^(?<ip>\d{1,3}(\.\d{1,3}){3}):(?<port>\d{1,5})$') {
        $family = [Net.Sockets.AddressFamily]::InterNetwork
    }
    else {
        throw "Endpoint '$Endpoint' must be <ipv4>:<port> or [<ipv6>]:<port>; host names are not allowed."
    }
    $port = [int]$Matches.port
    $address = $null
    if (-not [Net.IPAddress]::TryParse($Matches.ip, [ref]$address) -or $address.AddressFamily -ne $family) {
        throw "Endpoint '$Endpoint' has an invalid IP address."
    }
    if ($port -lt 1 -or $port -gt 65535) {
        throw "Endpoint '$Endpoint' has an invalid port."
    }
    if ($address.IsIPv4MappedToIPv6) {
        $address = $address.MapToIPv4()
    }
    if ($address.Equals([Net.IPAddress]::Any) -or $address.Equals([Net.IPAddress]::IPv6Any)) {
        throw "Endpoint '$Endpoint' is a wildcard address."
    }
    if ($address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) {
        return "[$address]:$port"
    }
    return "${address}:$port"
}

# Throws on invalid settings. Returns warnings that setup and Apply-Config show.
function Test-AgentSandboxSettings {
    param([Collections.IDictionary]$Settings)

    $warnings = [Collections.Generic.List[string]]::new()
    Assert-AgentSandboxKeys -Object $Settings -Allowed $AgentSandboxSettingKeys -Name 'top-level'

    $workspace = $Settings['workspace']
    if ($workspace -isnot [string] -or $workspace -notmatch '^[A-Za-z]:\\') {
        throw "workspace must be an absolute local path such as C:\AgentSandbox."
    }
    if ((Split-Path -Path $workspace -Leaf) -cne 'AgentSandbox') {
        throw "workspace must end in the directory name 'AgentSandbox': $workspace"
    }

    $proxy = $Settings['proxy']
    if ($proxy -isnot [Collections.IDictionary]) { throw 'proxy must be an object.' }
    Assert-AgentSandboxKeys -Object $proxy -Allowed $AgentSandboxProxyKeys -Name 'proxy'
    if (-not (Test-AgentSandboxInteger -Value $proxy['port'] -Minimum 1 -Maximum 65535)) {
        throw 'proxy.port must be an integer from 1 to 65535.'
    }
    if ($proxy['allowedHosts'] -isnot [array]) { throw 'proxy.allowedHosts must be a list.' }
    foreach ($hostEntry in $proxy['allowedHosts']) {
        if ($hostEntry -isnot [string] -or $hostEntry -notmatch '^\S+:(\d{1,5})$' -or
            [int]$Matches[1] -lt 1 -or [int]$Matches[1] -gt 65535) {
            throw "proxy.allowedHosts entry '$hostEntry' must be <host>:<port>."
        }
    }

    $proxyEndpoint = "127.0.0.1:$($proxy['port'])"
    if ($Settings['directEndpoints'] -isnot [array]) { throw 'directEndpoints must be a list.' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $Settings['directEndpoints']) {
        if ($entry -isnot [Collections.IDictionary]) {
            throw 'Each directEndpoints entry must be an object with endpoint and label.'
        }
        Assert-AgentSandboxKeys -Object $entry -Allowed $AgentSandboxEndpointKeys -Name 'directEndpoints'
        $label = $entry['label']
        if ($label -isnot [string] -or [string]::IsNullOrWhiteSpace($label) -or $label -match '[\r\n]') {
            throw "directEndpoints entry '$($entry['endpoint'])' needs a one-line label."
        }
        $endpoint = ConvertTo-AgentSandboxEndpoint -Endpoint ([string]$entry['endpoint'])
        if ($endpoint -eq $proxyEndpoint) {
            throw "directEndpoints entry '$endpoint' is the proxy endpoint, which is always allowed."
        }
        if (-not $seen.Add($endpoint)) {
            throw "directEndpoints lists '$endpoint' more than once."
        }
        $ip = [Net.IPAddress]::Parse(($endpoint -replace ':\d+$', '').Trim('[', ']'))
        if ([Net.IPAddress]::IsLoopback($ip)) {
            $warnings.Add("Direct endpoint $endpoint ($label) exposes a local service on this machine to the agent.")
        }
    }
    if ($seen.Count + 1 -gt $AgentSandboxMaxLockEndpoints) {
        throw "Too many directEndpoints: the network lock holds at most $AgentSandboxMaxLockEndpoints endpoints including the proxy."
    }

    return , $warnings.ToArray()
}

# --- Workspace ----------------------------------------------------------------
# Setup changes the workspace ACL elevated, so no one but administrators and the
# installing user may be able to replace a folder above the workspace with a
# link. AgentSandbox cannot delete, rename, relink or re-permission the workspace
# itself; the launcher refuses it if it has become a link.
$AgentSandboxWorkspaceAdminSids = @(
    'S-1-5-32-544',    # Administrators
    'S-1-5-18',        # SYSTEM
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'    # TrustedInstaller, owns C:\
)
# DeleteSubdirectoriesAndFiles on a folder allows deleting or renaming its
# entries, such as the workspace below it.
$AgentSandboxControlRights = [Security.AccessControl.FileSystemRights]'Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
$AgentSandboxGenericAllRight = 0x10000000
# File creation and WriteData share an access bit. Either that bit or
# WriteAttributes permits setting a reparse point on the directory itself.
$AgentSandboxWorkspaceRootAccess = [Security.AccessControl.FileSystemRights]'ReadAndExecute, CreateDirectories, Synchronize'
$AgentSandboxWorkspaceReparseRights = [Security.AccessControl.FileSystemRights]'WriteData, WriteAttributes'
# Any change to an admin-only directory or its entries.
$AgentSandboxWriteRights = [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
$AgentSandboxGenericWriteRights = 0x50000000    # GENERIC_ALL | GENERIC_WRITE

# Returns why an untrusted principal holds any of $Rights on the object behind
# $Acl, or $null.
function Get-AgentSandboxControlAceIssue {
    param(
        [Security.AccessControl.FileSystemSecurity]$Acl,
        [string[]]$TrustedSids,
        [string]$Path,
        [Security.AccessControl.FileSystemRights]$Rights = $AgentSandboxControlRights,
        [int64]$GenericRights = $AgentSandboxGenericAllRight
    )

    foreach ($rule in $Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $TrustedSids) { continue }
        if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if (($rule.FileSystemRights -band $Rights) -or ([int64]$rule.FileSystemRights -band $GenericRights)) {
            try { $account = $rule.IdentityReference.Translate([Security.Principal.NTAccount]).Value }
            catch { $account = $rule.IdentityReference.Value }
            return "$account can change $Path or its entries."
        }
    }
    return $null
}

# Returns why $Path is not a plain directory (with -File, a plain file) that
# only administrators own and can change, or $null.
function Get-AgentSandboxAdminItemIssue {
    param([string]$Path, [switch]$File, [string]$FileCreatorSid)

    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($item.PSIsContainer -eq [bool]$File)) {
        return "$Path is not a plain $(if ($File) { 'file' } else { 'directory' })."
    }
    $acl = Get-Acl -LiteralPath $Path
    $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($ownerSid -notin $AgentSandboxWorkspaceAdminSids) { return "$Path is owned by $ownerSid." }
    if ($FileCreatorSid) {
        # The proxy launcher may create files beside its protected executable.
        $create = [Security.AccessControl.FileSystemRights]::CreateFiles
        $issue = Get-AgentSandboxControlAceIssue -Acl $acl -TrustedSids $AgentSandboxWorkspaceAdminSids -Path $Path `
            -Rights ($AgentSandboxWriteRights -band -bnot $create) -GenericRights $AgentSandboxGenericWriteRights
        if ($issue) { return $issue }
        return Get-AgentSandboxControlAceIssue -Acl $acl -TrustedSids ($AgentSandboxWorkspaceAdminSids + $FileCreatorSid) `
            -Path $Path -Rights $create
    }
    return Get-AgentSandboxControlAceIssue -Acl $acl -TrustedSids $AgentSandboxWorkspaceAdminSids -Path $Path `
        -Rights $AgentSandboxWriteRights -GenericRights $AgentSandboxGenericWriteRights
}

# Replaces $Destination with an admin-owned file that has its final protected
# ACL from the start: the content is staged beside it and renamed over the old
# file in one step, so a failure leaves the old file intact. No ACL, owner or
# link of the old file carries over. Use only in admin-only directories.
function Install-AgentSandboxProtectedFile {
    param([string]$Destination, [string]$Source, [string]$Content, [ValidateSet('R', 'RX')][string]$UsersRights)

    $existing = Get-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
    if ($existing -and (($existing.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $existing.PSIsContainer)) {
        throw "Refusing to replace linked path or directory: $Destination"
    }
    $bytes = if ($Source) { [IO.File]::ReadAllBytes($Source) }
    else { [Text.UTF8Encoding]::new($false).GetBytes($Content + [Environment]::NewLine) }
    $security = [Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm("O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;$(@{ R = 'FR'; RX = 'FRFX' }[$UsersRights]);;;BU)")
    $staged = Join-Path (Split-Path $Destination -Parent) ".$(Split-Path $Destination -Leaf).$([guid]::NewGuid().ToString('N')).tmp"
    try {
        $stream = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($staged), [IO.FileMode]::CreateNew,
            [Security.AccessControl.FileSystemRights]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough, $security)
        try { $stream.Write($bytes, 0, $bytes.Length) }
        finally { $stream.Dispose() }
        if ($existing.Attributes -band [IO.FileAttributes]::ReadOnly) {
            $existing.Attributes = $existing.Attributes -bxor [IO.FileAttributes]::ReadOnly
        }
        [IO.File]::Move($staged, $Destination, $true)
    }
    finally {
        if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Force }
    }
}

# Validates the owner and DACL from a path preflight or the handle setup uses.
function Get-AgentSandboxWorkspaceAclIssue {
    param(
        [Security.AccessControl.DirectorySecurity]$Acl,
        [string]$Path,
        [string]$InstallerSid,
        [switch]$Ancestor,
        [switch]$RequireProvisionedAcl,
        [string]$LegacySandboxSid
    )

    $trustedSids = @($AgentSandboxWorkspaceAdminSids) + $InstallerSid
    $ownerSid = $Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($ownerSid -notin $trustedSids) {
        return "$Path is owned by $ownerSid, not by an administrator or the installing user."
    }

    $rights = $AgentSandboxControlRights
    $genericRights = $AgentSandboxGenericAllRight
    if ($Ancestor) {
        if (-not (Split-Path -Path $Path -Parent)) {
            # A volume root cannot be deleted or renamed, so DELETE on it is harmless.
            $rights = $rights -band -bnot [Security.AccessControl.FileSystemRights]::Delete
        }
    }
    elseif ($RequireProvisionedAcl) {
        $rights = $rights -bor $AgentSandboxWorkspaceReparseRights
        $genericRights = $AgentSandboxGenericWriteRights
        if (-not $Acl.AreAccessRulesProtected) {
            return "$Path inherits permissions from its parent instead of the permissions setup writes."
        }
        if ($LegacySandboxSid) {
            # Only the existing sandbox account may have the old root rights.
            # In particular, a preexisting WRITE_DAC or WRITE_OWNER handle
            # could undo the migration, even after the ACL is replaced.
            $aclRights = [Security.AccessControl.FileSystemRights]'ChangePermissions, TakeOwnership'
            $issue = Get-AgentSandboxControlAceIssue -Acl $Acl -TrustedSids $trustedSids -Path $Path -Rights $aclRights
            if ($issue) { return $issue }
            $trustedSids += $LegacySandboxSid
        }
    }
    else {
        # Older Modify grants can be reset. A handle that can change the DACL
        # or take ownership would retain those rights after the reset.
        $rights = [Security.AccessControl.FileSystemRights]'ChangePermissions, TakeOwnership'
    }
    return Get-AgentSandboxControlAceIssue -Acl $Acl -TrustedSids $trustedSids -Path $Path -Rights $rights -GenericRights $genericRights
}

# Returns why the workspace path is unsafe, or $null. Every existing folder on
# the path must be a plain directory owned by an administrator or the installing
# user. Only they may re-permission or take ownership of the workspace, and
# only they may also delete or rename a folder above it or its entries.
# -AllowMissing accepts a workspace that does not exist yet.
# -RequireProvisionedAcl also checks the root DACL is protected and denies
# control of the root itself, including the rights to set a reparse point.
# -LegacySandboxSid tolerates the old root grant only for its migration.
function Get-AgentSandboxWorkspaceIssue {
    param(
        [string]$Path,
        [string]$InstallerSid,
        [switch]$AllowMissing,
        [switch]$RequireProvisionedAcl,
        [string]$LegacySandboxSid
    )

    $fullPath = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    for ($current = $fullPath; $current; $current = Split-Path -Path $current -Parent) {
        # Only "not found" means missing; any other lookup error fails the check.
        try { $attributes = [IO.File]::GetAttributes($current) }
        catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
            if (-not $AllowMissing) { return "$current does not exist." }
            continue
        }
        catch { return "Cannot inspect ${current}: $($_.Exception.Message)" }
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
            return "$current is a link; the workspace must be a plain directory with no linked parent."
        }
        if (-not ($attributes -band [IO.FileAttributes]::Directory)) { return "$current is not a directory." }
        try { $acl = Get-Acl -LiteralPath $current -ErrorAction Stop }
        catch { return "Cannot read the permissions of ${current}: $($_.Exception.Message)" }
        $issue = Get-AgentSandboxWorkspaceAclIssue -Acl $acl -InstallerSid $InstallerSid -Path $current `
            -Ancestor:($current -ne $fullPath) -RequireProvisionedAcl:$RequireProvisionedAcl -LegacySandboxSid $LegacySandboxSid
        if ($issue) { return $issue }
    }
    return $null
}

# --- Derived values -----------------------------------------------------------
function Get-AgentSandboxProxyJson {
    param([Collections.IDictionary]$Settings, [string]$StateRoot)

    return ([ordered]@{
        port             = [int]$Settings.proxy.port
        logfile          = Join-Path $StateRoot 'allowproxy.log'
        loglevel         = 'info'
        privateaddresses = 'deny'
        allowed          = @($Settings.proxy.allowedHosts)
    } | ConvertTo-Json -Depth 4 -Compress)
}

# ArgumentList preserves JSON quotes even on PowerShell 7.0-7.2 and when the
# caller selects legacy native argument passing.
function Invoke-AgentSandboxProxy {
    param([string]$Exe, [string]$Operation, [string]$ConfigJson)

    $startInfo = [Diagnostics.ProcessStartInfo]::new($Exe)
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    foreach ($argument in $Operation, '-config-json', $ConfigJson) {
        $startInfo.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($startInfo)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $global:LASTEXITCODE = $process.ExitCode
        foreach ($output in $stdout.Result, $stderr.Result) {
            if ($output) { $output.TrimEnd() }
        }
    }
    finally { $process.Dispose() }
}

# Ends every proxy process started from $Exe, including one on a previous port.
# Runs nothing and reads none of the launcher-writable runtime files, so it is
# safe elevated. The proxy treats its leftover pid file as stale at next start.
function Stop-AgentSandboxProxyProcess {
    param([string]$Exe)

    $proxies = @(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($Exe)) -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -eq $Exe })
    $proxies | Stop-Process -Force
    $proxies | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
    return $proxies.Count
}

# The network lock allows the local proxy plus the configured direct endpoints.
function Get-AgentSandboxLockEndpoints {
    param([Collections.IDictionary]$Settings)

    $endpoints = @("127.0.0.1:$($Settings['proxy']['port'])")
    foreach ($entry in $Settings['directEndpoints']) {
        $endpoints += ConvertTo-AgentSandboxEndpoint -Endpoint ([string]$entry['endpoint'])
    }
    return $endpoints -join ','
}

# Detects settings edited after Apply-Config. Top-level keys are sorted; nested
# order follows the file, so reordering nested keys also requires Apply-Config.
function Get-AgentSandboxSettingsHash {
    param([Collections.IDictionary]$Config)

    $settings = [ordered]@{}
    foreach ($key in ($Config.Keys | Where-Object { $_ -cne 'setup' } | Sort-Object -CaseSensitive)) {
        $settings[$key] = $Config[$key]
    }
    $json = ConvertTo-Json -InputObject $settings -Depth 10 -Compress
    $hash = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($json))
    return [Convert]::ToHexString($hash)
}
