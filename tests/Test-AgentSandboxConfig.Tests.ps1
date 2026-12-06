# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of agent-win-sandbox: https://github.com/fmuecke/agent-win-sandbox

#Requires -Version 7.0

# Exercise the shared configuration functions. No host changes.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\bootstrap\AgentSandboxConfig.ps1')

$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ("agent-sandbox-config-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixtureRoot | Out-Null

function Read-Fixture {
    param([string]$Json)

    $path = Join-Path $fixtureRoot 'config.json'
    Set-Content -LiteralPath $path -Value $Json -Encoding utf8NoBOM
    return Read-AgentSandboxConfig -Path $path
}

function Get-ValidSettings {
    return Read-AgentSandboxConfig -Path (Join-Path $PSScriptRoot '..\config\agent-sandbox.json')
}

function Assert-Rejected {
    param([string]$Name, [scriptblock]$Action, [string]$Pattern)

    try { & $Action }
    catch {
        if ($_.Exception.Message -notmatch $Pattern) {
            throw "$Name : wrong error: $($_.Exception.Message)"
        }
        Write-Output "PASS: rejects $Name"
        return
    }
    throw "$Name : was accepted."
}

try {
    # The shipped defaults are valid and lock only the proxy endpoint.
    $defaults = Get-ValidSettings
    $warnings = Test-AgentSandboxSettings -Settings $defaults
    if ($warnings.Count -ne 0) { throw 'Defaults produce warnings.' }
    if ((Get-AgentSandboxLockEndpoints -Settings $defaults) -ne '127.0.0.1:8080') { throw 'Default lock endpoints are wrong.' }
    Write-Output 'PASS: defaults'

    # Duplicate keys would otherwise resolve last-wins and hide an entry.
    Assert-Rejected 'duplicate key' { Read-Fixture '{"proxy":{"port":1,"port":2}}' } 'Duplicate config key: proxy\.port'
    Assert-Rejected 'case-variant key' { Read-Fixture '{"workspace":"a","Workspace":"b"}' } 'Duplicate config key'

    # Merge: objects merge by key; lists replace; omitted keys keep their value.
    $override = Read-Fixture '{"proxy":{"allowedHosts":["example.com:443"]},"directEndpoints":[{"endpoint":"10.0.0.5:1433","label":"Database server"}]}'
    $merged = Merge-AgentSandboxSettings -Base $defaults -Override $override
    if ($merged.proxy.port -ne 8080 -or ($merged.proxy.allowedHosts -join ',') -ne 'example.com:443' -or
        $merged.workspace -ne 'C:\AgentSandbox') {
        throw 'Merge did not replace lists and keep omitted keys.'
    }
    if ($defaults.proxy.allowedHosts.Count -ne 6) { throw 'Merge modified its base.' }
    $null = Test-AgentSandboxSettings -Settings $merged
    if ((Get-AgentSandboxLockEndpoints -Settings $merged) -ne '127.0.0.1:8080,10.0.0.5:1433') { throw 'Merged lock endpoints are wrong.' }
    Write-Output 'PASS: merge'

    # Endpoint normalization.
    foreach ($case in @(
            @('10.0.0.5:1433', '10.0.0.5:1433'),
            @('[2001:DB8:0:0::5]:443', '[2001:db8::5]:443'),
            @('[::ffff:10.0.0.5]:22', '10.0.0.5:22')
        )) {
        $actual = ConvertTo-AgentSandboxEndpoint -Endpoint $case[0]
        if ($actual -cne $case[1]) { throw "Endpoint $($case[0]) normalized to $actual." }
    }
    Write-Output 'PASS: endpoint normalization'

    $endpointCases = [ordered]@{
        'host name'      = @('db.example.com:1433', 'host names are not allowed')
        'IPv4 shorthand' = @('10.5:1433', 'host names are not allowed')
        'missing port'   = @('10.0.0.5', 'host names are not allowed')
        'port zero'      = @('10.0.0.5:0', 'invalid port')
        'port too large' = @('10.0.0.5:65536', 'invalid port')
        'bad octet'      = @('10.0.0.256:22', 'invalid IP')
        'IPv6 zone id'   = @('[fe80::1%3]:22', 'host names are not allowed')
        'IPv4 wildcard'  = @('0.0.0.0:22', 'wildcard')
        'IPv6 wildcard'  = @('[::]:22', 'wildcard')
    }
    foreach ($name in $endpointCases.Keys) {
        $endpoint, $pattern = $endpointCases[$name]
        Assert-Rejected $name { ConvertTo-AgentSandboxEndpoint -Endpoint $endpoint } $pattern
    }

    # Settings validation.
    $settingCases = [ordered]@{
        'unknown top-level key'  = @( { param($s) $s.directEndpoint = @() }, "Unknown top-level setting 'directEndpoint'")
        'missing key'            = @( { param($s) $s.Remove('directEndpoints') }, "Missing top-level setting 'directEndpoints'")
        'setup in settings'      = @( { param($s) $s.setup = @{} }, "Unknown top-level setting 'setup'")
        'relative workspace'     = @( { param($s) $s.workspace = 'AgentSandbox' }, 'absolute local path')
        'UNC workspace'          = @( { param($s) $s.workspace = '\\server\share\AgentSandbox' }, 'absolute local path')
        'workspace name'         = @( { param($s) $s.workspace = 'C:\Work' }, "directory name 'AgentSandbox'")
        'unknown proxy key'      = @( { param($s) $s.proxy.privateAddresses = 'allow' }, "Unknown proxy setting 'privateAddresses'")
        'string port'            = @( { param($s) $s.proxy.port = '8080' }, 'proxy.port')
        'port out of range'      = @( { param($s) $s.proxy.port = 70000 }, 'proxy.port')
        'host list not a list'   = @( { param($s) $s.proxy.allowedHosts = 'example.com:443' }, 'must be a list')
        'host without port'      = @( { param($s) $s.proxy.allowedHosts = @('example.com') }, '<host>:<port>')
        'endpoint without label' = @( { param($s) $s.directEndpoints = @(@{ endpoint = '10.0.0.5:22' }) }, "Missing directEndpoints setting 'label'")
        'blank label'            = @( { param($s) $s.directEndpoints = @(@{ endpoint = '10.0.0.5:22'; label = ' ' }) }, 'one-line label')
        'multi-line label'       = @( { param($s) $s.directEndpoints = @(@{ endpoint = '10.0.0.5:22'; label = "a`nb" }) }, 'one-line label')
        'proxy as endpoint'      = @( { param($s) $s.directEndpoints = @(@{ endpoint = '127.0.0.1:8080'; label = 'proxy' }) }, 'proxy endpoint')
        'duplicate endpoint'     = @( { param($s) $s.directEndpoints = @(@{ endpoint = '10.0.0.5:22'; label = 'a' }, @{ endpoint = '[::ffff:10.0.0.5]:22'; label = 'b' }) }, 'more than once')
        'too many endpoints'     = @( { param($s) $s.directEndpoints = @(1..32 | ForEach-Object { @{ endpoint = "10.0.0.$($_):22"; label = 'host' } }) }, 'at most 32')
    }
    foreach ($name in $settingCases.Keys) {
        $mutate, $pattern = $settingCases[$name]
        $settings = Get-ValidSettings
        & $mutate $settings
        Assert-Rejected $name { Test-AgentSandboxSettings -Settings $settings } $pattern
    }

    # 31 direct endpoints plus the proxy fill the lock exactly.
    $settings = Get-ValidSettings
    $settings.directEndpoints = @(1..31 | ForEach-Object { @{ endpoint = "10.0.0.$($_):22"; label = 'host' } })
    $null = Test-AgentSandboxSettings -Settings $settings
    Write-Output 'PASS: endpoint limit'

    # Loopback endpoints are allowed but widen access, so they warn.
    $settings = Get-ValidSettings
    $settings.directEndpoints = @(@{ endpoint = '127.0.0.1:5432'; label = 'Local database' }, @{ endpoint = '[::1]:6379'; label = 'Local cache' })
    $warnings = Test-AgentSandboxSettings -Settings $settings
    if ($warnings.Count -ne 2 -or $warnings[0] -notmatch 'Local database') { throw 'Loopback endpoints did not warn.' }
    Write-Output 'PASS: loopback warning'

    # The hash ignores the generated setup section and formatting, but sees setting changes.
    $config = Read-Fixture '{"workspace":"C:\\AgentSandbox","proxy":{"port":8080,"allowedHosts":[]},"directEndpoints":[],"setup":{"version":"1"}}'
    $reformatted = Read-Fixture "{`n  `"directEndpoints`": [],`n  `"workspace`": `"C:\\AgentSandbox`",`n  `"proxy`": { `"port`": 8080, `"allowedHosts`": [] },`n  `"setup`": { `"version`": `"2`" }`n}"
    $changed = Read-Fixture '{"workspace":"C:\\AgentSandbox","proxy":{"port":8081,"allowedHosts":[]},"directEndpoints":[],"setup":{"version":"1"}}'
    if ((Get-AgentSandboxSettingsHash -Config $config) -ne (Get-AgentSandboxSettingsHash -Config $reformatted)) {
        throw 'Hash depends on formatting, top-level order, or setup metadata.'
    }
    if ((Get-AgentSandboxSettingsHash -Config $config) -eq (Get-AgentSandboxSettingsHash -Config $changed)) {
        throw 'Hash missed a settings change.'
    }
    Write-Output 'PASS: settings hash'

    # Validate the root ACL with synthetic descriptors. No filesystem permissions change.
    $installerSid = 'S-1-5-21-1-2-3-1001'
    $sandboxSid = 'S-1-5-21-1-2-3-1002'
    $rootSecurity = [Security.AccessControl.DirectorySecurity]::new()
    $rootAccess = '0x{0:x}' -f [int]$AgentSandboxWorkspaceRootAccess
    $rootSecurity.SetSecurityDescriptorSddlForm("O:${installerSid}D:P(A;;$rootAccess;;;$sandboxSid)(A;OICIIO;0x1301bf;;;$sandboxSid)")
    $workspaceAclArgs = @{ Acl = $rootSecurity; Path = 'C:\AgentSandbox'; InstallerSid = $installerSid }
    $issue = Get-AgentSandboxWorkspaceAclIssue @workspaceAclArgs -RequireProvisionedAcl
    if ($issue) { throw "Provisioned root rights were rejected: $issue" }
    if (-not ($AgentSandboxWorkspaceRootAccess -band [Security.AccessControl.FileSystemRights]::CreateDirectories)) {
        throw 'The sandbox account must be able to create directories under the workspace root.'
    }
    foreach ($access in '0x2', '0x100', '0x40000000', '0x10000') {
        $rootSecurity.SetSecurityDescriptorSddlForm("O:${installerSid}D:P(A;;$access;;;$sandboxSid)")
        if (-not (Get-AgentSandboxWorkspaceAclIssue @workspaceAclArgs -RequireProvisionedAcl)) {
            throw "Unexpected root access was accepted: $access"
        }
    }
    $rootSecurity.SetSecurityDescriptorSddlForm("O:${installerSid}D:P(A;OICI;0x1301bf;;;$sandboxSid)")
    if ((Get-AgentSandboxWorkspaceAclIssue @workspaceAclArgs -RequireProvisionedAcl) -cne "$sandboxSid can change C:\AgentSandbox or its entries." -or
        (Get-AgentSandboxWorkspaceAclIssue @workspaceAclArgs -RequireProvisionedAcl -LegacySandboxSid $sandboxSid)) {
        throw 'Only root migration may accept the legacy Modify grant. Report its SID if the account is unresolved.'
    }
    $usersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $usersName = $usersSid.Translate([Security.Principal.NTAccount]).Value
    $rootSecurity.SetSecurityDescriptorSddlForm("O:${installerSid}D:P(A;;0x2;;;BU)")
    if ((Get-AgentSandboxWorkspaceAclIssue @workspaceAclArgs -RequireProvisionedAcl) -cne "$usersName can change C:\AgentSandbox or its entries.") {
        throw 'Workspace ACL errors must report the account name when Windows can resolve it.'
    }
    foreach ($ace in "(A;;WD;;;$sandboxSid)", '(A;;0x2;;;BU)') {
        $rootSecurity.SetSecurityDescriptorSddlForm("O:${installerSid}D:P(A;OICI;0x1301bf;;;$sandboxSid)$ace")
        if (-not (Get-AgentSandboxWorkspaceAclIssue @workspaceAclArgs -RequireProvisionedAcl -LegacySandboxSid $sandboxSid)) {
            throw 'Legacy root migration accepted an unrelated effective write or a permission-changing grant.'
        }
    }
    $rootSecurity.SetSecurityDescriptorSddlForm("O:${sandboxSid}D:P(A;;FA;;;BA)")
    if ((Get-AgentSandboxWorkspaceAclIssue @workspaceAclArgs) -notmatch 'owned by') {
        throw 'Workspace adoption accepted an untrusted owner.'
    }
    $rootSecurity.SetSecurityDescriptorSddlForm("O:${installerSid}D:P(A;;WD;;;$sandboxSid)")
    if ((Get-AgentSandboxWorkspaceAclIssue @workspaceAclArgs) -notmatch 'can change') {
        throw 'Workspace adoption accepted untrusted permission changes.'
    }
    Write-Output 'PASS: workspace root ACL and adoption policy'

    # Setup precedence: defaults < -ConfigFile < -SandboxPath/-ProxyPort.
    $setupSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Setup-AgentSandbox.ps1') -Raw
    $ast = [Management.Automation.Language.Parser]::ParseInput($setupSource, [ref]$null, [ref]$null)
    $definition = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Resolve-Settings'
        }, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
    $SettingsDefaultsSource = Join-Path $PSScriptRoot '..\config\agent-sandbox.json'
    $overridePath = Join-Path $fixtureRoot 'override.json'
    $script:prompts = 0
    function Read-Host { param($Prompt) $script:prompts++; '' }

    $ConfigFile = $null; $SandboxPath = $null; $ProxyPort = 0
    $resolved = Resolve-Settings
    if ($resolved.workspace -ne 'C:\AgentSandbox' -or $resolved.proxy.port -ne 8080 -or $script:prompts -ne 1) {
        throw 'Setup must prompt for the workspace and use defaults.'
    }

    $script:prompts = 0
    Set-Content -LiteralPath $overridePath -Encoding utf8NoBOM -Value '{"workspace":"D:\\AgentSandbox","proxy":{"allowedHosts":["override.test:443"]},"directEndpoints":[]}'
    $ConfigFile = $overridePath
    $resolved = Resolve-Settings
    if ($resolved.workspace -ne 'D:\AgentSandbox' -or $resolved.proxy.port -ne 8080 -or
        ($resolved.proxy.allowedHosts -join ',') -ne 'override.test:443' -or $resolved.directEndpoints.Count -ne 0 -or $script:prompts -ne 0) {
        throw '-ConfigFile must replace the settings it names, keep the other defaults, and skip the workspace prompt.'
    }

    $SandboxPath = 'E:\AgentSandbox'; $ProxyPort = 9100
    $resolved = Resolve-Settings
    if ($resolved.workspace -ne 'E:\AgentSandbox' -or $resolved.proxy.port -ne 9100 -or $script:prompts -ne 0) {
        throw 'Parameters must override -ConfigFile.'
    }

    Set-Content -LiteralPath $overridePath -Encoding utf8NoBOM -Value '{"setup":{"proxyOwnerSid":"S-1-1-0"}}'
    Assert-Rejected '-ConfigFile with setup section' { Resolve-Settings } "must not contain the generated 'setup'"
    Write-Output 'PASS: setup settings precedence'

    # Run only the exposure shortcut against a fixture checker, not installed code.
    & {
        $shellAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\bootstrap\Initialize-AgentSandboxShell.ps1'), [ref]$null, [ref]$null)
        $definition = $shellAst.Find({
                param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'global:Invoke-SandboxExposure'
            }, $true)
        if (-not $definition) { throw 'Exposure shortcut must supply both allowed-path defaults.' }
        $wrapper = $definition.Body.GetScriptBlock()
        $fixtureInstallRoot = Join-Path $fixtureRoot 'exposure-shortcut'
        New-Item -ItemType Directory -Path $fixtureInstallRoot | Out-Null
        Set-Content -LiteralPath (Join-Path $fixtureInstallRoot 'config.json') -Value '{"workspace":"D:\\Agent Work"}'
        $checkerAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\Test-AgentSandboxExposure.ps1'), [ref]$null, [ref]$null)
        Set-Content -LiteralPath (Join-Path $fixtureInstallRoot 'Test-AgentSandboxExposure.ps1') -Value ($checkerAst.ParamBlock.Extent.Text + @'

[pscustomobject]@{ AllowedPath = @($AllowedPath); Brief = [bool]$Brief; Markdown = [bool]$Markdown; SkipCheck = @($SkipCheck) }
'@)
        $expectedInstallRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox'
        function Join-Path {
            param($Path, $ChildPath)
            if ($Path -eq $expectedInstallRoot) { $Path = $fixtureInstallRoot }
            Microsoft.PowerShell.Management\Join-Path -Path $Path -ChildPath $ChildPath
        }
        $defaults = @('D:\Agent Work', [Environment]::GetFolderPath('UserProfile'))
        $actual = & $wrapper -Brief -Markdown -SkipCheck NETWORK, DESKTOP
        if (($actual.AllowedPath -join '|') -ne ($defaults -join '|') -or
            -not $actual.Brief -or -not $actual.Markdown -or ($actual.SkipCheck -join ',') -ne 'NETWORK,DESKTOP') {
            throw 'Exposure shortcut must supply the workspace and profile, and forward other options.'
        }
        $actual = & $wrapper -allowedpath 'E:\Extra Work', 'F:\More Work'
        if (($actual.AllowedPath -join '|') -ne (($defaults + @('E:\Extra Work', 'F:\More Work')) -join '|')) {
            throw 'Explicit allowed paths must be appended to both defaults without duplicate binding.'
        }
        $actual = & $wrapper -SandboxPath 'E:\Extra Work'
        if (($actual.AllowedPath -join '|') -ne (($defaults + 'E:\Extra Work') -join '|')) {
            throw 'Exposure shortcut must append paths passed through the legacy alias.'
        }
        $actual = & $wrapper -AllowedPath @()
        if (($actual.AllowedPath -join '|') -ne ($defaults -join '|')) {
            throw 'An empty explicit list must retain both shortcut defaults.'
        }
        Write-Output 'PASS: exposure shortcut supplies both defaults and appends explicit paths'
    }

    # Evaluate only path declarations, never setup/removal or installed checks.
    # Every entry point must agree on the protected Program Files installation.
    $installedPaths = @{
        ProgramDataRoot       = ''
        InstallRoot           = ''
        ToolsRoot             = ''
        InstalledConfigFile   = 'config.json'
        ConfigFile            = 'config.json'
        BootstrapRoot         = 'bootstrap'
        LauncherScript        = 'Start-AgentSandbox.ps1'
        CheckerScript         = 'Check-AgentSandbox.ps1'
        ExposureCheckScript   = 'Test-AgentSandboxExposure.ps1'
        ApplyConfigScript     = 'Apply-Config.ps1'
        RemoveScript          = 'Remove-AgentSandbox.ps1'
        WfpLockExe            = 'wfp-lock.exe'
        AllowProxyExe         = 'allowproxy\allowproxy.exe'
        AllowProxyStateRoot   = 'allowproxy'
        ShellInitScript       = 'bootstrap\Initialize-AgentSandboxShell.ps1'
        DevShellScript        = 'bootstrap\Enter-DevShell.ps1'
        ClaudeWrapperScript   = 'bootstrap\claude-wrapper.ps1'
        CopilotWrapperScript  = 'bootstrap\copilot-wrapper.ps1'
        ConfigFunctionsScript = 'bootstrap\AgentSandboxConfig.ps1'
        ClaudeWrapper         = 'bootstrap\claude-wrapper.ps1'
        CopilotWrapper        = 'bootstrap\copilot-wrapper.ps1'
        CheckScript           = 'Check-AgentSandbox.ps1'
        InstalledCheckScript  = 'Check-AgentSandbox.ps1'
        launcher              = 'Start-AgentSandbox.ps1'
        installedRoot         = ''
        expectedRoot          = ''
    }
    foreach ($relativePath in @('Setup-AgentSandbox.ps1', 'Remove-AgentSandbox.ps1',
            'Start-AgentSandbox.ps1', 'Apply-Config.ps1', 'Check-AgentSandbox.ps1',
            'bootstrap\Initialize-AgentSandboxShell.ps1', 'bootstrap\Enter-DevShell.ps1',
            'bootstrap\Initialize-AgentSandboxDemo.ps1', 'Test-AgentSandboxExposure.ps1')) {
        & {
            $pathAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot "..\$relativePath"), [ref]$null, [ref]$null)
            $expectedInstallRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox'
            if ($pathAst.ParamBlock) {
                foreach ($parameter in $pathAst.ParamBlock.Parameters) {
                    $name = $parameter.Name.VariablePath.UserPath
                    if ($installedPaths.ContainsKey($name) -and $parameter.DefaultValue) {
                        $actual = & ([scriptblock]::Create($parameter.DefaultValue.Extent.Text))
                        if ($actual -ine (Join-Path $expectedInstallRoot $installedPaths[$name])) {
                            throw "$relativePath : default $name is outside the installation."
                        }
                        Set-Variable -Name $name -Value $actual
                    }
                }
            }
            $declarations = @($pathAst.FindAll({
                        param($node)
                        $node -is [Management.Automation.Language.AssignmentStatementAst] -and
                        $node.Left -is [Management.Automation.Language.VariableExpressionAst] -and
                        $installedPaths.ContainsKey($node.Left.VariablePath.UserPath) -and
                        ($node -in $pathAst.EndBlock.Statements -or $node.Right.Extent.Text.Contains("'agent-win-sandbox'"))
                    }, $true))
            foreach ($declaration in $declarations) {
                . ([scriptblock]::Create($declaration.Extent.Text))
                $name = $declaration.Left.VariablePath.UserPath
                $expectedPath = if ($installedPaths[$name]) { Join-Path $expectedInstallRoot $installedPaths[$name] } else { $expectedInstallRoot }
                if ((Get-Variable -Name $name -ValueOnly) -ine $expectedPath) {
                    throw "$relativePath : $name must resolve to $expectedPath."
                }
            }
            if ($declarations.Count -eq 0 -and $relativePath -ne 'Check-AgentSandbox.ps1') {
                throw "$relativePath : no installation paths checked."
            }
        }
    }
    Write-Output 'PASS: installed paths agree on Program Files'

    # AgentSandbox can set its own environment variables (HKCU\Environment) for
    # later sessions. Scripts it runs must not locate trusted files through them.
    $sandboxScripts = @(
        'bootstrap\AgentSandboxConfig.ps1',
        'bootstrap\Initialize-AgentSandboxShell.ps1',
        'bootstrap\Enter-DevShell.ps1',
        'Check-AgentSandbox.ps1',
        'scripts\claude-wrapper.ps1',
        'scripts\copilot-wrapper.ps1'
    )
    $systemVariables = 'env:ProgramData', 'env:ProgramFiles', 'env:ProgramFiles(x86)', 'env:SystemRoot',
    'env:SystemDrive', 'env:windir', 'env:ALLUSERSPROFILE', 'env:ProgramW6432'
    foreach ($relativePath in $sandboxScripts) {
        $scriptAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot "..\$relativePath"), [ref]$null, [ref]$null)
        $uses = @($scriptAst.FindAll({
                    param($node)
                    $node -is [Management.Automation.Language.VariableExpressionAst] -and
                    $node.VariablePath.UserPath -in $systemVariables
                }, $true))
        if ($uses.Count -gt 0) {
            throw "$relativePath uses `$$($uses[0].VariablePath.UserPath) on line $($uses[0].Extent.StartLineNumber)."
        }
    }
    Write-Output 'PASS: sandbox-side scripts ignore system path environment variables'
}
finally {
    Remove-Item -LiteralPath $fixtureRoot -Recurse -Force
}
