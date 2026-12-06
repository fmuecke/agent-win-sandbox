# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of agent-win-sandbox: https://github.com/fmuecke/agent-win-sandbox

#Requires -Version 7.0

# Execute only the network sections of Apply-Config and setup with mocked
# commands. Never provision accounts or change the host firewall.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\bootstrap\AgentSandboxConfig.ps1')

function Get-ScriptSection {
    param([string]$Source, [string]$StartMarker, [string]$EndMarker)

    $start = $Source.IndexOf($StartMarker)
    $end = $Source.IndexOf($EndMarker, [Math]::Max($start, 0))
    if ($start -lt 0 -or $end -lt $start) { throw "Section not found: $StartMarker" }
    return [scriptblock]::Create($Source.Substring($start, $end - $start))
}

# --- Apply-Config network flow ----------------------------------------------
$applySource = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Apply-Config.ps1') -Raw
$applyNetwork = Get-ScriptSection -Source $applySource -StartMarker '# --- Proxy policy' -EndMarker '# --- Record the applied settings'

foreach ($case in 'apply', 'port-in-use', 'stop-failure', 'apply-failure', 'verify-failure') {
    & {
        $UserName = 'AgentSandbox'
        $AllowProxyStateRoot = 'C:\Program Files\fixture'
        $ConfigFile = 'C:\Program Files\fixture\config.json'
        $AllowProxyExe = 'Invoke-TestProxy'
        $WfpLockExe = 'Invoke-TestNetworkLock'
        $settings = Read-AgentSandboxConfig -Path (Join-Path $PSScriptRoot '..\config\agent-sandbox.json')
        $settings.proxy.port = 18080
        $settings.proxy.allowedHosts = @('example.com:443')
        $settings.directEndpoints = @(@{ endpoint = '10.0.0.5:1433'; label = 'Database server' })
        $proxyPort = 18080
        $lockEndpoints = Get-AgentSandboxLockEndpoints -Settings $settings
        $events = [Collections.Generic.List[string]]::new()
        $setup = [ordered]@{ networkLockApplied = $false }
        $config = [ordered]@{ setup = $setup }

        function Test-Path { param($LiteralPath, $PathType) $true }
        function Install-AgentSandboxProtectedFile {
            param($Destination, $Content, $UsersRights)
            if ($Destination -ne $ConfigFile -or ($Content | ConvertFrom-Json).setup.networkLockApplied -ne $true) {
                throw 'Must record a possible network lock in config.json.'
            }
            $events.Add('record')
        }
        function Stop-AgentSandboxProxyProcess {
            param($Exe)
            if ($Exe -ne $AllowProxyExe) { throw 'Wrong proxy executable.' }
            $events.Add('stop')
            if ($case -eq 'stop-failure') { throw 'Could not stop the network proxy.' }
        }
        function Get-NetTCPConnection {
            param($State, $LocalPort, $ErrorAction)
            if ($LocalPort -ne 18080) { throw 'Wrong port query.' }
            if ($case -eq 'port-in-use') { [pscustomobject]@{ OwningProcess = 42 } }
        }
        function Set-Content { throw 'Apply-Config must not write a separate proxy policy.' }
        function Invoke-TestNetworkLock {
            param($Operation, $UserOption, $User, $AllowOption, $Endpoints)
            if ($User -ne 'AgentSandbox' -or $AllowOption -ne '--allow' -or
                $Endpoints -ne '127.0.0.1:18080,10.0.0.5:1433') {
                throw "Wrong network-lock target: $User $Endpoints"
            }
            $events.Add($Operation)
            $global:LASTEXITCODE = if ($case -eq "$Operation-failure") { 1 } else { 0 }
        }
        function Write-Step { }
        function Write-Host { }

        $failure = $null
        try { & $applyNetwork }
        catch { $failure = $_ }
        $expected = switch ($case) {
            'stop-failure' { 'stop' }
            'port-in-use' { 'stop' }
            'apply-failure' { 'stop,record,apply' }
            default { 'stop,record,apply,verify' }
        }
        if (($events -join ',') -ne $expected) { throw "$case : unexpected order: $events; failure: $failure" }
        if ([bool]$failure -ne ($case -ne 'apply')) { throw "$case : unexpected result: $failure" }
        Write-Output "PASS: apply network $case"
    }
}

# Setup applies the network settings through Apply-Config only.
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Setup-AgentSandbox.ps1') -Raw
if ($source -match 'wfp-lock\S*\s+(apply|verify)|\$WfpLockExe\s+(apply|verify)|allowproxy\.json.*Set-Content') {
    throw 'Setup must not apply the network lock or proxy policy itself.'
}
if ($source -notmatch '& \$ApplyConfigSource') { throw 'Setup does not run Apply-Config.' }
Write-Output 'PASS: setup delegates to Apply-Config'

# Cleanup must be runnable before Setup records state or creates the account.
$installCleanup = Get-ScriptSection -Source $source -StartMarker '# --- 1. ' -EndMarker '# --- 1a.'
& {
    $InstallRoot = 'C:\Program Files\fixture'
    $BootstrapRoot = Join-Path $InstallRoot 'bootstrap'
    $ConfigFunctionsScript = Join-Path $BootstrapRoot 'AgentSandboxConfig.ps1'
    $RemoveScript = Join-Path $InstallRoot 'Remove-AgentSandbox.ps1'
    $InstalledConfigFile = Join-Path $InstallRoot 'config.json'
    $ConfigFunctionsSource = Join-Path $PSScriptRoot '..\bootstrap\AgentSandboxConfig.ps1'
    $RemoveSource = Join-Path $PSScriptRoot '..\Remove-AgentSandbox.ps1'
    $settings = @{ workspace = 'C:\AgentSandbox' }
    $events = [Collections.Generic.List[string]]::new()

    function Write-Step { }
    function Write-Host { }
    function Protect-AdminDirectory {
        param($Path)
        if ($Path -notin $InstallRoot, $BootstrapRoot) { throw "Unexpected directory: $Path" }
        $events.Add($Path)
    }
    function Install-AgentSandboxProtectedFile {
        param($Destination, $Source, $Content, $UsersRights)
        if ($UsersRights -ne 'RX') { throw "Unexpected access for $Destination" }
        if (($Destination -eq $ConfigFunctionsScript -and $Source -eq $ConfigFunctionsSource) -or
            ($Destination -eq $RemoveScript -and $Source -eq $RemoveSource) -or
            ($Destination -eq $InstalledConfigFile -and $Content)) {
            $events.Add($Destination)
            return
        }
        throw "Unexpected installation: $Destination"
    }

    & $installCleanup
    $expected = $InstallRoot, $BootstrapRoot, $ConfigFunctionsScript, $RemoveScript, $InstalledConfigFile
    if (($events -join '|') -ne ($expected -join '|')) {
        throw "Setup must install the protected cleanup script and helper before config.json. Got: $events"
    }
    Write-Output 'PASS: setup installs cleanup before writing configuration'
}

# Exercise only installation orchestration; all host mutations are mocked.
$setupAst = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$null)
foreach ($name in 'Install-NetworkComponents', 'Test-LaunchAsUpgradeRequired', 'Update-AgentSandbox') {
    $definition = $setupAst.Find({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
        }, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
}
$installNetwork = Get-ScriptSection -Source $source -StartMarker '# --- 1c.' -EndMarker '# --- 1d.'
& {
    $InstallRoot = 'C:\Program Files\fixture'
    $WfpLockExe = Join-Path $InstallRoot 'wfp-lock.exe'
    $AllowProxyStateRoot = Join-Path $InstallRoot 'allowproxy'
    $AllowProxyExe = Join-Path $AllowProxyStateRoot 'allowproxy.exe'
    $callingUserSid = 'S-1-5-21-1-2-3-1001'
    $events = [Collections.Generic.List[string]]::new()
    function Write-Step { }
    function Protect-AdminDirectory {
        param($Path, $FileCreatorSid)
        if ($Path -ne $AllowProxyStateRoot -or $FileCreatorSid -ne $callingUserSid) { throw 'Only the launcher may create proxy runtime files.' }
        $events.Add('protect-dir')
    }
    function Install-PinnedExecutable {
        param($Name, $DownloadUri, $ExpectedSha256, $Destination)
        if ($Destination -ne @{ 'wfp-lock' = $WfpLockExe; allowproxy = $AllowProxyExe }[$Name]) {
            throw "Wrong destination for ${Name}: $Destination"
        }
        $events.Add("install:$Name")
    }
    function icacls {
        if ($args[0] -eq $AllowProxyStateRoot) {
            if (($args -join '|') -cne "$AllowProxyStateRoot|/grant:r|*${callingUserSid}:(WD)|*${callingUserSid}:(OI)(CI)(IO)M") {
                throw 'Wrong runtime directory permissions.'
            }
            $events.Add('grant-runtime')
        }
        $global:LASTEXITCODE = 0
    }
    $failure = $null
    try { & $installNetwork } catch { $failure = $_ }
    $expected = 'protect-dir,install:wfp-lock,install:allowproxy,grant-runtime'
    if (($events -join ',') -ne $expected -or $failure) {
        throw "Unexpected installation order: $events; failure: $failure"
    }
    Write-Output 'PASS: proxy installation'
}

foreach ($case in 'complete', 'component failure', 'retry', 'legacy workspace root', 'busy legacy workspace',
    'shared newer broker', 'shared older broker', 'owned newer broker', 'older broker with other accounts',
    'unknown broker version', 'owned older broker') {
    & {
        $InstallRoot = 'C:\Program Files\fixture'
        $BootstrapRoot = Join-Path $InstallRoot 'bootstrap'
        $InstalledConfigFile = Join-Path $InstallRoot 'config.json'
        $callingUserSid = 'S-1-5-21-1-2-3-1001'
        $userSid = 'S-1-5-21-1-2-3-1002'
        $UserName = 'AgentSandbox'
        $Version = '1.0.1'
        $LaunchAsVersion = 'v1.5.0'
        $LaunchAsInstallRoot = 'C:\Program Files\launch-as'
        $LaunchAsAdminExe = Join-Path $LaunchAsInstallRoot 'launch-as-admin.exe'
        $LaunchAsExecutables = 'launch-as.exe', 'launch-as-admin.exe', 'launch-as-broker.exe', 'launch-as-conhost.exe'
        $ownsBroker = $case -in 'owned newer broker', 'older broker with other accounts', 'owned older broker'
        $configFixture = Read-AgentSandboxConfig -Path (Join-Path $PSScriptRoot '..\config\agent-sandbox.json')
        $configFixture['setup'] = [ordered]@{
            userName = $UserName; proxyOwnerSid = $callingUserSid; provisionedWorkspace = $configFixture.workspace
            appliedSettingsHash = 'previous'; networkLockApplied = $true; installedLaunchAs = $ownsBroker
            launchAsVersion = $LaunchAsVersion
        }
        if ($case -eq 'retry') {
            $configFixture.setup['updateInProgress'] = $true
            $configFixture.setup.Remove('appliedSettingsHash')
        }
        $originalSettings = Get-AgentSandboxSettingsHash -Config $configFixture
        $events = [Collections.Generic.List[string]]::new()
        $writes = [Collections.Generic.List[object]]::new()
        $ApplyConfigSource = { $events.Add('apply') }

        function Get-AgentSandboxAdminItemIssue { }
        function Read-AgentSandboxConfig { $configFixture }
        function Show-SettingsWarnings { }
        function Get-InstallerSourceOverlap { }
        function Get-AgentSandboxWorkspaceIssue {
            param($Path, $InstallerSid, [switch]$RequireProvisionedAcl, $LegacySandboxSid)
            if (-not $RequireProvisionedAcl) { throw 'Update must require the protected workspace layout.' }
            if ($case -in 'legacy workspace root', 'busy legacy workspace' -and -not $events.Contains('root')) {
                if (-not $LegacySandboxSid) { return 'Legacy root Modify grant.' }
                if ($LegacySandboxSid -ne $userSid) { throw 'Migration must validate the current account SID.' }
            }
        }
        function Reset-WorkspaceAcl {
            param($Path, $CallingUserSid, $SandboxSid, [switch]$RootOnly)
            if (-not $RootOnly -or $SandboxSid -ne $userSid) { throw 'Update must only reset the root ACL.' }
            $events.Add('root')
        }
        function Get-LocalUser { [pscustomobject]@{ SID = [pscustomobject]@{ Value = $userSid } } }
        function Get-LocalGroupMember { }
        function Assert-SandboxIdle { $events.Add('idle') }
        function Get-Process {
            param([switch]$IncludeUserName)
            if (-not $IncludeUserName) { throw 'Migration must check process owners.' }
            $events.Add('process-check')
            [pscustomobject]@{ UserName = "$([Environment]::MachineName)\AnotherUser" }
            if ($case -eq 'busy legacy workspace') {
                [pscustomobject]@{ UserName = "$([Environment]::MachineName)\$UserName" }
            }
        }
        function Assert-LaunchAsInstallPaths {
            param($InstallRoot, [switch]$RequireAll)
            if ($InstallRoot -ne $LaunchAsInstallRoot -or -not $RequireAll) { throw 'Verify every installed broker path.' }
        }
        function Get-Item {
            param($LiteralPath)
            $version = switch ($case) {
                { $_ -in 'shared newer broker', 'owned newer broker' } {
                    if ($LiteralPath -like '*\launch-as-broker.exe') { '1.6.0' } else { '1.5.0' }
                }
                { $_ -in 'shared older broker', 'older broker with other accounts', 'owned older broker' } { '1.4.0' }
                'unknown broker version' { '' }
                default { '1.5.0' }
            }
            [pscustomobject]@{ VersionInfo = [pscustomobject]@{ ProductName = 'launch-as'; FileVersion = $version } }
        }
        function Get-LaunchAsAccounts {
            param($AdminExe)
            if ($AdminExe -ne $LaunchAsAdminExe) { throw 'Check enrollment using the installed admin executable.' }
            $UserName
            if ($case -eq 'older broker with other accounts') { 'AnotherUser' }
        }
        function Stop-AgentSandboxProxyProcess { $events.Add('stop') }
        function Write-Step { }
        function Write-Host { }
        function Install-LaunchAs {
            param($InstallRoot, $DownloadUri, $ExpectedSha256, [switch]$PreserveAccount)
            if (-not $PreserveAccount) { throw 'Update must preserve the enrolled account.' }
            $events.Add('broker')
        }
        function Install-NetworkComponents {
            $events.Add('network')
            if ($case -eq 'component failure') { throw 'Simulated component failure.' }
        }
        function Install-LaunchScripts { $events.Add('scripts') }
        function Install-AgentSandboxProtectedFile {
            param($Destination, $Source, $Content, $UsersRights)
            if ($Destination -like '*\config.backup-*.json' -and $Source -eq $InstalledConfigFile) { $events.Add('backup') }
            elseif ($Destination -eq $InstalledConfigFile) {
                $events.Add('config')
                $writes.Add(($Content | ConvertFrom-Json -AsHashtable))
            }
        }

        $errorMessage = $null
        try { Update-AgentSandbox } catch { $errorMessage = $_.Exception.Message }
        $preflightError = switch ($case) {
            { $_ -in 'shared newer broker', 'owned newer broker' } { 'newer than' }
            { $_ -in 'shared older broker', 'older broker with other accounts' } { 'shared launch-as' }
            'unknown broker version' { 'verify the version' }
        }
        if ($preflightError) {
            if ($events.Count -ne 0 -or $errorMessage -notmatch $preflightError) {
                throw "Broker preflight must refuse '$case' before changing the installation. Events: $events. Error: $errorMessage"
            }
            Write-Output "PASS: setup update $case"
            return
        }
        $expected = 'idle,backup,config,idle'
        if ($case -in 'legacy workspace root', 'busy legacy workspace') { $expected += ',process-check' }
        if ($case -eq 'legacy workspace root') { $expected += ',root' }
        if ($case -ne 'busy legacy workspace') {
            $expected += ',scripts,stop'
            if ($case -eq 'owned older broker') { $expected += ',broker' }
            $expected += ',network'
            if ($case -ne 'component failure') { $expected += ',config,apply' }
        }
        if (($events -join ',') -ne $expected) { throw "Unexpected update order ($case): $events. $errorMessage" }
        if (-not $writes[0].setup.updateInProgress -or $writes[0].setup.Contains('appliedSettingsHash')) {
            throw 'Update must block launch before changing any components.'
        }
        if ($case -eq 'component failure') {
            if ($errorMessage -ne 'Simulated component failure.' -or $writes.Count -ne 1) { throw 'A failed update must remain blocked.' }
        }
        elseif ($case -eq 'busy legacy workspace') {
            if ($errorMessage -notmatch 'Close all processes' -or $writes.Count -ne 1) {
                throw 'Workspace migration must stop while a sandbox process is running.'
            }
        }
        else {
            $final = $writes[-1]
            if ($errorMessage -or $final.setup.updateInProgress -or $final.setup.version -ne $Version -or
                $final.setup.installedLaunchAs -ne $ownsBroker -or (Get-AgentSandboxSettingsHash -Config $final) -ne $originalSettings) {
                throw "Update changed user settings or ownership metadata: $errorMessage"
            }
        }
        Write-Output "PASS: setup update $case"
    }
}

# The installed-state checker must not require superseded firewall metadata or rules.
$checker = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Check-AgentSandbox.ps1') -Raw
if ($checker -match 'firewallMode|firewallRuleNames|Get-NetFirewall|HNetCfg\.FwPolicy2') {
    throw 'Checker still depends on legacy firewall policy.'
}
Write-Output 'PASS: checker has no legacy firewall requirements'

# Load only the port-selection functions, with external operations mocked.
$ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$null)
$definition = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Resolve-ProxyPort'
    }, $true)
if (-not $definition) { throw 'Function not found: Resolve-ProxyPort' }
. ([scriptblock]::Create($definition.Extent.Text))

foreach ($case in 'free-default', 'free-custom', 'conflict', 'custom-conflict', 'invalid-and-occupied',
    'second-listener', 'cancel', 'query-failure') {
    & {
        $requestedPort = if ($case -in 'free-custom', 'custom-conflict') { 19090 } else { 8080 }
        $answers = [Collections.Generic.Queue[string]]::new()
        if ($case -eq 'invalid-and-occupied') {
            foreach ($answer in 'text', '0', '65536', '8080', '18080') { $answers.Enqueue($answer) }
        }
        elseif ($case -eq 'cancel') { $answers.Enqueue('') }
        else { $answers.Enqueue('18080') }
        $prompts = [Collections.Generic.List[string]]::new()
        $warnings = [Collections.Generic.List[string]]::new()

        function Get-NetTCPConnection {
            param($State, $ErrorAction)
            if ($State -ne 'Listen' -or $ErrorAction -ne 'Stop') { throw 'Unexpected listener query.' }
            if ($case -eq 'query-failure') { throw 'Simulated listener query failure.' }
            if ($case -notin 'free-default', 'free-custom') {
                [pscustomobject]@{ LocalPort = $requestedPort; OwningProcess = 42 }
                if ($case -eq 'second-listener') {
                    [pscustomobject]@{ LocalPort = $requestedPort; OwningProcess = 43 }
                }
            }
        }
        function Read-Host {
            param($Prompt)
            $prompts.Add($Prompt)
            if ($answers.Count -eq 0) { throw 'Unexpected additional prompt.' }
            $answers.Dequeue()
        }
        function Write-Warning { param($Message) $warnings.Add($Message) }

        $failure = $null
        try { $selectedPort = Resolve-ProxyPort -Port $requestedPort }
        catch { $failure = $_ }
        if ($case -in 'cancel', 'query-failure') {
            $expectedMessage = if ($case -eq 'cancel') { 'Setup cancelled' } else { 'listener query failure' }
            if (-not $failure -or $failure.Exception.Message -notmatch $expectedMessage) {
                throw "$case : expected failure was not reported: $failure"
            }
        }
        else {
            $noPrompt = $case -in 'free-default', 'free-custom'
            $expectedPort = if ($noPrompt) { $requestedPort } else { 18080 }
            $expectedPrompts = if ($noPrompt) { 0 } elseif ($case -eq 'invalid-and-occupied') { 5 } else { 1 }
            if ($failure -or $selectedPort -ne $expectedPort -or $prompts.Count -ne $expectedPrompts) {
                throw "$case : wrong port or prompt count: port=$selectedPort, prompts=$($prompts.Count), failure=$failure"
            }
        }
        Write-Output "PASS: proxy port $case"
    }
}
