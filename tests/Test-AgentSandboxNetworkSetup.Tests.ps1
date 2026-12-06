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
        param($Path, [switch]$KeepAcl)
        if ($Path -ne $AllowProxyStateRoot -or $KeepAcl) { throw 'Proxy directory must be admin-only.' }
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
