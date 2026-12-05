# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of agent-win-sandbox: https://github.com/fmuecke/agent-win-sandbox

#Requires -Version 7.0
param([string]$ProxyExecutable)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\bootstrap\AgentSandboxConfig.ps1')
$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('agent proxy test ' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixtureRoot | Out-Null
try {
    $settings = @{ proxy = @{ port = 18080; allowedHosts = @('example.com:443', '*.example.org:443') } }
    $json = Get-AgentSandboxProxyJson -Settings $settings -StateRoot $fixtureRoot
    $policy = $json | ConvertFrom-Json
    if ($policy.port -ne 18080 -or $policy.privateaddresses -cne 'deny' -or
        $policy.loglevel -cne 'info' -or $policy.logfile -cne (Join-Path $fixtureRoot 'allowproxy.log') -or
        ($policy.allowed -join ',') -cne 'example.com:443,*.example.org:443') {
        throw 'Inline proxy policy does not preserve the configured restrictions.'
    }
    if (@(Get-ChildItem -LiteralPath $fixtureRoot).Count) { throw 'Generating JSON must not write a file.' }
    Write-Output 'PASS: inline JSON policy and no separate config file'

    if ($ProxyExecutable) {
        $exe = Join-Path $fixtureRoot 'allowproxy.exe'
        Copy-Item -LiteralPath $ProxyExecutable -Destination $exe
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $settings.proxy.port = $listener.LocalEndpoint.Port
        $listener.Stop()
        $json = Get-AgentSandboxProxyJson -Settings $settings -StateRoot $fixtureRoot
        $runtimeConfig = Join-Path $fixtureRoot "allowproxy.inline-$($settings.proxy.port).json"
        # The helper must preserve quotes regardless of the shell's native mode.
        $PSNativeCommandArgumentPassing = 'Legacy'
        try {
            Invoke-AgentSandboxProxy -Exe $exe -Operation start -ConfigJson $json
            if ($LASTEXITCODE -ne 0) { throw 'Inline start failed.' }
            $status = Invoke-AgentSandboxProxy -Exe $exe -Operation status -ConfigJson $json
            if ($LASTEXITCODE -ne 0 -or $status -notmatch "127\.0\.0\.1:$($settings.proxy.port)(?!\d)") {
                throw 'Inline status failed.'
            }
            $actual = Read-AgentSandboxConfig -Path $runtimeConfig
            if (($actual | ConvertTo-Json -Depth 4 -Compress) -cne $json) { throw 'Native JSON argument was changed.' }
            $client = [Net.Sockets.TcpClient]::new('127.0.0.1', $settings.proxy.port)
            try {
                $client.ReceiveTimeout = 5000
                $stream = $client.GetStream()
                $request = [Text.Encoding]::ASCII.GetBytes("CONNECT denied.invalid:443 HTTP/1.1`r`nHost: denied.invalid:443`r`n`r`n")
                $stream.Write($request, 0, $request.Length)
                $reader = [IO.StreamReader]::new($stream)
                if ($reader.ReadLine() -notmatch '^HTTP/1\.1 403 ') { throw 'Unlisted destination was not denied.' }
            }
            finally { $client.Dispose() }
        }
        finally { $stopped = Stop-AgentSandboxProxyProcess -Exe $exe }
        if ($stopped -ne 1) { throw "Expected to end one proxy process, ended $stopped." }
        $null = Invoke-AgentSandboxProxy -Exe $exe -Operation status -ConfigJson $json
        if ($LASTEXITCODE -ne 3) { throw 'Ended proxy still reports running.' }
        # The launcher's next start must replace the stale runtime files.
        Invoke-AgentSandboxProxy -Exe $exe -Operation start -ConfigJson $json
        if ($LASTEXITCODE -ne 0) { throw 'Start after an ended proxy failed.' }
        Invoke-AgentSandboxProxy -Exe $exe -Operation stop -ConfigJson $json
        if ($LASTEXITCODE -ne 0) { throw 'Stop failed.' }
        Write-Output 'PASS: release binary start/status/deny, JSON quoting, ending the process, and restart'
    }
}
finally {
    # fixtureRoot is an absolute, uniquely created child of the temporary directory.
    Remove-Item -LiteralPath $fixtureRoot -Recurse -Force
}
