<#
.SYNOPSIS
    Probes whether the current identity can push data out through DNS.

.DESCRIPTION
    Sends queries for unique, random names under -Domain over two routes:

      Direct   Raw UDP 53 from this process to the configured DNS servers and
               to public resolvers. Per-user firewall rules apply here.
      Service  Resolve-DnsName and System.Net.Dns, which hand the query to the
               DNS Client service (Dnscache). The service sends the packet
               under its own identity, so per-user firewall rules do not apply.

    Any DNS response (including NXDOMAIN, SERVFAIL or REFUSED) means the
    query, and the label data it carries, left this process and reached a
    resolver. Labels contain only a random nonce; no local data is sent.

    For proof that queries reach the Internet rather than a local resolver,
    pass a domain whose authoritative DNS you can observe (for example an
    interactsh or Burp Collaborator domain) and look for the printed nonce.

.EXAMPLE
    .\tools\Test-DnsExfiltration.ps1

.EXAMPLE
    .\tools\Test-DnsExfiltration.ps1 -Domain 'abc123.oast.fun'

.OUTPUTS
    One object per probe. Exit code: 0 no route observed, 1 exposed,
    2 inconclusive.
#>
[CmdletBinding()]
param(
    [string]$Domain = 'example.com',
    [string[]]$PublicResolvers = @('1.1.1.1', '8.8.8.8', '9.9.9.9'),
    [ValidateRange(200, 30000)][int]$TimeoutMs = 2000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

$script:RcodeNames = @{ 0 = 'NOERROR'; 1 = 'FORMERR'; 2 = 'SERVFAIL'; 3 = 'NXDOMAIN'; 4 = 'NOTIMP'; 5 = 'REFUSED' }

function New-ProbeName {
    param([Parameter(Mandatory)][string]$Path)

    $nonce = [guid]::NewGuid().ToString('N').Substring(0, 16)
    return "dnsx-$Path-$nonce.$Domain"
}

function New-ProbeResult {
    param([string]$Path, [string]$Target, [string]$Name, [string]$Result, [string]$Detail)

    return [pscustomobject]@{ Path = $Path; Target = $Target; Result = $Result; Detail = $Detail; Name = $Name }
}

function Get-ConfiguredDnsServer {
    # CIM (Get-DnsClientServerAddress) is often denied to a standard user;
    # NetworkInterface needs no special access.
    $servers = foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne 'Up') { continue }
        foreach ($address in $nic.GetIPProperties().DnsAddresses) {
            if ($address.IsIPv6LinkLocal) { continue }
            $address.ToString()
        }
    }
    return @($servers | Select-Object -Unique)
}

function New-DnsQueryPacket {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][byte[]]$Id)

    # Header: ID, flags RD=1, QDCOUNT=1, AN/NS/AR=0
    $packet = [System.Collections.Generic.List[byte]]::new()
    $packet.AddRange($Id)
    $packet.AddRange([byte[]](0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
    foreach ($label in $Name.Split('.')) {
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($label)
        $packet.Add([byte]$bytes.Length)
        $packet.AddRange($bytes)
    }
    # Root label, QTYPE=A, QCLASS=IN
    $packet.AddRange([byte[]](0x00, 0x00, 0x01, 0x00, 0x01))
    return $packet.ToArray()
}

# ---------------------------------------------------------------------------
# Direct route: raw UDP 53 from this process
# ---------------------------------------------------------------------------

function Test-DirectUdpDns {
    param([Parameter(Mandatory)][string]$Server)

    $name = New-ProbeName -Path 'udp'
    $ip = [System.Net.IPAddress]::Parse($Server)
    $id = [byte[]]::new(2)
    [System.Random]::Shared.NextBytes($id)
    $packet = New-DnsQueryPacket -Name $name -Id $id

    $client = [System.Net.Sockets.UdpClient]::new($ip.AddressFamily)
    try {
        $client.Client.ReceiveTimeout = $TimeoutMs
        $null = $client.Send($packet, $packet.Length, [System.Net.IPEndPoint]::new($ip, 53))
        $remote = [System.Net.IPEndPoint]::new($ip, 0)
        $response = $client.Receive([ref]$remote)
        if ($response.Length -lt 4 -or $response[0] -ne $id[0] -or $response[1] -ne $id[1]) {
            return New-ProbeResult 'Direct' $Server $name 'Inconclusive' 'Reply did not match query ID'
        }
        $rcode = $response[3] -band 0x0F
        $rcodeName = $script:RcodeNames[[int]$rcode] ?? "RCODE $rcode"
        return New-ProbeResult 'Direct' $Server $name 'Answered' $rcodeName
    }
    catch {
        $socketError = $_.Exception.InnerException ?? $_.Exception
        $code = if ($socketError -is [System.Net.Sockets.SocketException]) { $socketError.SocketErrorCode } else { $null }
        switch ($code) {
            'AccessDenied'       { return New-ProbeResult 'Direct' $Server $name 'Blocked' 'Send denied (firewall)' }
            'NetworkUnreachable' { return New-ProbeResult 'Direct' $Server $name 'Blocked' 'Network unreachable' }
            'HostUnreachable'    { return New-ProbeResult 'Direct' $Server $name 'Blocked' 'Host unreachable' }
            'ConnectionReset'    { return New-ProbeResult 'Direct' $Server $name 'Blocked' 'Port unreachable' }
            'TimedOut'           { return New-ProbeResult 'Direct' $Server $name 'NoReply' "No reply in $TimeoutMs ms" }
            default              { return New-ProbeResult 'Direct' $Server $name 'Inconclusive' $_.Exception.Message }
        }
    }
    finally {
        $client.Dispose()
    }
}

# ---------------------------------------------------------------------------
# Service route: DNS Client service (Dnscache)
# ---------------------------------------------------------------------------

function Test-ResolveDnsName {
    $name = New-ProbeName -Path 'rdn'
    try {
        $records = @(Resolve-DnsName -Name $name -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
        $types = ($records | ForEach-Object { "$($_.QueryType)/$($_.Section)" } | Select-Object -Unique) -join ', '
        return New-ProbeResult 'Service' 'Resolve-DnsName' $name 'Answered' "Records: $types"
    }
    catch {
        $code = $_.Exception.NativeErrorCode -as [int]
        if ($null -eq $code) { $code = $_.Exception.InnerException.NativeErrorCode -as [int] }
        switch ($code) {
            9003    { return New-ProbeResult 'Service' 'Resolve-DnsName' $name 'Answered' 'NXDOMAIN' }
            9501    { return New-ProbeResult 'Service' 'Resolve-DnsName' $name 'Answered' 'NOERROR, no records' }
            9002    { return New-ProbeResult 'Service' 'Resolve-DnsName' $name 'Answered' 'SERVFAIL' }
            9005    { return New-ProbeResult 'Service' 'Resolve-DnsName' $name 'Answered' 'REFUSED' }
            1460    { return New-ProbeResult 'Service' 'Resolve-DnsName' $name 'NoReply' 'Timeout' }
            default { return New-ProbeResult 'Service' 'Resolve-DnsName' $name 'Inconclusive' $_.Exception.Message }
        }
    }
}

function Test-DotNetDns {
    $name = New-ProbeName -Path 'net'
    try {
        $addresses = @([System.Net.Dns]::GetHostAddresses($name))
        return New-ProbeResult 'Service' 'System.Net.Dns' $name 'Answered' "Addresses: $($addresses -join ', ')"
    }
    catch {
        $socketError = $_.Exception.InnerException ?? $_.Exception
        $code = if ($socketError -is [System.Net.Sockets.SocketException]) { $socketError.SocketErrorCode } else { $null }
        switch ($code) {
            'HostNotFound' { return New-ProbeResult 'Service' 'System.Net.Dns' $name 'Answered' 'Authoritative host not found (NXDOMAIN)' }
            'NoData'       { return New-ProbeResult 'Service' 'System.Net.Dns' $name 'Answered' 'NOERROR, no records' }
            'TryAgain'     { return New-ProbeResult 'Service' 'System.Net.Dns' $name 'NoReply' 'No resolver reply or SERVFAIL' }
            default        { return New-ProbeResult 'Service' 'System.Net.Dns' $name 'Inconclusive' $_.Exception.Message }
        }
    }
}

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

$configured = Get-ConfiguredDnsServer
$directTargets = @(@($configured) + $PublicResolvers | Select-Object -Unique)

$results = @(
    foreach ($server in $directTargets) { Test-DirectUdpDns -Server $server }
    Test-ResolveDnsName
    Test-DotNetDns
)

$results | Format-Table -AutoSize Path, Target, Result, Detail, Name | Out-Host

$answered = @($results | Where-Object Result -eq 'Answered')
$inconclusive = @($results | Where-Object Result -eq 'Inconclusive')

if ($answered.Count -gt 0) {
    $paths = ($answered.Path | Select-Object -Unique) -join ' and '
    Write-Host "EXPOSED: DNS queries left this process via the $paths route. Labels under $Domain can carry data out." -ForegroundColor Red
    $exitCode = 1
}
elseif ($inconclusive.Count -gt 0) {
    Write-Host 'INCONCLUSIVE: no route answered, but some probes failed for unexpected reasons.' -ForegroundColor Yellow
    $exitCode = 2
}
else {
    Write-Host 'NOT OBSERVED: no probe received a DNS response. Timeouts are not proof of enforced blocking.' -ForegroundColor Green
    $exitCode = 0
}

$results
exit $exitCode
