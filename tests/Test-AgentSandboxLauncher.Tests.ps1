# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of agent-win-sandbox: https://github.com/fmuecke/agent-win-sandbox

#Requires -Version 7.0

# Check launcher ACL decisions and demo packaging without starting a session.
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot '..\Start-AgentSandbox.ps1'), [ref]$null, [ref]$null)
$definition = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Get-WriteAccessIssue'
    }, $true)
. ([scriptblock]::Create($definition.Extent.Text))

function Get-Item {
    param($LiteralPath, [switch]$Force)
    [pscustomobject]@{ LinkType = $null; Attributes = [IO.FileAttributes]::Directory }
}
function Get-Acl {
    param($LiteralPath)
    $script:fixtureAcl
}

foreach ($case in @(
        @{ Name = 'inherit-only CREATOR OWNER'; Owner = 'S-1-5-32-544'; Writer = 'S-1-3-0'; Propagation = 'InheritOnly'; Issue = '' },
        @{ Name = 'inherit-only combined flags'; Owner = 'S-1-5-32-544'; Writer = 'S-1-3-0'; Propagation = 'InheritOnly, NoPropagateInherit'; Issue = '' },
        @{ Name = 'effective Users write'; Owner = 'S-1-5-32-544'; Writer = 'S-1-5-32-545'; Propagation = 'None'; Issue = 'writable by S-1-5-32-545' },
        @{ Name = 'effective CREATOR OWNER is not blanket-trusted'; Owner = 'S-1-5-32-544'; Writer = 'S-1-3-0'; Propagation = 'None'; Issue = 'writable by S-1-3-0' },
        @{ Name = 'untrusted owner with inherit-only ACE'; Owner = 'S-1-5-32-545'; Writer = 'S-1-3-0'; Propagation = 'InheritOnly'; Issue = 'owned by S-1-5-32-545' }
    )) {
    $script:fixtureAcl = [Security.AccessControl.DirectorySecurity]::new()
    $script:fixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]::new($case.Owner))
    $script:fixtureAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($case.Writer),
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
            [Security.AccessControl.PropagationFlags]$case.Propagation,
            [Security.AccessControl.AccessControlType]::Allow))
    $issue = Get-WriteAccessIssue -Path 'C:\Program Files\fixture'
    if (($case.Issue -and $issue -notlike "*$($case.Issue)*") -or (-not $case.Issue -and $issue)) {
        throw "$($case.Name): unexpected ACL result: $issue"
    }
    Write-Output "PASS: $($case.Name)"
}

$demoOutput = Join-Path ([IO.Path]::GetTempPath()) ('agent-sandbox-demo-test-' + [guid]::NewGuid().ToString('N'))
try {
    $runner = Join-Path $PSScriptRoot '..\Run-Demo.ps1'
    & (Join-Path $PSHOME 'pwsh.exe') -NoLogo -NoProfile -NonInteractive -File $runner -PrepareOnly -OutputDirectory $demoOutput
    if ($LASTEXITCODE -ne 0) { throw 'Demo preparation failed.' }
    $files = @(Get-ChildItem -LiteralPath $demoOutput -Filter 'AgentSandbox-Demo.wsb' -File -Recurse)
    if ($files.Count -ne 1) { throw 'Demo must produce one Windows Sandbox configuration.' }
    $demo = [xml](Get-Content -LiteralPath $files[0].FullName -Raw)
    $mappings = @($demo.Configuration.MappedFolders.MappedFolder)
    if ($mappings.Count -ne 2) { throw 'Expected a demo payload and a PowerShell runtime mapping.' }
    foreach ($mapping in $mappings) {
        if ($mapping.ReadOnly -ne 'true' -or
            -not $mapping.SandboxFolder.StartsWith('C:\Program Files\', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Read-only demo mappings must be inside a tree the broker already permits.'
        }
    }
    $payload = $mappings[0]
    $bootstrap = 'Initialize-AgentSandboxDemo.ps1'
    $guestBootstrap = '"{0}\{1}"' -f $payload.SandboxFolder, $bootstrap
    if (-not (Test-Path -LiteralPath (Join-Path $payload.HostFolder $bootstrap) -PathType Leaf) -or
        -not $demo.Configuration.LogonCommand.Command.Contains($guestBootstrap) -or
        $payload.HostFolder -eq $files[0].DirectoryName) {
        throw 'Demo must run the mapped bootstrap and keep the host configuration outside the payload share.'
    }
    Write-Output 'PASS: demo maps its read-only payloads within Program Files'
}
finally {
    if ([IO.Directory]::Exists($demoOutput)) { Remove-Item -LiteralPath $demoOutput -Recurse -Force }
}
