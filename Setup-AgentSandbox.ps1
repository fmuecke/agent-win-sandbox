# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of agent-win-sandbox: https://github.com/fmuecke/agent-win-sandbox

#Requires -Version 7.0
<#
.SYNOPSIS
    Provisions a low-privilege local 'AgentSandbox' for running AI coding
    agents with scoped access to a fixed workspace directory, while denying
    access to the calling user's secrets.

.NOTES
    - Requests administrator elevation when needed.
    - Model: AgentSandbox is a STANDARD user. Windows default ACLs already deny it
      access to other users' profiles and admin areas. We GRANT the few extra
      paths it needs (sandbox workspace, its own profile) and add EXPLICIT DENY only on the
      current user's sensitive dirs as belt-and-suspenders.
    - PowerShell 7 is required. standard users need no extra Program Files grants.
    - DENY ACEs override ALLOW. Review every Deny path before running.
    - The workspace config, launcher/check scripts, and shell commands are
      written into Program Files (Users-traversable by default) and locked
      admin-write/Users-RX, so AgentSandbox can read/run them but not modify
      them.
    - The sandbox username and workspace directory name are baked in
      (AgentSandbox); they are not configurable.
    - Settings (workspace, proxy port and allowed hosts, direct endpoints) are
      merged in this order, later wins: config\agent-sandbox.json defaults,
      -ConfigFile, then -SandboxPath/-ProxyPort.
      Objects merge by key; lists replace. Setup applies them with
      Apply-Config.ps1.
    - Use -Update to refresh a supported installation while keeping its
      account, profile, workspace and settings. Fresh setup keeps an existing
      workspace and resets its owner and permissions after confirmation.
    - Without -SandboxPath or a workspace in -ConfigFile, setup prompts for
      the workspace directory.
#>

[CmdletBinding()]
param(
    [string]$ConfigFile, # settings to merge over the defaults
    [string]$SandboxPath,
    [ValidateRange(1, 65535)][int]$ProxyPort,
    [switch]$Update,
    [Parameter(DontShow)][switch]$KeepWindowOpen # set by the elevation relaunch
)

$ErrorActionPreference = 'Stop'

# --- Elevation ---------------------------------------------------------------
# The relaunched elevated window closes on exit. Keep it open so the final
# instructions or the error can be read.
function Wait-WindowClose {
    param([Parameter(Mandatory)][string]$Message, [string]$Color = 'Cyan')

    if (-not $KeepWindowOpen) { return }
    Write-Host $Message -ForegroundColor $Color
    $null = Read-Host
}

trap {
    if (-not $KeepWindowOpen) { break }
    Write-Host ($_ | Out-String) -ForegroundColor Red
    Wait-WindowClose -Message 'Setup failed. Press Enter to close this window.' -Color Red
    exit 1
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -KeepWindowOpen"
    foreach ($name in 'ConfigFile', 'SandboxPath') {
        if (-not $PSBoundParameters.ContainsKey($name)) { continue }
        $value = [string]$PSBoundParameters[$name]
        # A quote could end the argument and inject options into the elevated process.
        if ($value.Contains('"') -or $value.IndexOfAny([IO.Path]::GetInvalidPathChars()) -ge 0) {
            throw "-$name contains invalid path characters."
        }
        if ($name -eq 'ConfigFile' -and $value) {
            $value = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($value)
        }
        # Windows command-line parsing consumes backslashes before a closing quote.
        $value = $value -replace '(\\+)$', '$1$1'
        $arguments += " -$name `"$value`""
    }
    if ($PSBoundParameters.ContainsKey('ProxyPort')) {
        $arguments += " -ProxyPort $ProxyPort"
    }
    if ($Update) { $arguments += ' -Update' }
    $powerShell = Join-Path $PSHOME 'pwsh.exe'
    if (-not (Test-Path -LiteralPath $powerShell -PathType Leaf)) {
        throw "PowerShell 7 executable not found at $powerShell."
    }
    $process = Start-Process -FilePath $powerShell `
        -ArgumentList $arguments -Verb RunAs -Wait -PassThru
    $exitCode = $process.ExitCode
    if ($exitCode -eq 0) {
        Write-Host 'Elevated setup completed successfully (exit code 0).' -ForegroundColor Green
    }
    elseif ($exitCode -eq 1223) {
        Write-Host 'Elevated setup was cancelled (exit code 1223).' -ForegroundColor Yellow
    }
    else {
        Write-Host "Elevated setup failed (exit code $exitCode). See the elevated window for details." -ForegroundColor Red
    }
    exit $exitCode
}

$UserName = 'AgentSandbox'   # baked in; not configurable
$Version = '1.0.0'
$InstallRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-win-sandbox'    # baked in; not configurable
$InstalledConfigFile = Join-Path $InstallRoot 'config.json'
$SettingsDefaultsSource = Join-Path $PSScriptRoot 'config\agent-sandbox.json'
$ConfigFunctionsSource = Join-Path $PSScriptRoot 'bootstrap\AgentSandboxConfig.ps1'
$ApplyConfigSource = Join-Path $PSScriptRoot 'Apply-Config.ps1'
$RemoveSource = Join-Path $PSScriptRoot 'Remove-AgentSandbox.ps1'
$LauncherSource = Join-Path $PSScriptRoot 'Start-AgentSandbox.ps1'
$CheckerSource = Join-Path $PSScriptRoot 'Check-AgentSandbox.ps1'
$ExposureCheckSource = Join-Path $PSScriptRoot 'Test-AgentSandboxExposure.ps1'
$ShellInitSource = Join-Path $PSScriptRoot 'bootstrap\Initialize-AgentSandboxShell.ps1'
$DevShellSource = Join-Path $PSScriptRoot 'bootstrap\Enter-DevShell.ps1'
$ClaudeWrapperSource = Join-Path $PSScriptRoot 'scripts\claude-wrapper.ps1'
$CopilotWrapperSource = Join-Path $PSScriptRoot 'scripts\copilot-wrapper.ps1'
$ManagedSettingsSource = Join-Path $PSScriptRoot 'config\managed-settings.json'
$LauncherScript = Join-Path $InstallRoot 'Start-AgentSandbox.ps1'
$CheckerScript = Join-Path $InstallRoot 'Check-AgentSandbox.ps1'
$ExposureCheckScript = Join-Path $InstallRoot 'Test-AgentSandboxExposure.ps1'
$BootstrapRoot = Join-Path $InstallRoot 'bootstrap'
$ShellInitScript = Join-Path $BootstrapRoot 'Initialize-AgentSandboxShell.ps1'
$DevShellScript = Join-Path $BootstrapRoot 'Enter-DevShell.ps1'
$ClaudeWrapperScript = Join-Path $BootstrapRoot 'claude-wrapper.ps1'
$CopilotWrapperScript = Join-Path $BootstrapRoot 'copilot-wrapper.ps1'
$ConfigFunctionsScript = Join-Path $BootstrapRoot 'AgentSandboxConfig.ps1'
$ApplyConfigScript = Join-Path $InstallRoot 'Apply-Config.ps1'
$RemoveScript = Join-Path $InstallRoot 'Remove-AgentSandbox.ps1'
$LaunchAsInstallRoot = Join-Path $env:ProgramFiles 'launch-as'
$LaunchAsExe = Join-Path $LaunchAsInstallRoot 'launch-as.exe'
$LaunchAsAdminExe = Join-Path $LaunchAsInstallRoot 'launch-as-admin.exe'
$LaunchAsVersion = 'v1.5.0'
$LaunchAsDownloadUri = "https://github.com/fmuecke/launch-as/releases/download/$LaunchAsVersion/launch-as-$LaunchAsVersion-win64.zip"
$LaunchAsSha256 = 'F8FF36BF5CC045FB3A2FC41A6E94C5AC53602A0A697067CE35110CC2B919DF32'
$LaunchAsExecutables = 'launch-as.exe', 'launch-as-admin.exe', 'launch-as-broker.exe', 'launch-as-conhost.exe'
$LaunchAsComponentFiles = $LaunchAsExecutables + 'conpty.dll', 'OpenConsole.exe'
$WfpLockVersion = 'v0.10.0'
$WfpLockUri = "https://github.com/fmuecke/wfp-lock/releases/download/$WfpLockVersion/wfp-lock-$WfpLockVersion-win64.zip"
$WfpLockSha256 = 'B4A4E52FB92DDF6CE4E1AA97F713438388DCA0BA213C6077BE4DEB273BB207E8'
$WfpLockExe = Join-Path $InstallRoot 'wfp-lock.exe'
$AllowProxyVersion = 'v0.4.0'
$AllowProxyUri = "https://github.com/fmuecke/allowproxy/releases/download/$AllowProxyVersion/allowproxy-$AllowProxyVersion.zip"
$AllowProxySha256 = 'CA812875647E73912D8EB0DFC72DCC718BC373D6C2CB72911C487AC668CE529C'
$AllowProxyStateRoot = Join-Path $InstallRoot 'allowproxy'
$AllowProxyExe = Join-Path $AllowProxyStateRoot 'allowproxy.exe'
$ClaudeCodePolicyDir = Join-Path $env:ProgramFiles 'ClaudeCode'
$ManagedSettings = Join-Path $ClaudeCodePolicyDir 'managed-settings.json'
$ShortcutPath = Join-Path (Join-Path $env:PUBLIC 'Desktop') 'Agent Sandbox.lnk'
$PwshExe = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$BuiltinAdministratorsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$BuiltinUsersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
$EveryoneSid = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$AuthenticatedUsersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-11')
$BroadReadSidValues = @($BuiltinUsersSid.Value, $EveryoneSid.Value, $AuthenticatedUsersSid.Value)

. $ConfigFunctionsSource


function Write-Step { param($m) Write-Host "`n==> $m" -ForegroundColor Cyan }
function Set-AdminOwner {
    param([string]$Path)
    icacls $Path /setowner '*S-1-5-32-544' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not set Administrators as owner of $Path." }
}
# Replaces all explicit ACEs.
function Set-AdminWriteAcl {
    param([string]$Path, [string]$UsersRights, [switch]$Container)

    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to protect linked path: $Path"
    }
    $inherit = if ($Container) { '(OI)(CI)' } else { '' }
    icacls $Path /reset | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not reset permissions on $Path." }
    icacls $Path /inheritance:r /grant:r "*S-1-5-32-544:${inherit}F" "*S-1-5-18:${inherit}F" "*S-1-5-32-545:${inherit}$UsersRights" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not protect $Path." }
    Set-AdminOwner -Path $Path
}
# Creates $Path, or reuses it only if no one but administrators could change it
# or its entries. Handles opened under a looser ACL keep their access after a
# reset, so such a directory must be deleted and created fresh. -KeepAcl leaves
# the ACL of a shared directory as it is.
function Protect-AdminDirectory {
    param([string]$Path, [switch]$KeepAcl, [string]$FileCreatorSid)

    if (Test-Path -LiteralPath $Path) {
        $issue = Get-AgentSandboxAdminItemIssue -Path $Path -FileCreatorSid $FileCreatorSid
        if ($issue) {
            throw "Refusing to reuse ${Path}: $issue Open handles may keep that access. Delete the folder (Remove-AgentSandbox.ps1 removes the sandbox's own folders), then run setup again."
        }
    }
    else {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    if (-not $KeepAcl) { Set-AdminWriteAcl -Path $Path -UsersRights 'RX' -Container }
}
# Resets the owner and DACL of the workspace and everything below it, top-down.
# Each entry is opened relative to its parent's handle and changed through its
# own handle, never through a link: a link is reset itself but not followed.
# Every handle reads data and omits FILE_SHARE_DELETE, so no one can open the
# entry or a folder above it to rename or delete it meanwhile. Handles opened
# before setup keep their access, here as after any reset. Backup and restore
# privileges reach entries whose DACL shuts out administrators.
$WorkspaceAclSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class AgentSandboxWorkspaceAclEditor
{
    [StructLayout(LayoutKind.Sequential)]
    struct AttributeTagInfo { public uint Attributes; public uint ReparseTag; }
    [StructLayout(LayoutKind.Sequential)]
    struct StandardInfo { public long AllocationSize; public long EndOfFile; public uint NumberOfLinks; public byte DeletePending; public byte Directory; }
    [StructLayout(LayoutKind.Sequential)]
    struct UnicodeString { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    struct ObjectAttributes
    {
        public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes;
        public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct IoStatusBlock { public IntPtr Status; public IntPtr Information; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, out AttributeTagInfo info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, out StandardInfo info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, byte[] buffer, uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint length, uint flags);
    [DllImport("ntdll.dll")]
    static extern int NtCreateFile(out SafeFileHandle handle, uint access, ref ObjectAttributes attributes, out IoStatusBlock status,
        IntPtr allocationSize, uint fileAttributes, uint share, uint disposition, uint options, IntPtr eaBuffer, uint eaLength);
    [DllImport("ntdll.dll")]
    static extern int NtSetSecurityObject(SafeFileHandle handle, uint info, byte[] descriptor);
    [DllImport("advapi32.dll")]
    static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint info,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll")]
    static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("ntdll.dll")]
    static extern int RtlAdjustPrivilege(int privilege, [MarshalAs(UnmanagedType.U1)] bool enable,
        [MarshalAs(UnmanagedType.U1)] bool currentThread, [MarshalAs(UnmanagedType.U1)] out bool wasEnabled);
    [DllImport("ntdll.dll")]
    static extern int RtlNtStatusToDosError(int status);

    // READ_DATA (LIST_DIRECTORY on folders) | READ_ATTRIBUTES | READ_CONTROL |
    // WRITE_DAC | WRITE_OWNER | SYNCHRONIZE. Windows enforces the share mode only
    // for handles with data access, so READ_DATA is what pins the entry.
    const uint Access = 0x1 | 0x80 | 0x20000 | 0x40000 | 0x80000 | 0x100000;
    const uint Share = 0x1 | 0x2;    // read | write, no delete
    const uint SynchronousIo = 0x20, BackupIntent = 0x4000, OpenReparsePoint = 0x200000;
    const uint ReparsePointAttribute = 0x400, DirectoryAttribute = 0x10;
    const uint OwnerAndDacl = 0x1 | 0x4;
    const int StatusDeletePending = unchecked((int)0xC0000056);

    static void Check(int status, string what)
    {
        if (status < 0) { throw new Win32Exception(RtlNtStatusToDosError(status), what); }
    }

    static int OpenChild(SafeFileHandle directory, string name, out SafeFileHandle child)
    {
        IntPtr nameBuffer = Marshal.StringToHGlobalUni(name);
        IntPtr namePointer = IntPtr.Zero;
        bool referenced = false;
        try
        {
            directory.DangerousAddRef(ref referenced);
            UnicodeString unicodeName = new UnicodeString {
                Length = (ushort)(name.Length * 2), MaximumLength = (ushort)(name.Length * 2), Buffer = nameBuffer };
            namePointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UnicodeString)));
            Marshal.StructureToPtr(unicodeName, namePointer, false);
            ObjectAttributes attributes = new ObjectAttributes {
                Length = Marshal.SizeOf(typeof(ObjectAttributes)), RootDirectory = directory.DangerousGetHandle(),
                ObjectName = namePointer, Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */ };
            IoStatusBlock status;
            return NtCreateFile(out child, Access, ref attributes, out status, IntPtr.Zero, 0, Share,
                1 /* FILE_OPEN */, SynchronousIo | BackupIntent | OpenReparsePoint, IntPtr.Zero, 0);
        }
        finally
        {
            if (referenced) { directory.DangerousRelease(); }
            Marshal.FreeHGlobal(nameBuffer);
            if (namePointer != IntPtr.Zero) { Marshal.FreeHGlobal(namePointer); }
        }
    }

    static uint GetAttributes(SafeFileHandle handle)
    {
        AttributeTagInfo info;
        if (!GetFileInformationByHandleEx(handle, 9 /* FileAttributeTagInfo */, out info, (uint)Marshal.SizeOf(typeof(AttributeTagInfo)))) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        return info.Attributes;
    }

    static uint GetLinkCount(SafeFileHandle handle)
    {
        StandardInfo info;
        if (!GetFileInformationByHandleEx(handle, 1 /* FileStandardInfo */, out info, (uint)Marshal.SizeOf(typeof(StandardInfo)))) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        return info.NumberOfLinks;
    }

    static List<string> ListNames(SafeFileHandle directory, string path)
    {
        List<string> names = new List<string>();
        byte[] buffer = new byte[65536];
        // FILE_FULL_DIR_INFO: NextEntryOffset at 0, FileNameLength at 60, FileName at 68.
        while (GetFileInformationByHandleEx(directory, 14 /* FileFullDirectoryInfo */, buffer, (uint)buffer.Length))
        {
            for (int offset = 0; ; )
            {
                string name = Encoding.Unicode.GetString(buffer, offset + 68, BitConverter.ToInt32(buffer, offset + 60));
                if (name != "." && name != "..") { names.Add(name); }
                int next = BitConverter.ToInt32(buffer, offset);
                if (next == 0) { break; }
                offset += next;
            }
        }
        int error = Marshal.GetLastWin32Error();
        if (error != 18 /* ERROR_NO_MORE_FILES */) { throw new Win32Exception(error, "Could not list " + path); }
        return names;
    }

    static byte[] GetSecurity(SafeFileHandle handle, string path)
    {
        IntPtr descriptor;
        uint error = GetSecurityInfo(handle, 1 /* SE_FILE_OBJECT */, OwnerAndDacl,
            IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out descriptor);
        if (error != 0) { throw new Win32Exception((int)error, "Could not read the owner and permissions of " + path); }
        try
        {
            byte[] bytes = new byte[GetSecurityDescriptorLength(descriptor)];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            return bytes;
        }
        finally { LocalFree(descriptor); }
    }

    // Writes the descriptor as given. Windows drops the DACL's auto-inherited
    // flag, which only its own propagation sets; the ACEs stay marked inherited,
    // so later changes to the root still propagate to them.
    static void SetSecurity(SafeFileHandle handle, byte[] descriptor, string path)
    {
        Check(NtSetSecurityObject(handle, OwnerAndDacl, descriptor), "Could not set permissions on " + path);
    }

    static void ResetChildren(SafeFileHandle directory, string path, byte[] folder, byte[] file, List<string> skipped)
    {
        foreach (string name in ListNames(directory, path))
        {
            string childPath = path + "\\" + name;
            SafeFileHandle child;
            int status = OpenChild(directory, name, out child);
            if (status == StatusDeletePending) { skipped.Add(childPath + " (being deleted)"); continue; }
            Check(status, "Could not open " + childPath);
            using (child)
            {
                uint attributes = GetAttributes(child);
                bool isFolder = (attributes & DirectoryAttribute) != 0;
                // Hard links share one security descriptor with names outside the workspace.
                // A name added after this check reaches only a file that had no name
                // outside the workspace, which anyone able to add it can also link later.
                if (!isFolder && GetLinkCount(child) > 1) { skipped.Add(childPath + " (hard-linked)"); continue; }
                SetSecurity(child, isFolder ? folder : file, childPath);
                if (isFolder && (attributes & ReparsePointAttribute) == 0) { ResetChildren(child, childPath, folder, file, skipped); }
            }
        }
    }

    static string GetFinalPath(SafeFileHandle handle, string path)
    {
        if (handle.IsInvalid) { throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not open " + path); }
        StringBuilder finalPath = new StringBuilder(32768);
        uint length = GetFinalPathNameByHandleW(handle, finalPath, (uint)finalPath.Capacity, 0);
        if (length == 0 || length >= finalPath.Capacity) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        string resolved = finalPath.ToString();
        if (resolved.StartsWith(@"\\?\UNC\")) { return @"\\" + resolved.Substring(8); }
        return resolved.StartsWith(@"\\?\") ? resolved.Substring(4) : resolved;
    }

    // Returns the real path of an existing item after following every link.
    public static string GetFinalPath(string path)
    {
        using (SafeFileHandle handle = CreateFileW(path, 0x80 /* READ_ATTRIBUTES */, 0x7 /* share all */, IntPtr.Zero, 3 /* OPEN_EXISTING */, 0x02000000 /* BACKUP_SEMANTICS */, IntPtr.Zero))
        {
            return GetFinalPath(handle, path);
        }
    }

    // Returns the entries left unchanged, each with the reason.
    public static List<string> Reset(string path, byte[] root, byte[] folder, byte[] file, Action<byte[]> validateRoot, bool rootOnly)
    {
        bool backupWasEnabled, restoreWasEnabled, ignored;
        Check(RtlAdjustPrivilege(17 /* SeBackupPrivilege */, true, false, out backupWasEnabled), "Could not enable SeBackupPrivilege");
        try
        {
            Check(RtlAdjustPrivilege(18 /* SeRestorePrivilege */, true, false, out restoreWasEnabled), "Could not enable SeRestorePrivilege");
            try
            {
                const uint flags = 0x02000000 | 0x00200000;    // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
                using (SafeFileHandle handle = CreateFileW(path, Access, Share, IntPtr.Zero, 3 /* OPEN_EXISTING */, flags, IntPtr.Zero))
                {
                    string resolved = GetFinalPath(handle, path);
                    uint attributes = GetAttributes(handle);
                    if ((attributes & ReparsePointAttribute) != 0) { throw new InvalidOperationException("Refusing to change permissions on a linked workspace: " + path); }
                    if ((attributes & DirectoryAttribute) == 0) { throw new InvalidOperationException("Workspace is not a directory: " + path); }
                    if (!string.Equals(resolved, path, StringComparison.OrdinalIgnoreCase)) {
                        throw new InvalidOperationException("Refusing to change permissions: workspace " + path + " resolves to " + resolved + " through a link.");
                    }
                    validateRoot(GetSecurity(handle, path));
                    List<string> skipped = new List<string>();
                    SetSecurity(handle, root, path);
                    if (!rootOnly) { ResetChildren(handle, path, folder, file, skipped); }
                    return skipped;
                }
            }
            finally
            {
                if (!restoreWasEnabled) { RtlAdjustPrivilege(18, false, false, out ignored); }
            }
        }
        finally
        {
            if (!backupWasEnabled) { RtlAdjustPrivilege(17, false, false, out ignored); }
        }
    }
}
'@
function Add-WorkspaceAclType {
    # A previous Setup may have loaded AgentSandboxWorkspaceAcl in this host.
    if (-not ('AgentSandboxWorkspaceAclEditor' -as [type])) { Add-Type -TypeDefinition $WorkspaceAclSource }
}
# Setup copies its own files into Program Files after it lets AgentSandbox
# change the workspace, so neither may contain the other. Links are followed;
# a workspace that does not exist yet is resolved through its nearest existing
# parent. Returns why they overlap, or $null.
function Get-InstallerSourceOverlap {
    param([string]$Workspace, [string]$Source)

    Add-WorkspaceAclType
    $existing = [IO.Path]::GetFullPath($Workspace).TrimEnd('\')
    $missing = ''
    while ($existing -and -not (Test-Path -LiteralPath $existing)) {
        $missing = '\' + (Split-Path -Path $existing -Leaf) + $missing
        $existing = Split-Path -Path $existing -Parent
    }
    if (-not $existing) { return $null }
    $workspacePath = [AgentSandboxWorkspaceAclEditor]::GetFinalPath($existing).TrimEnd('\') + $missing
    $sourcePath = [AgentSandboxWorkspaceAclEditor]::GetFinalPath($Source).TrimEnd('\')
    if ("$sourcePath\".StartsWith("$workspacePath\", [StringComparison]::OrdinalIgnoreCase) -or
        "$workspacePath\".StartsWith("$sourcePath\", [StringComparison]::OrdinalIgnoreCase)) {
        return "Setup runs from $sourcePath, which overlaps the workspace $workspacePath."
    }
    return $null
}
function ConvertTo-SecurityDescriptorBytes {
    param([string]$Sddl)

    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
    $bytes = [byte[]]::new($descriptor.BinaryLength)
    $descriptor.GetBinaryForm($bytes, 0)
    return , $bytes
}
# The calling user owns everything. AgentSandbox may create subdirectories at
# the root and has Modify on children. Returns the entries left unchanged.
function Reset-WorkspaceAcl {
    param([string]$Path, [string]$CallingUserSid, [string]$SandboxSid, [switch]$RootOnly)

    Add-WorkspaceAclType
    $modify = '0x1301bf'
    $rootAccess = '0x{0:x}' -f [int]$AgentSandboxWorkspaceRootAccess
    $owner = "O:$CallingUserSid"
    $root = ConvertTo-SecurityDescriptorBytes "${owner}D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;$modify;;;$CallingUserSid)(A;;$rootAccess;;;$SandboxSid)(A;OICIIO;$modify;;;$SandboxSid)"
    $folder = ConvertTo-SecurityDescriptorBytes "${owner}D:AI(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)(A;OICIID;$modify;;;$CallingUserSid)(A;OICIID;$modify;;;$SandboxSid)"
    $file = ConvertTo-SecurityDescriptorBytes "${owner}D:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;$modify;;;$CallingUserSid)(A;ID;$modify;;;$SandboxSid)"
    $validateRoot = [Action[byte[]]]{
        param([byte[]]$Descriptor)

        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorBinaryForm($Descriptor)
        $legacySid = if ($RootOnly) { $SandboxSid }
        $issue = Get-AgentSandboxWorkspaceAclIssue -Acl $acl -Path $Path -InstallerSid $CallingUserSid `
            -RequireProvisionedAcl:$RootOnly -LegacySandboxSid $legacySid
        if ($issue) { throw "Refusing to use the opened workspace: $issue" }
    }
    return [AgentSandboxWorkspaceAclEditor]::Reset([IO.Path]::GetFullPath($Path).TrimEnd('\'), $root, $folder, $file, $validateRoot, $RootOnly)
}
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
function ConvertTo-ClaudePermissionPath {
    param([string]$Path)

    $resolved = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($resolved)
    if ($root -match '^[A-Za-z]:\\$') {
        $drive = $root.Substring(0, 1).ToLowerInvariant()
        $relative = $resolved.Substring($root.Length).TrimEnd('\') -replace '\\', '/'
        if ([string]::IsNullOrWhiteSpace($relative)) {
            return "//$drive"
        }
        return "//$drive/$relative"
    }

    return ($resolved.TrimEnd('\') -replace '\\', '/')
}
function Install-ClaudeManagedSettings {
    param(
        [string]$Source,
        [string]$Destination,
        [string]$SandboxPath
    )

    if (-not (Test-Path $Source)) {
        Write-Warning "  managed settings source not found: $Source"
        return
    }

    $shouldInstall = $false
    if (Test-Path $Destination) {
        Write-Warning 'Claude Code managed settings are machine-wide and shared by all Windows users.'
        $answer = Read-Host "Managed settings already exist at '$Destination'. Overwrite? [y/N]"
        $shouldInstall = ($answer -match '^(y|yes)$')
    }
    else {
        $answer = Read-Host "Install Claude Code managed settings to '$Destination'? [Y/n]"
        $shouldInstall = ($answer -notmatch '^(n|no)$')
    }

    if (-not $shouldInstall) {
        Write-Host '  skipped managed settings deployment.' -ForegroundColor Yellow
        return
    }

    $agentSandboxPath = ConvertTo-ClaudePermissionPath -Path $SandboxPath
    $settingsText = (Get-Content $Source -Raw).Replace('$SANDBOXDIR', $agentSandboxPath)
    try {
        $settingsText | ConvertFrom-Json | Out-Null
    }
    catch {
        throw "Generated managed settings JSON is invalid: $($_.Exception.Message)"
    }

    # The Claude Code policy folder is shared; validate it but change only our file.
    Protect-AdminDirectory -Path (Split-Path $Destination -Parent) -KeepAcl
    Install-AgentSandboxProtectedFile -Destination $Destination -Content $settingsText -UsersRights 'R'
    Write-Host "  wrote $Destination" -ForegroundColor Green
    Write-Host "  substituted `$SANDBOXDIR with $agentSandboxPath" -ForegroundColor Green
    Write-Host '  locked policy file: Administrators/SYSTEM full, Users read' -ForegroundColor Green
}
function Assert-LaunchAsInstallPaths {
    param([string]$InstallRoot, [switch]$RequireAll)

    if ($RequireAll -or (Get-Item -LiteralPath $InstallRoot -Force -ErrorAction SilentlyContinue)) {
        $issue = Get-AgentSandboxAdminItemIssue -Path $InstallRoot
        if ($issue) { throw "Refusing to use launch-as files: $issue" }
        foreach ($name in $LaunchAsComponentFiles) {
            $path = Join-Path $InstallRoot $name
            $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            if (-not $item) {
                if ($RequireAll) { throw "Required launch-as file is missing: $path" }
                continue
            }
            if ($item.LinkType) { throw "Refusing to use linked launch-as file: $path" }
            $issue = Get-AgentSandboxAdminItemIssue -Path $path -File
            if ($issue) { throw "Refusing to use launch-as files: $issue" }
        }
    }
}

function Get-LaunchAsAccounts {
    param([string]$AdminExe)

    $accounts = @(& $AdminExe list)
    if ($LASTEXITCODE -ne 0) {
        throw "Could not list launch-as broker accounts (exit code $LASTEXITCODE)."
    }
    return $accounts
}

function Test-LaunchAsUpgradeRequired {
    param([bool]$OwnedBySetup)

    # A separate broker installation can change these files without updating config.json.
    Assert-LaunchAsInstallPaths -InstallRoot $LaunchAsInstallRoot -RequireAll
    $targetVersion = [version]$LaunchAsVersion.TrimStart('v')
    $upgradeRequired = $false
    foreach ($name in $LaunchAsExecutables) {
        $path = Join-Path $LaunchAsInstallRoot $name
        $versionInfo = (Get-Item -LiteralPath $path).VersionInfo
        $installedVersion = $null
        if ($versionInfo.ProductName -ne 'launch-as' -or
            -not [version]::TryParse($versionInfo.FileVersion, [ref]$installedVersion)) {
            throw "Cannot verify the version of $path. Update the broker separately before running Setup -Update."
        }
        if ($installedVersion -gt $targetVersion) {
            throw "$name is v$installedVersion, newer than this Setup's $LaunchAsVersion. Use a Setup release that supports the installed broker."
        }
        if ($installedVersion -lt $targetVersion) { $upgradeRequired = $true }
    }

    $accounts = @(Get-LaunchAsAccounts -AdminExe $LaunchAsAdminExe)
    if ($UserName -notin $accounts) {
        throw "'$UserName' is no longer enrolled in launch-as. Restore its broker enrollment before updating."
    }
    if ($upgradeRequired -and (-not $OwnedBySetup -or $accounts.Count -ne 1)) {
        throw "This Setup requires launch-as $LaunchAsVersion. Update the shared launch-as broker separately before running Setup -Update."
    }
    return $upgradeRequired
}

function Install-LaunchAs {
    param(
        [string]$InstallRoot,
        [string]$DownloadUri,
        [string]$ExpectedSha256,
        [switch]$PreserveAccount
    )

    Assert-LaunchAsInstallPaths -InstallRoot $InstallRoot

    $tempRoot = Join-Path $env:TEMP ("agent-win-sandbox-launch-as-" + [guid]::NewGuid().ToString('N'))
    $archivePath = Join-Path $tempRoot 'launch-as.zip'
    $extractPath = Join-Path $tempRoot 'extracted'

    try {
        New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
        Invoke-WebRequest -Uri $DownloadUri -OutFile $archivePath

        $actualSha256 = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash
        if ($actualSha256 -ine $ExpectedSha256) {
            throw "launch-as download hash mismatch. Expected $ExpectedSha256, got $actualSha256."
        }

        Expand-Archive -LiteralPath $archivePath -DestinationPath $extractPath -Force
        $releaseFiles = @{}
        foreach ($name in $LaunchAsComponentFiles) {
            $matches = @(Get-ChildItem -LiteralPath $extractPath -Filter $name -File -Recurse)
            if ($matches.Count -ne 1) {
                throw "Expected exactly one $name in the release archive; found $($matches.Count)."
            }
            $releaseFiles[$name] = $matches[0]
        }

        # Removal may uninstall launch-as only if setup installed it where none was.
        if (-not $PreserveAccount -and -not (Test-Path -LiteralPath (Join-Path $InstallRoot 'launch-as-admin.exe'))) {
            $config.setup.installedLaunchAs = $true
            Install-AgentSandboxProtectedFile -Destination $InstalledConfigFile -Content ($config | ConvertTo-Json -Depth 10) -UsersRights 'RX'
        }
        & $releaseFiles['launch-as-admin.exe'].FullName install
        if ($LASTEXITCODE -ne 0) {
            throw "launch-as broker installation failed with exit code $LASTEXITCODE."
        }

        foreach ($name in $releaseFiles.Keys) {
            $installedPath = Join-Path $InstallRoot $name
            if (-not (Test-Path -LiteralPath $installedPath -PathType Leaf)) {
                throw "launch-as installation did not create the expected file: $installedPath"
            }
        }

        $enrolledAccounts = @(Get-LaunchAsAccounts -AdminExe $releaseFiles['launch-as-admin.exe'].FullName)
        if ($UserName -notin $enrolledAccounts) {
            if ($PreserveAccount) { throw "'$UserName' is no longer enrolled in launch-as. The Windows account was kept." }
            & $releaseFiles['launch-as-admin.exe'].FullName create --takeover $UserName --force
            if ($LASTEXITCODE -ne 0) {
                throw "Could not enroll '$UserName' with launch-as (exit code $LASTEXITCODE)."
            }
        }

        Write-Host "  downloaded and verified launch-as package" -ForegroundColor Green
        Write-Host "  installed launch-as service and command-line tools: $InstallRoot" -ForegroundColor Green
        Write-Host "  configured '$UserName' as a launch-as-managed account" -ForegroundColor Green
    }
    finally {
        if (Test-Path $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
# Downloads a hash-pinned release and publishes $Name.exe to $Destination, which
# must be in an admin-only directory.
function Install-PinnedExecutable {
    param(
        [string]$Name,
        [string]$DownloadUri,
        [string]$ExpectedSha256,
        [string]$Destination
    )

    $tempRoot = Join-Path $env:TEMP ("agent-win-sandbox-$Name-" + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
        $archive = Join-Path $tempRoot 'release.zip'
        $extracted = Join-Path $tempRoot 'extracted'
        Invoke-WebRequest -Uri $DownloadUri -OutFile $archive
        $actualHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
        if ($actualHash -ine $ExpectedSha256) {
            throw "$Name download hash mismatch. Expected $ExpectedSha256, got $actualHash."
        }
        Expand-Archive -LiteralPath $archive -DestinationPath $extracted
        $matches = @(Get-ChildItem -LiteralPath $extracted -Filter "$Name.exe" -File -Recurse)
        if ($matches.Count -ne 1) {
            throw "Expected exactly one $Name.exe in the release archive; found $($matches.Count)."
        }
        Install-AgentSandboxProtectedFile -Destination $Destination -Source $matches[0].FullName -UsersRights 'RX'
        Write-Host "  installed hash-verified $Name at $Destination" -ForegroundColor Green
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
function Resolve-ProxyPort {
    param([int]$Port)

    while ($true) {
        $conflicts = @(Get-NetTCPConnection -State Listen -ErrorAction Stop |
            Where-Object { $_.LocalPort -eq $Port })
        if ($conflicts.Count -eq 0) { return $Port }

        Write-Warning "TCP port $Port is already in use by another process (PID: $(($conflicts.OwningProcess | Sort-Object -Unique) -join ', '))."
        do {
            $answer = Read-Host 'Choose a different proxy port (1-65535), or press Enter to cancel setup'
            if ([string]::IsNullOrWhiteSpace($answer)) {
                throw 'Setup cancelled because the proxy port is already in use.'
            }
            $replacementPort = 0
            $validPort = [int]::TryParse($answer.Trim(), [ref]$replacementPort) -and
            $replacementPort -ge 1 -and $replacementPort -le 65535
            if (-not $validPort) { Write-Warning 'Enter a port number from 1 to 65535.' }
        } while (-not $validPort)
        $Port = $replacementPort
    }
}
function Resolve-Settings {
    $settings = Read-AgentSandboxConfig -Path $SettingsDefaultsSource
    $workspaceGiven = $false
    if ($ConfigFile) {
        $override = Read-AgentSandboxConfig -Path $ConfigFile
        if ($override.Contains('setup')) {
            throw "-ConfigFile must not contain the generated 'setup' section: $ConfigFile"
        }
        $settings = Merge-AgentSandboxSettings -Base $settings -Override $override
        $workspaceGiven = $override.Contains('workspace')
    }
    if ($SandboxPath) {
        $settings.workspace = $SandboxPath
    }
    elseif (-not $workspaceGiven) {
        $workspaceInput = Read-Host "Sandbox workspace folder [$($settings.workspace)]"
        if (-not [string]::IsNullOrWhiteSpace($workspaceInput)) { $settings.workspace = $workspaceInput.Trim() }
    }
    if ($ProxyPort) {
        $settings.proxy.port = $ProxyPort
    }
    return $settings
}

function Show-SettingsWarnings {
    param([Collections.IDictionary]$Settings)

    foreach ($warning in (Test-AgentSandboxSettings -Settings $Settings)) {
        Write-Warning $warning
    }
}

function Install-NetworkComponents {
    Write-Step "Installing network proxy $AllowProxyVersion and wfp-lock $WfpLockVersion"
    Protect-AdminDirectory -Path $AllowProxyStateRoot -FileCreatorSid $callingUserSid
    Install-PinnedExecutable -Name 'wfp-lock' -DownloadUri $WfpLockUri `
        -ExpectedSha256 $WfpLockSha256 -Destination $WfpLockExe
    Install-PinnedExecutable -Name 'allowproxy' -DownloadUri $AllowProxyUri `
        -ExpectedSha256 $AllowProxySha256 -Destination $AllowProxyExe
    # Inline mode writes runtime files beside its protected executable.
    $launcherCreateAce = "*${callingUserSid}:(WD)"
    $launcherFileAce = "*${callingUserSid}:(OI)(CI)(IO)M"
    icacls $AllowProxyStateRoot /grant:r $launcherCreateAce $launcherFileAce | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not protect $AllowProxyStateRoot." }
}

function Install-LaunchScripts {
    Write-Step 'Copying trusted launch artifacts to Program Files'
    $launchArtifacts = @(
        [pscustomobject]@{ Name = 'configuration apply command'; Source = $ApplyConfigSource; Destination = $ApplyConfigScript },
        [pscustomobject]@{ Name = 'launcher'; Source = $LauncherSource; Destination = $LauncherScript },
        [pscustomobject]@{ Name = 'checker'; Source = $CheckerSource; Destination = $CheckerScript },
        [pscustomobject]@{ Name = 'exposure diagnostic'; Source = $ExposureCheckSource; Destination = $ExposureCheckScript },
        [pscustomobject]@{ Name = 'shell initializer'; Source = $ShellInitSource; Destination = $ShellInitScript },
        [pscustomobject]@{ Name = 'Developer Shell command'; Source = $DevShellSource; Destination = $DevShellScript },
        [pscustomobject]@{ Name = 'Claude command'; Source = $ClaudeWrapperSource; Destination = $ClaudeWrapperScript },
        [pscustomobject]@{ Name = 'Copilot command'; Source = $CopilotWrapperSource; Destination = $CopilotWrapperScript }
    )
    foreach ($artifact in $launchArtifacts) {
        if (-not (Test-Path -LiteralPath $artifact.Source -PathType Leaf)) {
            throw "$($artifact.Name) source not found: $($artifact.Source)"
        }
        Install-AgentSandboxProtectedFile -Destination $artifact.Destination -Source $artifact.Source -UsersRights 'RX'
        Write-Host "  wrote $($artifact.Destination)" -ForegroundColor Green
    }
}

function Assert-SandboxIdle {
    param([string]$SandboxSid)

    $profile = Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$SandboxSid'"
    if ($profile -and $profile.Loaded) { throw "Close all '$UserName' sessions before updating." }
}

function Update-AgentSandbox {
    foreach ($path in $BootstrapRoot, $InstalledConfigFile) {
        $issue = Get-AgentSandboxAdminItemIssue -Path $path -File:($path -eq $InstalledConfigFile)
        if ($issue) { throw "Refusing to update: $issue" }
    }
    $config = Read-AgentSandboxConfig -Path $InstalledConfigFile
    $setup = $config['setup']
    $settings = Get-AgentSandboxSettings -Config $config
    Show-SettingsWarnings -Settings $settings
    if ($setup -isnot [Collections.IDictionary] -or $setup['userName'] -ne $UserName -or
        $setup['proxyOwnerSid'] -ne $callingUserSid -or $setup['provisionedWorkspace'] -ne $settings.workspace) {
        throw 'Update requires the original installing account and a config for the provisioned workspace.'
    }
    $sandboxUser = Get-LocalUser -Name $UserName
    $sandboxSid = $sandboxUser.SID.Value
    if ((Get-LocalGroupMember -SID $BuiltinAdministratorsSid).SID.Value -contains $sandboxSid) {
        throw "Refusing to update while '$UserName' is an administrator."
    }
    $workspaceIssue = Get-AgentSandboxWorkspaceIssue -Path $settings.workspace -InstallerSid $callingUserSid -RequireProvisionedAcl
    $migrateRoot = [bool]$workspaceIssue
    if ($migrateRoot) {
        $workspaceIssue = Get-AgentSandboxWorkspaceIssue -Path $settings.workspace -InstallerSid $callingUserSid `
            -RequireProvisionedAcl -LegacySandboxSid $sandboxSid
    }
    if (-not $workspaceIssue) { $workspaceIssue = Get-InstallerSourceOverlap -Workspace $settings.workspace -Source $PSScriptRoot }
    if ($workspaceIssue) { throw "Refusing to update: $workspaceIssue" }
    $upgradeLaunchAs = Test-LaunchAsUpgradeRequired -OwnedBySetup:($setup['installedLaunchAs'] -eq $true)
    Assert-SandboxIdle -SandboxSid $sandboxSid

    $backup = Join-Path $InstallRoot "config.backup-$([guid]::NewGuid().ToString('N')).json"
    Install-AgentSandboxProtectedFile -Destination $backup -Source $InstalledConfigFile -UsersRights 'R'
    Write-Host "  configuration backup: $backup" -ForegroundColor Green

    # Invalidate the hash for older launchers as well. A failed component
    # update leaves the new launcher and Apply-Config blocked until a retry.
    $setup['updateInProgress'] = $true
    [void]$setup.Remove('appliedSettingsHash')
    Install-AgentSandboxProtectedFile -Destination $InstalledConfigFile -Content ($config | ConvertTo-Json -Depth 10) -UsersRights 'RX'
    Assert-SandboxIdle -SandboxSid $sandboxSid
    if ($migrateRoot) {
        $accountName = "$([Environment]::MachineName)\$UserName"
        $running = Get-Process -IncludeUserName | Where-Object UserName -EQ $accountName | Select-Object -First 1
        if ($running) { throw "Close all processes running as '$accountName' before migrating the workspace root." }
        Write-Step 'Updating permissions on the workspace root'
        $null = Reset-WorkspaceAcl -Path $settings.workspace -CallingUserSid $callingUserSid -SandboxSid $sandboxSid -RootOnly
        $workspaceIssue = Get-AgentSandboxWorkspaceIssue -Path $settings.workspace -InstallerSid $callingUserSid -RequireProvisionedAcl
        if ($workspaceIssue) { throw "The workspace root did not pass validation: $workspaceIssue" }
    }

    # Publish scripts that recognize the update state before changing binaries.
    Install-AgentSandboxProtectedFile -Destination $ConfigFunctionsScript -Source $ConfigFunctionsSource -UsersRights 'RX'
    Install-AgentSandboxProtectedFile -Destination $RemoveScript -Source $RemoveSource -UsersRights 'RX'
    Install-LaunchScripts

    $null = Stop-AgentSandboxProxyProcess -Exe $AllowProxyExe
    if ($upgradeLaunchAs) {
        Write-Step "Updating launch-as to $LaunchAsVersion"
        Install-LaunchAs -InstallRoot $LaunchAsInstallRoot -DownloadUri $LaunchAsDownloadUri `
            -ExpectedSha256 $LaunchAsSha256 -PreserveAccount
    }
    if ((Get-LocalUser -Name $UserName).SID.Value -ne $sandboxSid) {
        throw "The SID of '$UserName' changed during the update."
    }
    Install-NetworkComponents

    $setup['version'] = $Version
    $setup['launchAsVersion'] = $LaunchAsVersion
    $setup['wfpLockVersion'] = $WfpLockVersion
    $setup['allowProxyVersion'] = $AllowProxyVersion
    [void]$setup.Remove('updateInProgress')
    Install-AgentSandboxProtectedFile -Destination $InstalledConfigFile -Content ($config | ConvertTo-Json -Depth 10) -UsersRights 'RX'
    & $ApplyConfigSource
    Write-Step 'Update complete. The sandbox account, profile and workspace were preserved.'
}

# --- 0. Sanity ----------------------------------------------------------------
if (-not (Test-Path $PwshExe -PathType Leaf)) {
    throw "PowerShell 7 is required but was not found at $PwshExe. Install it machine-wide before setup."
}
$pwshVersion = & $PwshExe -NoLogo -NoProfile -Command '$PSVersionTable.PSVersion.ToString()'
if ($LASTEXITCODE -ne 0) {
    throw "PowerShell 7 at $PwshExe could not be started."
}
$callingUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name  # DOMAIN\user
$callingUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($Update) {
    if ($PSBoundParameters.ContainsKey('ConfigFile') -or $PSBoundParameters.ContainsKey('SandboxPath') -or $PSBoundParameters.ContainsKey('ProxyPort')) {
        throw '-Update keeps the installed settings. Edit config.json and run Apply-Config.ps1 to change settings after the update.'
    }
    $issue = Get-AgentSandboxAdminItemIssue -Path $InstallRoot
    if ($issue) { throw "Refusing to update: $issue" }
    # Reserve the protected installation for one updater. Windows removes the
    # lock on close, including when a failed installer process exits.
    $updateLock = [IO.FileStream]::new((Join-Path $InstallRoot 'update.lock'), [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    try { Update-AgentSandbox }
    finally { $updateLock.Dispose() }
    Wait-WindowClose -Message 'Press Enter to close this window.'
    return
}
if ((Test-Path -LiteralPath $InstallRoot) -or (Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue)) {
    throw "Agent Sandbox is already installed. Use -Update to keep the account or run $RemoveScript for a clean reinstall."
}

$callingProfile = $env:USERPROFILE
Write-Step "PowerShell 7: $pwshVersion"
Write-Step "Calling user: $callingUser"
Write-Step "Protecting profile: $callingProfile"

# --- 0b. Resolve and validate settings ----------------------------------------
# Validate settings and resolve port conflicts before changing accounts, files,
# or network policy.
$settings = Resolve-Settings
Show-SettingsWarnings -Settings $settings
$settings.proxy.port = Resolve-ProxyPort -Port $settings.proxy.port
$null = Test-AgentSandboxSettings -Settings $settings
$SandboxPath = $settings.workspace
$ProxyPort = $settings.proxy.port
Write-Step "Proxy port: $ProxyPort"
Write-Step "Sandbox workspace: $SandboxPath"
# A previous AgentSandbox account could have replaced the workspace with a link.
$workspaceIssue = Get-AgentSandboxWorkspaceIssue -Path $SandboxPath -InstallerSid $callingUserSid -AllowMissing
if (-not $workspaceIssue) { $workspaceIssue = Get-InstallerSourceOverlap -Workspace $SandboxPath -Source $PSScriptRoot }
if ($workspaceIssue) {
    throw "Refusing to use the sandbox workspace: $workspaceIssue Review or move it, then run setup again."
}
if (Test-Path -LiteralPath $SandboxPath) {
    Write-Warning "Setup makes you the owner of everything in $SandboxPath and replaces all its permissions: only Administrators, SYSTEM, you, and AgentSandbox keep access."
    $answer = Read-Host 'Sandbox workspace already exists. Reset its permissions and use it? [y/N]'
    if ($answer -notmatch '^(y|yes)$') {
        Write-Host 'Cancelled. Choose another workspace folder or review the existing workspace first.' -ForegroundColor Yellow
        Wait-WindowClose -Message 'Press Enter to close this window.' -Color Yellow
        exit 1
    }
    Write-Host "  using existing shared workspace: $SandboxPath" -ForegroundColor Yellow
}

# --- 1. Install cleanup and write configuration -------------------------------
# Stage the remover and its helper before recording state or provisioning the
# account so the installed copy can clean up after a later step fails.
Write-Step 'Installing the removal script and configuration in Program Files'
if (-not (Test-Path -LiteralPath $RemoveSource -PathType Leaf)) {
    throw "Removal script source not found: $RemoveSource"
}
Protect-AdminDirectory -Path $InstallRoot
Protect-AdminDirectory -Path $BootstrapRoot
Install-AgentSandboxProtectedFile -Destination $ConfigFunctionsScript -Source $ConfigFunctionsSource -UsersRights 'RX'
Install-AgentSandboxProtectedFile -Destination $RemoveScript -Source $RemoveSource -UsersRights 'RX'
Write-Host "  cleanup script for PowerShell 7: $RemoveScript" -ForegroundColor Green

# Record setup state before installing components so cleanup knows what to undo.
$config = Merge-AgentSandboxSettings -Base $settings -Override @{
    setup = [ordered]@{
        version              = $Version
        createdAtUtc         = (Get-Date).ToUniversalTime().ToString('o')
        userName             = $UserName
        installedByUser      = $callingUser
        launchAsVersion      = $LaunchAsVersion
        wfpLockVersion       = $WfpLockVersion
        allowProxyVersion    = $AllowProxyVersion
        proxyOwnerSid        = $callingUserSid
        provisionedWorkspace = $SandboxPath
        # Set before the action they record, so removal knows what to undo.
        installedLaunchAs    = $false
        networkLockApplied   = $false
    }
}
Install-AgentSandboxProtectedFile -Destination $InstalledConfigFile -Content ($config | ConvertTo-Json -Depth 10) -UsersRights 'RX'
Write-Host "  wrote $InstalledConfigFile" -ForegroundColor Green

# --- 1a. Install and enroll the broker-managed user --------------------------
Write-Step "Installing launch-as $LaunchAsVersion and creating '$UserName'"
Install-LaunchAs -InstallRoot $LaunchAsInstallRoot `
    -DownloadUri $LaunchAsDownloadUri -ExpectedSha256 $LaunchAsSha256

# Hard guard: make sure it is NOT an administrator
$sandboxUser = Get-LocalUser -Name $UserName
$sandboxSid = $sandboxUser.SID.Value
$adminMembers = Get-LocalGroupMember -SID $BuiltinAdministratorsSid -ErrorAction SilentlyContinue
if ($adminMembers | Where-Object { $_.SID -and ($_.SID.Value -eq $sandboxSid) }) {
    Write-Warning "'$UserName' is in Administrators. Removing for safety."
    Remove-LocalGroupMember -SID $BuiltinAdministratorsSid -Member $sandboxUser
}

# --- 1b. Harden the account ---------------------------------------------------
# The broker uses the INTERACTIVE logon type to create the account's independent
# console session. Do not deny interactive logon; deny only the logon types the
# account never needs (network, RDP), set sane password flags, and hide it from
# the welcome screen.
Write-Step "Hardening '$UserName'"

# Password flags: never expires (avoid surprise launcher breakage), user can't
# change it (no self-service needed).
$u = Get-LocalUser -Name $UserName
Set-LocalUser -Name $UserName -PasswordNeverExpires $true -UserMayChangePassword $false
Write-Host "  password: never-expires, user-cannot-change" -ForegroundColor Green

# Deny NETWORK and REMOTE INTERACTIVE (RDP) logon rights via secedit.
# (Interactive + the launch-as path are intentionally left allowed.)
$sid = $u.SID.Value
$tmp = Join-Path $env:TEMP "claude_sandbox_secpol"
$inf = "$tmp.inf"; $sdb = "$tmp.sdb"
secedit /export /cfg $inf /quiet

# Read existing deny lists (if any) and append our SID, avoiding duplicates.
$content = Get-Content $inf
function Add-SidToRight {
    param([string[]]$Lines, [string]$Right, [string]$Sid, [string]$AccountName)
    $marker = "*$Sid"
    # Find the line index of an existing right entry, if any.
    $rightIdx = -1
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        if ($Lines[$i] -match "^\s*$Right\s*=") { $rightIdx = $i; break }
    }
    if ($rightIdx -ge 0) {
        # Already present in EITHER form (secedit may store *SID or bare name)?
        $val = ($Lines[$rightIdx] -split '=', 2)[1]
        $hasSid = $val -like "*$marker*"
        $hasName = $val -match "(^|[=,\s])$([regex]::Escape($AccountName))([,\s]|$)"
        if (-not ($hasSid -or $hasName)) {
            $Lines[$rightIdx] = "$($Lines[$rightIdx]),$marker"
        }
        return $Lines
    }
    # No existing entry: insert right after the [Privilege Rights] header.
    $hdrIdx = -1
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        if ($Lines[$i].Trim() -eq '[Privilege Rights]') { $hdrIdx = $i; break }
    }
    $newLine = "$Right = $marker"
    if ($hdrIdx -ge 0) {
        $before = if ($hdrIdx -ge 0) { $Lines[0..$hdrIdx] } else { @() }
        $after = if ($hdrIdx + 1 -le $Lines.Count - 1) { $Lines[($hdrIdx + 1)..($Lines.Count - 1)] } else { @() }
        return @($before + $newLine + $after)
    }
    # Header missing (unexpected): append a fresh section.
    return @($Lines + '[Privilege Rights]' + $newLine)
}
$content = Add-SidToRight -Lines $content -Right 'SeDenyNetworkLogonRight'           -Sid $sid -AccountName $UserName
$content = Add-SidToRight -Lines $content -Right 'SeDenyRemoteInteractiveLogonRight' -Sid $sid -AccountName $UserName
Set-Content -Path $inf -Value $content -Encoding Unicode

secedit /configure /db $sdb /cfg $inf /areas USER_RIGHTS /quiet
Remove-Item $inf, $sdb -ErrorAction SilentlyContinue
Write-Host "  denied network + RDP logon (interactive left intact for launcher)" -ForegroundColor Green

# Hide from the Welcome / login screen (cosmetic + discourages manual login).
$ualPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
if (-not (Test-Path $ualPath)) { New-Item -Path $ualPath -Force | Out-Null }
New-ItemProperty -Path $ualPath -Name $UserName -Value 0 -PropertyType DWord -Force | Out-Null
Write-Host "  hidden from the login screen" -ForegroundColor Green

# --- 1c. Protected proxy and account-scoped network lock --------------------
Install-NetworkComponents

# --- 1d. Apply network settings -----------------------------------------------
& $ApplyConfigSource

# --- 2. Shared workspace permissions -----------------------------------------
Write-Step "Configuring shared workspace at $SandboxPath"
if (-not (Test-Path -LiteralPath $SandboxPath)) {
    New-Item -ItemType Directory -Path $SandboxPath -Force | Out-Null
    Write-Host "  created $SandboxPath" -ForegroundColor Green
}
# Folders created above the workspace inherit their parent's permissions.
$workspaceIssue = Get-AgentSandboxWorkspaceIssue -Path $SandboxPath -InstallerSid $callingUserSid
if ($workspaceIssue) {
    throw "Refusing to use the sandbox workspace: $workspaceIssue Review or move it, then run setup again."
}
$unchanged = @(Reset-WorkspaceAcl -Path $SandboxPath -CallingUserSid $callingUserSid -SandboxSid $sandboxSid)
# The launcher runs this check; fail here rather than at the next launch.
$workspaceIssue = Get-AgentSandboxWorkspaceIssue -Path $SandboxPath -InstallerSid $callingUserSid -RequireProvisionedAcl
if ($workspaceIssue) {
    throw "The workspace is not as provisioned: $workspaceIssue Review it, then run setup again."
}
Write-Host "  made $callingUser the owner and granted $UserName Modify on the workspace contents" -ForegroundColor Green
Write-Host "  $UserName can create subdirectories at the workspace root. Create new files inside a subdirectory." -ForegroundColor Green
if ($unchanged) {
    # Hard-linked files share their permissions with a name outside the workspace.
    Write-Warning "Left $($unchanged.Count) item(s) with their old permissions; $UserName may lack access to them:"
    $unchanged | Select-Object -First 10 | ForEach-Object { Write-Warning "  $_" }
    if ($unchanged.Count -gt 10) { Write-Warning "  ... and $($unchanged.Count - 10) more" }
}

# --- 3. Optional Claude Code managed settings deployment --------------------
Write-Step "Optional Claude Code managed settings"
Install-ClaudeManagedSettings -Source $ManagedSettingsSource -Destination $ManagedSettings -SandboxPath $SandboxPath

# --- 4. Verify the calling user's profile is not world/Users-readable --------
# On a standard Windows config, C:\Users\<you> is accessible only to that user,
# SYSTEM, and Administrators. A Standard user (AgentSandbox) is denied by default,
# so NO explicit deny ACEs are needed - and explicit denies are brittle
# (they override everything and are a classic source of lockouts). Instead we
# VERIFY the assumption and warn loudly if the profile ACL is too permissive.
Write-Step "Verifying your profile is not readable by Users/Everyone"

$acl = Get-Acl -Path $callingProfile
$risky = $acl.Access | Where-Object {
    $_.AccessControlType -eq 'Allow' -and
    $_.FileSystemRights -match 'Read|FullControl|Modify' -and
    (Test-IdentitySidIn -Identity $_.IdentityReference -SidValues $BroadReadSidValues)
}

if ($risky) {
    Write-Warning "Your profile '$callingProfile' grants read access to a broad group:"
    $risky | ForEach-Object {
        Write-Warning "    $($_.IdentityReference) : $($_.FileSystemRights)"
    }
    Write-Warning "This means '$UserName' may be able to read your secrets. This is a"
    Write-Warning "MISCONFIGURED system. Fix the profile ACL (remove the broad grant)"
    Write-Warning "rather than relying on per-path denies. The boundary depends on this."
}
else {
    Write-Host "  OK - profile is not exposed to Users/Everyone." -ForegroundColor Green
    Write-Host "  '$UserName' is denied your profile by default Windows ACLs." -ForegroundColor Green
}

# --- 5. Report machine-wide PowerShell and Git -------------------------------
Write-Step "PowerShell 7 and Git (machine-wide)"

Write-Host "  pwsh: $PwshExe ($pwshVersion)" -ForegroundColor Green

$gitCmd = Get-Command git.exe -ErrorAction SilentlyContinue
$git = if ($gitCmd) { $gitCmd.Source } else { $null }
if ($git) {
    Write-Host "  git: $git" -ForegroundColor Green
}
else {
    Write-Warning "  git not on machine PATH. Install Git for Windows machine-wide."
}

# Standard users can run machine-wide tools without extra Program Files grants.

# --- 6. Copy trusted launch artifacts into Program Files ---------------------
Install-LaunchScripts

# --- 6b. Desktop shortcut for double-click launch ----------------------------
Write-Step "Creating desktop shortcut"

if (-not (Test-Path $LauncherScript)) {
    throw "Installed launcher not found at $LauncherScript."
}
try {
    $wsh = New-Object -ComObject WScript.Shell
    $sc = $wsh.CreateShortcut($ShortcutPath)
    $sc.TargetPath = $PwshExe
    $sc.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$LauncherScript`""
    $sc.WorkingDirectory = $SandboxPath
    $sc.IconLocation = "$PwshExe,0"
    $sc.Description = 'Launch a PowerShell terminal for low-privilege coding agents'
    $sc.Save()

    Write-Host "  created $ShortcutPath" -ForegroundColor Green
}
catch {
    throw "Could not create desktop shortcut at ${ShortcutPath}: $($_.Exception.Message)"
}

# --- 7. Done ------------------------------------------------------------------
Write-Step "Setup complete" -ForegroundColor Cyan
Write-Host @"
To start an Agent Sandbox terminal, use the desktop shortcut:

  $ShortcutPath

Inside the sandbox, run 'sandbox-help' to list the available commands.

NOTE:
  - Keep secrets in your own Windows profile or another location AgentSandbox
    cannot read. Shared folders, drives, and vaults outside your profile need
    separate review.
  - AgentSandbox has its own Windows Credential Manager and profile. Set up its
    ADO PAT/git credential separately, scoped minimally.
  - COPILOT_GITHUB_TOKEN is stored for AgentSandbox when the Copilot wrapper
    first prompts for its fine-grained PAT. Every process running as that user
    can read it.

"@
Wait-WindowClose -Message 'Press Enter to close this window.'
