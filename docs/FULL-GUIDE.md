# agent-win-sandbox full guide

Run AI coding agents as a dedicated standard Windows user in a fixed workspace
without Docker or WSL. The launcher opens a plain PowerShell 7 terminal;
start your coding agent as needed.

> **Threat model:** This reduces blast radius for a generally trusted machine;
> it is not hard containment against a determined attacker with your
> privileges. It helps contain agent mistakes and prompt-injection overreach.
> Use a VM when strong isolation is required.

## Components

1. **`Setup-AgentSandbox.ps1`** (elevated, once) creates and hardens the
   `AgentSandbox` local user, creates its workspace, applies ACLs and
   account-scoped WFP policy, installs the proxy and locked
   Program Files control files, checks PowerShell 7, and creates the shortcut.
2. **`managed-settings.json`** (optional, elevated) deploys Claude Code policy
   that disables bypass/auto modes, restricts web, hooks, MCP, plugin-sideload,
   and agent-control-file surfaces, and pre-approves routine read-only Git and
   build verbs.
3. **`Start-AgentSandbox.ps1`** (normal privilege, per session) uses the
   launcher-owned proxy and installed [`launch-as`](https://github.com/fmuecke/launch-as) broker to start a plain
   PowerShell 7 terminal as the sandbox user in an independent logon session.
4. **`Check-AgentSandbox.ps1`** (read-only) verifies account, ACL, network lock,
   shell commands, policy, workspace, and toolchain state. It prints
   PASS/WARN/FAIL and exits non-zero on FAIL.
5. **`Remove-AgentSandbox.ps1`** (elevated) removes generated sandbox state and
   installed components when unused. It leaves the shared workspace and ACLs.

### Setup details

Setup creates `AgentSandbox` when absent and:

- Enrolls the account with `launch-as-broker`, which owns a temporary per-launch
  password; the launcher and its caller never receive that password.
- Denies network and RDP logon; sets password-never-expires and
  user-cannot-change-password; hides the user from the sign-in screen; leaves
  interactive logon enabled because the broker needs it.
- Proposes `C:\AgentSandbox` as the complete workspace directory and grants
  that user Modify access to its contents; see
  [workspace protection](#workspace-protection).
- Warns if your profile is readable by Users or Everyone.
- Blocks sandbox-account outbound TCP/UDP except the configured loopback proxy
  port and labeled `directEndpoints` with
  [`wfp-lock`](https://github.com/fmuecke/wfp-lock).
- Installs [`allowproxy`](https://github.com/fmuecke/allowproxy) with
  inline JSON derived from `proxy.allowedHosts`. The launcher starts one proxy
  shared by all sessions.
- Installs fresh by default. `-Update` refreshes a supported installation in
  place. `Apply-Config.ps1` applies edited settings.
- Installs both network executables in the private, admin-write
  `C:\Program Files\agent-win-sandbox` folder. Removal deletes that folder
  with the rest of the generated state; older shared Program Files copies remain.
- Records configuration in `C:\Program Files\agent-win-sandbox\config.json` and
  installs the launcher, checker, and shell commands there with admin-write /
  Users-RX permissions. After hash verification, `launch-as-admin` installs the
  broker and all four launch-as executables together under
  `C:\Program Files\launch-as` with component-owned protected permissions.

### Workspace protection

Setup replaces the workspace permissions. Only Administrators, SYSTEM, you, and
`AgentSandbox` keep access, and nothing is inherited from the parent folder.
`AgentSandbox` can create subdirectories at the workspace root, edit existing
root files in place, and modify files anywhere inside subdirectories. Keep
repositories in subdirectories so tools can create files and save by
replacement. Windows uses the file-creation permission for setting reparse
points too. The root is protected from deletion, renaming, relinking, and
permission changes by `AgentSandbox`.

If the workspace folder already exists, setup asks before it resets it. It
then makes you the owner of every file and folder in it and replaces their
permissions with the ones inherited from the workspace. Setup:

- changes each entry through a handle to the entry itself, so links in the
  workspace are reset but never followed;
- holds each entry and the folders above it open, so no one can newly open
  them to move them out of the workspace meanwhile;
- leaves hard-linked files unchanged and lists them, because they share their
  permissions with a file outside the workspace;
- refuses a workspace that is a link, or lies under a link or a folder that
  someone other than Administrators, SYSTEM, or you could replace;
- checks the owner and permissions on the same workspace handle it resets,
  and refuses a workspace that someone else owns or may re-permission;
- refuses a workspace that contains the setup files or lies inside them,
  because setup copies those files into Program Files after the reset.

Programs that already have a file in the workspace open keep the access they
were granted. Close other programs using the workspace before setup.

Fresh setup requires that no Agent Sandbox installation exists. Use the update
procedure for an existing installation. The launcher and checker refuse a
workspace that fails the current path or root permission checks.

Optional policy deployment writes
`C:\Program Files\ClaudeCode\managed-settings.json`, makes it admin-write /
Users-read, and asks whether to overwrite an existing file. This Claude Code
policy is machine-wide, so multiple sandbox accounts share it.

## Why a separate user

Claude Code normally has your OS access, including to environment variables,
SSH keys, PATs, and credential stores. On native Windows, the practical OS
boundary is a separate low-privilege user: Windows ACLs prevent access to paths
that user cannot read or write. This complements Claude Code permission prompts
and managed-settings rules.

| Layer | Protects against | Enforced by |
|---|---|---|
| NTFS ACLs | Access to your secrets and system directories | Windows kernel |
| Managed settings | High-risk modes and agent-control-file edits | Claude Code |
| Permission prompts | Unreviewed command execution | Claude Code |
| Logon hardening | Network/RDP logon as the sandbox user | Windows user rights |
| Network lock and proxy | Direct outbound TCP/UDP and unlisted destinations | WFP and `allowproxy` |

## Try it in Windows Sandbox

With Windows Sandbox enabled, run `.\Run-Demo.ps1` from PowerShell 7. The demo
opens a disposable guest and starts an Agent Sandbox terminal there. Git,
Visual Studio, and agent sign-ins are not preconfigured. Try `sandbox-help`
to list commands or `sandbox-exposure` to inspect the session. Closing the
guest discards it without changing host accounts or policies. The generated
package and `.wsb` file remain under `dist\demo-runs`.

Use `-ProxyPort` if the demo needs another port, or `-PrepareOnly` to generate
the configuration without opening the guest.

## Prerequisites

- Windows 10 or 11 on a dedicated or trusted development machine
- Machine-wide PowerShell 7
- Visual Studio Pro or later and Git for Windows when needed
- Administrator rights for setup, removal, and policy installation

## Agent commands

Every Agent Sandbox terminal provides:

```powershell
devshell       # Activate the Visual Studio Developer Shell in this terminal
claude         # Install, update, or launch Claude Code
copilot        # Install, update, or launch GitHub Copilot CLI
sandbox-check  # Run the read-only checker
sandbox-exposure # Run the standalone exposure checker with -AllowedPath
sandbox-help   # Show this list
```

Other native Windows agents, such as OpenCode, can be installed for
`AgentSandbox` from inside the sandbox and run normally; they have no dedicated
wrapper.

The `claude` wrapper uses Anthropic's native Windows installer and prefers
`C:\Users\AgentSandbox\.local\bin\claude.exe`. Its PowerShell and
nonessential-traffic environment settings apply only to Claude and its child
processes.

The `copilot` wrapper downloads
`https://github.com/github/copilot-cli/releases/latest/download/copilot-win32-x64.zip`,
verifies it against the same release's `SHA256SUMS.txt`, and installs
`C:\Users\AgentSandbox\.local\bin\copilot.exe`. No npm or WinGet is used.
Installed Copilot versions use `copilot update`.

On first launch, the wrapper asks for a user-owned fine-grained GitHub PAT
beginning with `github_pat_`, `Copilot Requests` as its only added permission,
and minimal repository access. It stores the PAT as the sandbox user's
persistent `COPILOT_GITHUB_TOKEN`; every process running as `AgentSandbox` can
read it. Use `copilot -SetToken` to replace it and `copilot -ClearToken` to
remove it.

## Setup

Run Setup from a trusted copy that the sandbox agent cannot modify. An elevated
script runs with administrator rights, including any changes made to it. Do
not keep the setup files in the sandbox workspace.

Run from PowerShell 7 using the Windows account that will normally launch
Agent Sandbox. Setup requests elevation if needed:

```powershell
.\Setup-AgentSandbox.ps1
```

Setup prompts for the workspace folder (default `C:\AgentSandbox`),
confirmation to reset an existing workspace, and optional managed-settings
deployment. It installs and enrolls the broker-managed account without
displaying its password. For an existing installation, see
[Update an installation](#update-an-installation).

Start the sandbox:

```powershell
& 'C:\Program Files\agent-win-sandbox\Start-AgentSandbox.ps1'
```

The `Agent Sandbox` desktop shortcut does the same. Verify inside it with:

```powershell
sandbox-check
```

Run the checker elevated for full user-rights, HKLM, and other-profile checks.
On first use, configure each agent and source-control credential separately
with minimal scopes and expiry.

For daily use, start the shortcut or launcher from the same account that ran
setup. The broker starts the enrolled console in the same pane without a
password prompt. The shell verifies the WFP lock before accepting agent work;
multiple sessions share the proxy.

### Use a terminal inside your IDE

Open a PowerShell 7 pane in Windows Terminal, VS Code, or Visual Studio and run
the same `Start-AgentSandbox.ps1` command shown above. Only that pane becomes
the Agent Sandbox session. The IDE and its other terminals still run under
your normal Windows account.

### Check the session's exposure

`sandbox-exposure` reports what the current session can access; it does not
enforce isolation. By default the wrapper treats the workspace and sandbox
profile as allowed. The JSON report is written under
`%LOCALAPPDATA%\agent-win-sandbox\Reports` for the account running the check.
Use `sandbox-exposure -Markdown` to also save a Markdown report. Reports
created inside the sandbox are accessible to that account.

## Update an installation

Close all Agent Sandbox terminals. Run Setup from a trusted copy with the
same Windows account that originally installed the sandbox:

```powershell
.\Setup-AgentSandbox.ps1 -Update
```

The update preserves the sandbox account, profile, workspace, and current
settings. It saves a `config.backup-*.json` copy under
`C:\Program Files\agent-win-sandbox` and prints its path. It updates the
installed scripts and network tools, reuses a matching `launch-as` broker,
and upgrades an older one only if Setup installed it and AgentSandbox is its
sole enrolled account. Manage shared brokers separately. If the broker is newer
than the supported pin, use a Setup release that supports it.

An older workspace root with inheritable Modify permissions is migrated
without resetting its contents. If an update fails, fix the reported error
and rerun `-Update`. Wait for Setup to finish before running
`Apply-Config.ps1` separately.

## Configuration

Settings live in `C:\Program Files\agent-win-sandbox\config.json` and require
administrator rights to edit. For a fresh install, Setup merges the defaults
in `config\agent-sandbox.json`, then `-ConfigFile`, then `-SandboxPath` and
`-ProxyPort`. Objects merge key by key; lists are replaced.

A minimal override for the proxy destinations:

```json
{
  "proxy": {
    "allowedHosts": ["api.anthropic.com:443", "claude.ai:443"]
  }
}
```

Save the override as `my-sandbox.json` and use
`.\Setup-AgentSandbox.ps1 -ConfigFile .\my-sandbox.json` for a fresh install.
See the [default config](../config/agent-sandbox.json) for the full shape.
The default allowlist is intentionally small; sign-in, updates, or package
feeds may require additional reviewed destinations. See the
[network boundary](threat-model.md#proxy-settings-and-strict-egress) before
adding a direct endpoint.

For an existing installation, edit the installed config as administrator,
leave the generated `setup` section unchanged, close all Agent Sandbox
sessions, and apply the settings from PowerShell 7:

```powershell
& "$env:ProgramFiles\agent-win-sandbox\Apply-Config.ps1"
```

The launcher refuses to start while settings are unapplied. To change the
workspace path, remove the installation and run fresh Setup. Removal leaves
the old workspace in place.

## Removal

Run the installed removal script from PowerShell 7. It requests administrator
elevation when needed and keeps the new window open for review.

```powershell
& 'C:\Program Files\agent-win-sandbox\Remove-AgentSandbox.ps1'
```

Setup installs the remover and its helper before provisioning the account or
network controls. If the installed script is missing, use the copy from the
matching trusted release.

This removes the sandbox account and profile, including its per-user agent
installs, settings, and Copilot PAT environment variable. It also removes
the broker enrollment, generated Program Files state, network lock, proxy process,
hidden-login registry value, and desktop shortcuts. It keeps the workspace—for example,
`C:\AgentSandbox`—and its ACLs. Close all Agent Sandbox terminals first;
removal stops before changing state when the `AgentSandbox` profile is still
loaded. It removes the installed network executables and uninstalls `launch-as`
when no other broker accounts remain. It also cleans up after a setup that
failed partway, and leaves alone a `launch-as` that such a setup never touched.

Removal runs `launch-as-admin.exe` and `wfp-lock.exe` only if non-administrators
cannot change them or their folders. It stops the proxy process without running
it. The network lock is found by account name, so removal keeps the account
until the lock is removed, and keeps the Program Files state and `launch-as`
until the account is gone, so a later run can finish. If it cannot run
`wfp-lock.exe` safely, or the file is missing after a lock may have been
applied, it stops before any change. Then remove the lock with a trusted `wfp-lock.exe remove
--user AgentSandbox` and run removal again with `-NetworkLockRemoved`.

## Broker-managed account

`launch-as-broker` owns the `AgentSandbox` password. For each console launch it
generates a temporary password, uses it only to create an independent logon
session, then discards it. The launcher never prompts for, reads, stores, or
sends that password. The console remains in the caller's terminal pane through
the broker's terminal bridge, but the child is not placed on the caller's
interactive desktop.

The broker uses a separate console logon session for each agent terminal.

The Copilot PAT is currently stored as plaintext in the sandbox user's
environment. This separates it from the developer's identity but does not hide
it from agents or build processes running as `AgentSandbox`. Use only the
user-owned fine-grained `Copilot Requests` permission and set a short expiry.

## Limitations

- Windows profile ACLs protect your personal profile from a standard user.
  The launcher also applies `launch-as --restrict-access`. See the
  [filesystem boundary](threat-model.md#filesystem-access-restrictions);
  do not assume the workspace is the only accessible path.
- Install agent CLIs only under `AgentSandbox`; the checker verifies the
  expected per-user locations.
- Native Windows has no bubblewrap sandbox. Prefer or layer native sandboxing
  when Anthropic provides it.
- Managed settings add defense in depth, not a guarantee; keep Claude Code
  updated against permission-bypass vulnerabilities.
- `AgentSandbox` has a writable profile for agent configuration and its own
  scoped credentials; treat everything in that profile as agent-accessible.
- Claude Code managed settings do not apply to GitHub Copilot CLI.
- Debugging system processes requires elevation. Keep it separate from this
  low-privilege agent session—for example, use elevated Visual Studio with
  agent mode off.
- The WFP lock restricts outbound TCP/UDP attributed to `AgentSandbox` but
  does not cover ICMP or DNS and other traffic brokered under another identity.
  Proxy variables are routing hints; the WFP lock is the per-user enforcement.
  Audit local brokers such as BITS, WebClient, Docker, and WSL/Hyper-V.
  Use a controlled VM or network route where bypass must be impossible; see the
  [threat model](threat-model.md#proxy-settings-and-strict-egress).
- Mapped-drive checks are hints, not access proofs. The bootstrap warns about
  mapped drives and Network Shortcuts visible in the sandbox session; it does
  not inspect another user's Credential Manager or prove server authorization.

## Why not Docker or WSL?

Use them when the workload fits. This project instead supports native Windows
toolchains that cannot move to Linux containers without losing their toolchain.

## Regression tests

Run `.\Run-Tests.ps1` from PowerShell 7. The runner reports failed suites and
exits nonzero on failure. Pass `-ProxyExecutable` with the path to a built
`allowproxy.exe` to include the optional proxy integration test.

## Further reading

- [Codex Windows sandbox notes](codex-sandbox.md)
- [Agentic security guide](the-security-guide.md)
- [Project decisions](todo-and-decisions.md)

## License

[GPL-3.0-or-later](../LICENSE)

## Status

Personal, opinionated, and not affiliated with Anthropic.
