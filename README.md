# agent-win-sandbox

<img width="640" height="360" alt="image" src="https://github.com/user-attachments/assets/641b6d56-cc92-46b3-a48c-b53a0c94e5e1" />

> Give coding agents their own Windows identity, restricted filesystem access, and controlled path to the internet. Keep your familiar PowerShell terminal and development tools.

- **Protect your account:** the agent runs as a separate standard user, away from your personal credentials and interactive desktop.
- **Restrict file access:** launch-as 1.5.0 with `--restrict-access` enforces filesystem restrictions around the workspace and agent profile while keeping Windows and installed development tools usable.
- **Control network egress:** outbound TCP/UDP is limited to a local proxy that forwards only to destinations in your allowlist.
- **See what is exposed:** run `sandbox-exposure` to check the agent's actual reach, authority, containment, and monitoring controls.
- **Stay in your tools:** the console runs in Windows Terminal or the integrated terminal of VS Code or Visual Studio.

Identity separation, filesystem restrictions, protected configuration, and network policy together provide strong practical containment for everyday agentic development. The agent still shares your Windows host; the [shared-host model](#the-shared-host-model) explains the remaining responsibilities.

**Historical baseline, before the launch-as 1.5.0 update (October 2026):** the exposure checker scored an AgentSandbox session **51–67/100**, versus **17–31/100** for a regular developer session. Both used checker profile `default/5`; evidence coverage was 85% and 87%, respectively; the sandbox assessment was marked incomplete.
These are control-assessment ranges, not a multiplier for security or breach risk, and do not measure the new filesystem restriction. Results depend on the machine and session.

Currently supported with built-in commands:

- Claude Code
- GitHub Copilot CLI
- Visual Studio Dev Shell - to have the tools available for the agent

Of course any other agent like OpenCode can be installed within the Agent Sandbox and run normally.

### What it does

- Separates agent credentials, configuration, and installation into
  `C:\Users\AgentSandbox`.
- Runs console agents through a passwordless broker in an independent logon
  session and noninteractive desktop.
- Applies `launch-as --restrict-access` to the agent shell and its descendants.
- Protects the launcher, [`launch-as`](https://github.com/fmuecke/launch-as), network tools, bootstrap, checker, and managed-settings
  files in admin-write locations.
- Restricts the sandbox account's outbound TCP/UDP to the local proxy port with
  [`wfp-lock`](https://github.com/fmuecke/wfp-lock); [`allowproxy`](https://github.com/fmuecke/allowproxy) forwards only allowlisted destinations.

### The shared-host model

Windows file permissions are often permissive for ordinary users, especially in shared folders and application data. A separate account alone does not make everything else on the machine private.

Think of the agent as a roommate. The filesystem restriction adds strong locks to rooms it should not enter, but you still need to avoid leaving sensitive files and credentials in shared spaces. The workspace, agent profile, and accessible system locations remain part of that shared environment. An isolated VM is closer to a locked room with no windows, perhaps with Wi-Fi: it has its own filesystem, with only the host resources you deliberately share.

This setup combines substantial restrictions with the convenience of your installed Windows tools. Keep unrelated secrets out of the agent's reach, review shared resources, and use a disposable VM when you need a separate operating-system boundary for adversarial code.

### Filesystem restriction

Every session uses launch-as 1.5.0 with `--restrict-access`. It combines a write-restricted token with temporary folder ACL denies. Ordinary path-based reads are restricted to the agent profile, configured workspace, Windows, and Program Files trees, subject to their existing permissions. System locations retain their normal ACLs and can still contain writable paths; this is not a guarantee that all writes stay in the workspace.

The broker checks and applies the restriction on each launch and rejects launches if preparation fails. Concurrent restricted sessions share their allowed workspaces; temporary denies are removed after the account's last session tree exits. During that time, pinned directories cannot be renamed or deleted by any user.

The restriction is path-based rather than an exact filesystem allowlist. Folder names and loose files in allowed-path ancestors can remain accessible. File-ID opens, previously opened handles, hard-link aliases, remote shares, and unmounted volumes are outside this restriction. New base folders and mounted volumes are covered only on the next launch. Abrupt broker termination can leave temporary denies behind. See the [launch-as 1.5.0 filesystem contract](https://github.com/fmuecke/launch-as/blob/v1.5.0/README.md#launch) for details.

### Learn more in the [F.A.Q.](https://github.com/fmuecke/agent-win-sandbox#faq)
- [Why not PsExec or runas.exe?](#why-not-psexec-or-runasexe)
- [Why doesn't Microsoft build something like this?](#why-doesnt-microsoft-build-something-like-this)

### What it does not protect against

- Prompt injection itself, Windows privilege-escalation vulnerabilities, or host compromise.
- Exfiltration through services included in the proxy allowlist.
- Misuse or loss of data still accessible to `AgentSandbox`, including its workspace and credentials.
- Snapshots, resource limits, centralized audit logs, or automatic kill switches.

### Requirements

- Windows 10 or 11 with machine-wide PowerShell 7
- Administrator rights for setup, removal, and policy installation
- Highly recommended: machine-wide Visual Studio and Git for Windows

## Try it in Windows Sandbox

With [Windows Sandbox](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file)
enabled, run this from PowerShell 7:

```powershell
.\Run-Demo.ps1
```

The demo packages the checkout or release beside the script, maps that package and PowerShell 7 read-only, and installs AgentSandbox inside a fresh guest.
It opens a visible AgentSandbox console for exploration; try `sandbox-exposure` or `sandbox-help`. That console uses one of the pinned broker's two session
slots; you can open one more with the desktop shortcut. Git, Visual Studio, and agent sign-ins are not preconfigured. 
Close Windows Sandbox to discard the guest. Host accounts and policies are untouched; the generated package and `.wsb` file remain under `dist\demo-runs`.

Use `-ProxyPort 18080` to try another port, or `-PrepareOnly` to create and inspect the `.wsb` configuration before opening it.

## Installation

Run Setup without `-Update` for a fresh installation. Use `-Update` for an existing installation with a protected workspace.

Run once from PowerShell 7, using the account that will normally launch the sandbox. Setup requests administrator elevation when needed:

```powershell
.\Setup-AgentSandbox.ps1 -ProxyPort 8080
```

Run setup and any source copy of the removal script from a reviewed release or a clone the agent cannot write. An elevated script in an agent-writable checkout runs whatever the agent changed in it, with administrator rights. Setup refuses to run from inside the workspace.

Setup optionally deploys the Claude Code managed settings to `C:\Program Files\ClaudeCode\managed-settings.json`; it asks before replacing an existing file because this policy is machine-wide and shared by every Claude Code user. 
It downloads and hash-verifies the `launch-as` package, then lets `launch-as-admin` install the broker and all command-line tools together under `C:\Program Files\launch-as`. It also installs pinned `wfp-lock` and `allowproxy` binaries under protected `C:\Program Files\agent-win-sandbox`, writes the protected `config.json`, and runs `Apply-Config.ps1` to apply the per-user WFP lock. The launcher passes the proxy policy directly to `allowproxy -config-json`, derived from `config.json`. Background mode keeps a temporary JSON and PID file beside `allowproxy\allowproxy.exe` until the proxy stops; no separate policy file is maintained.
The launcher starts the proxy under the launcher account. Setup enrolls `AgentSandbox` and creates the `Agent Sandbox` Public Desktop shortcut.

## Update an installation

Close your Agent Sandbox terminals. Run Setup from a trusted copy under the same Windows account that originally installed Agent Sandbox:

```powershell
.\Setup-AgentSandbox.ps1 -Update
```

The update replaces the installed scripts, `wfp-lock`, and `allowproxy`. It reuses `launch-as` at the pinned version and can upgrade an older broker that Setup installed and only `AgentSandbox` uses. Manage shared brokers separately. If the installed broker is newer than the pin, use a Setup release that supports it.

The update keeps the sandbox account, profile, workspace, and current settings. It backs up `config.json` as `config.backup-*.json` in `C:\Program Files\agent-win-sandbox` before replacing components and prints the backup path. To retry a failed update, resolve the reported error and rerun `-Update`. The launcher refuses to start until the components are updated and the settings are applied and verified. Wait for Setup to exit before running `Apply-Config.ps1` separately.

If the sandbox account has the older inheritable Modify grant on the workspace root, the update migrates the root ACL. Files and subdirectories keep their existing permissions.
Component directories are not added to `PATH`.

### Configuration

All settings live in `C:\Program Files\agent-win-sandbox\config.json`, which only administrators can modify:

```json
{
  "workspace": "C:\\AgentSandbox",
  "proxy": {
    "port": 8080,
    "allowedHosts": ["api.anthropic.com:443", "claude.ai:443"]
  },
  "directEndpoints": [
    { "endpoint": "10.0.0.5:1433", "label": "Database server" }
  ]
}
```

- `proxy.allowedHosts`: `host:port` destinations the proxy forwards to.
- `directEndpoints`: IP literals (`10.0.0.5:1433`, `[2001:db8::5]:443`) the sandbox may reach directly, bypassing the proxy. Each needs a label that explains why. Host names are rejected: the WFP lock matches addresses. At most 31 entries.
- Setup also writes a generated `setup` section; do not edit it.

Fresh setup merges settings from `config\agent-sandbox.json` defaults, then `-ConfigFile`, then `-SandboxPath` and `-ProxyPort`. Objects merge key by key, and lists are replaced. An update preserves the installed settings. Edit `config.json` after the update to change them.

```powershell
.\Setup-AgentSandbox.ps1 -ConfigFile .\my-sandbox.json
```

To change settings without setup, edit `config.json` as administrator, close all AgentSandbox sessions, then run the following command. It requests administrator elevation when needed:

```powershell
& "$env:ProgramFiles\agent-win-sandbox\Apply-Config.ps1"
```

The launcher refuses to start while settings are unapplied, or if a non-admin can modify the config or the bootstrap scripts. Every session verifies the WFP lock against `config.json` first and closes on mismatch. A workspace change requires removal and a new setup.

Setup resets the owner and permissions of everything in an existing workspace after confirmation; see [workspace protection](docs/FULL-GUIDE.md#workspace-protection).

The shared workspace remains untouched by removal.

Start the sandbox with that shortcut, or run:

```powershell
& 'C:\Program Files\agent-win-sandbox\Start-AgentSandbox.ps1'
```

The terminal provides:

```powershell
devshell       # Enter the Visual Studio Developer Shell
claude         # Install, update, or launch Claude Code
copilot        # Install, update, or launch GitHub Copilot CLI
sandbox-check  # Check the sandbox configuration
sandbox-exposure # Assess this session with the configured workspace and user profile allowed
sandbox-help   # Show these commands
```

`claude` installs Claude Code per-user through Anthropic's native installer.
`copilot` downloads GitHub's latest Windows x64 release into `~\.local\bin` and verifies it against the release's `SHA256SUMS.txt`. No npm or WinGet is used.
`sandbox-exposure` reports the access currently available to the session; the checker itself does not enforce isolation.
`sandbox-exposure` always passes the configured workspace and sandbox user profile as allowed paths; explicit `-AllowedPath` values are added to them. The standalone checker reads no sandbox configuration: `& 'C:\Program Files\agent-win-sandbox\Test-AgentSandboxExposure.ps1' -AllowedPath 'C:\AgentSandbox','C:\Users\AgentSandbox'`.
The checker saves `assessment-<timestamp>.json` under `AppData\Local\agent-win-sandbox\Reports` in the current Windows account's profile and prints the full path last. Use `-Markdown` to also save a `.md` report in that directory. Reports created by the sandbox account remain accessible to that account.

On first Copilot launch, enter a user-owned fine-grained PAT with `Copilot Requests` as its only added permission and minimal repository access.
The wrapper stores it as the sandbox user's persistent `COPILOT_GITHUB_TOKEN`. Every process running as `AgentSandbox` can read it; scope and expire it accordingly.

Rotate or remove that token with:

```powershell
copilot -SetToken
copilot -ClearToken
```

## Daily use

Open `Agent Sandbox` as the same Windows account that ran setup. The launcher starts the proxy if needed, then the installed `launch-as-broker` starts an enrolled `AgentSandbox` console in the current terminal pane without a password prompt.
The shell verifies the WFP lock and sets `HTTP_PROXY` and `HTTPS_PROXY` to `http://127.0.0.1:8080` (or the configured port). 
Multiple sessions share one proxy. Run `sandbox-help`, then start the agent or Developer Shell you need.

## Embed into Windows terminal or Visual Studio

Open a PowerShell 7 terminal in your preferred host:

- **Windows Terminal:** open a PowerShell 7 tab.
- **VS Code:** select **View > Terminal**, then choose PowerShell 7.
- **Visual Studio:** select **View > Terminal**. If it opens Developer PowerShell instead of PowerShell 7, run `& 'C:\Program Files\PowerShell\7\pwsh.exe'` first.

Then run this command in that terminal pane:

```powershell
& 'C:\Program Files\agent-win-sandbox\Start-AgentSandbox.ps1'
```

The pane becomes the `AgentSandbox` console; run `claude`, `copilot`, or `devshell` there. The IDE itself and its other terminals still run as your normal Windows user.

## Removal

Run the installed removal script from PowerShell 7. It requests administrator elevation when needed and keeps the new window open for review.

```powershell
& 'C:\Program Files\agent-win-sandbox\Remove-AgentSandbox.ps1'
```

This stops the proxy and removes the account's WFP lock, user and profile, installed sandbox files, broker enrollment, shortcut, and installed `wfp-lock` and `allowproxy` executables.
It uninstalls the `launch-as` broker and executables when no other broker accounts remain. 
It keeps the workspace, such as `C:\AgentSandbox`, and any older network-tool copies in Program Files that other tools may use.

## Important notes

- Install agent CLIs per-user under `C:\Users\AgentSandbox`, not machine-wide or in your main profile.
- The workspace and sandbox profile remain available to the agent. Treat credentials stored there as usable by every process running as `AgentSandbox`.
- Claude managed settings do not govern Copilot CLI. Configure each agent's permissions independently.
- The default `proxy.allowedHosts` list is intentionally small. Agent sign-in, updates, and package feeds may need additional reviewed destinations.
- Each `directEndpoints` entry bypasses the proxy for that address and port. A loopback entry exposes a local service on this machine to the agent; setup and `Apply-Config.ps1` warn about it.
- WFP covers outbound TCP/UDP attributed to `AgentSandbox`; ICMP and brokered DNS or traffic under another identity remain outside that per-user lock. The proxy controls destination hosts and ports, not HTTPS content. See the [threat model](docs/threat-model.md#proxy-settings-and-strict-egress).

## Tests

Run all regression suites from PowerShell 7:

```powershell
.\Run-Tests.ps1
```

Each suite runs in a separate process. The runner reports all failures and exits with code 1 if any suite fails. Add `-ProxyExecutable C:\tools\allowproxy.exe` to include the optional proxy binary integration test.

## References

- [Changelog](CHANGELOG.md)
- [Full guide](docs/FULL-GUIDE.md)
- [Threat model](docs/threat-model.md)
- [Todo and decisions](docs/todo-and-decisions.md)
- [Codex Windows sandbox concepts and notes](docs/codex-sandbox.md)
- [The Shorthand Guide to Everything Agentic Security](docs/the-security-guide.md)
- [Claude Code sandbox environments](https://code.claude.com/docs/en/sandbox-environments)

--- 

## FAQ

### Why not `PsExec` or `runas.exe`?

Both `PsExec` and `runas.exe` can start the agent under a dedicated Windows user, but they do not provide the same isolation as `launch-as`.

In testing, both approaches retain the interactive user's **logon SID** in the child token. Consequently, the sandboxed process can still access processes belonging to the interactive user (`OpenProcess`/`VM_READ`) and, when launched interactively, shares the user's desktop. Identity separation therefore does **not** establish the intended security boundary.

They also provide poor terminal integration: launching under the other user creates a separate console window rather than attaching the process cleanly to the existing terminal. This makes them unsuitable for workflows such as running an agent directly inside a VS Code integrated terminal.

`launch-as` instead creates an **independent logon session with its own logon SID** and provides terminal integration while preserving that boundary.

### Why doesn't Microsoft build something like this?

They do — but it is not a general solution yet.

Microsoft is actively developing [MXC (Microsoft eXecution Containers)](https://github.com/microsoft/mxc), and GitHub already uses it to provide local sandboxing for **GitHub Copilot CLI** and the **GitHub Copilot app**. It provides OS-level restrictions for filesystem, network, credentials, and process capabilities.

However, GitHub's Windows sandboxing is still experimental/public preview and currently requires a **Windows Insider build**. It is also integrated specifically into GitHub Copilot; tools such as **Claude Code do not currently gain MXC sandboxing automatically**.

So MXC is a very promising direction and may eventually become the preferred Windows primitive for agent containment. Today, `agent-win-sandbox` fills a different gap: it provides a harness-independent security boundary that can be used with different coding agents on normally deployed Windows systems.

Further reading:

- [GitHub: Cloud and local sandboxes for Copilot](https://github.blog/changelog/2026-06-02-cloud-and-local-sandboxes-for-github-copilot-now-in-public-preview/)
- [GitHub Docs: Using local sandboxing](https://docs.github.com/en/copilot/how-tos/cloud-and-local-sandboxes/using-local-sandboxing)
- [Microsoft MXC](https://github.com/microsoft/mxc)

### Can I use other agents?

Yes. Install any native Windows agent under `AgentSandbox` and run it there.
Only Claude Code and Copilot CLI have built-in wrappers.

### Should I run Codex agent inside Agent Sandbox?

Usually no. Run Codex directly with its native Windows `elevated` sandbox. It
already uses dedicated lower-privilege users, filesystem boundaries, network egress,
local policy, and a private desktop. See [Windows
sandbox](https://learn.chatgpt.com/docs/windows/windows-sandbox),
[permissions and sandboxing](https://learn.chatgpt.com/docs/sandboxing).

Use Agent Sandbox as an outer layer only when Codex needs broad access, cannot
use `elevated`, or needs a separate credential/profile boundary. Verify the
active sandbox mode before relying on it.

### What else is it for?

Use it as a low-trust automation identity, not a second desktop. It separates credentials, token caches, shell history, browser state, and per-user installs.

---

## License

[GPL-3.0-or-later](LICENSE) © 2026 Florian Mücke
