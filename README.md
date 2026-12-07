# Agent Win Sandbox

<img width="640" height="360" alt="image" src="https://github.com/user-attachments/assets/641b6d56-cc92-46b3-a48c-b53a0c94e5e1" />

**Let coding agents edit and build on Windows without running them under your everyday account.**

Keep your native toolchain and terminal. Your agent runs as a separate standard user with its own profile, a shared workspace, and limits on filesystem and outbound network access. No Docker or WSL required.

## Why this exists

This project started because we couldn't find a practical, vendor-supported way to contain different coding agents on Windows while keeping the native tools we already used. Sandboxing built into one agent doesn't automatically cover the others.

[Microsoft Execution Containers (MXC)](https://github.com/microsoft/mxc) is changing that. MXC integration is planned for upcoming releases. The current setup runs independently of MXC and includes launch commands for **Claude Code** and **GitHub Copilot CLI**. Other native Windows agents can run in the same shell.

## Try it in Windows Sandbox

With Windows Sandbox enabled, [download and extract the ZIP](https://github.com/fmuecke/agent-win-sandbox/archive/refs/heads/main.zip). Open PowerShell 7 in the extracted folder and run:

```powershell
.\Run-Demo.ps1
```

This opens an Agent Sandbox terminal in a disposable guest. Try `sandbox-help`, then close the guest to discard it. No host accounts or policies are changed.

**Installing on your own machine?** See the [Full Guide](docs/FULL-GUIDE.md) for requirements, setup, and configuration.

## FAQ

**Why not just use `runas` or `PsExec`?** Switching users alone doesn't give you the workspace and network restrictions described here. Agent Win Sandbox also starts a separate Windows logon session while keeping the shell in your terminal.

**What if my agent already has a Windows sandbox?** Use it if it meets your needs. Agent Win Sandbox is useful when you want the same setup across agents or a separate Windows profile for their credentials and configuration.

**Is this a replacement for a VM?** No. It’s a lightweight alternative that isolates the agent from your Windows session and restricts what it can access on the host through process controls and Windows access permissions (ACLs). The agent can use your installed tools without sharing your identity or accounts, and there’s no second OS to maintain. It still shares the host’s Windows kernel. If you need a separate kernel, use a VM. See the [Threat Model](docs/threat-model.md) for the details.

## Built with

- [launch-as](https://github.com/fmuecke/launch-as): separate logon session and filesystem restrictions.
- [wfp-lock](https://github.com/fmuecke/wfp-lock): outbound network rules for the sandbox account.
- [allowproxy](https://github.com/fmuecke/allowproxy): proxy forwarding to allowlisted hosts and ports.

## Contributing

Found a bug or have an idea? [Open an issue](https://github.com/fmuecke/agent-win-sandbox/issues). Focused pull requests are welcome. For code changes, run `.\Run-Tests.ps1` in PowerShell 7 and include what you tested.

[Changelog](CHANGELOG.md) · [GPL-3.0-or-later](LICENSE)
