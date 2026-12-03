# TailRoute

TailRoute optimizes access to a Tailscale peer by measuring actual download throughput across nodes from an existing Clash/Mihomo subscription.

It uses a persistent `tsnet` auxiliary identity, an authenticated SOCKS connection, a dedicated Windows TUN and a target-only IPv4 `/32` route. An independent Mihomo instance carries the auxiliary connection to Hong Kong DERP through the selected subscription node. Tailscale encryption and DERP remain part of the connection.

The current release targets a Windows x64 client, one peer using the `hkg` relay region, and locally initiated IPv4 TCP/UDP traffic. Other peers retain their native Tailscale routes. Your regular proxy application's configuration and system proxy are separate.

## Requirements

- Windows 10/11 x64, administrator rights and .NET Framework 4.8.
- Both devices signed into the same tailnet, with permission to authorize one auxiliary device.
- An HTTPS Clash/Mihomo subscription retrievable from this computer's network, with working paths to Hong Kong DERP.
- A static HTTP resource on the target's Tailscale IPv4 address, between 128 KiB and 2 MiB, with HEAD, Content-Length and byte-range support.
- PowerShell 7.5+ and Go 1.27.4+ for building from source.

## Deploy

Install [PowerShell](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-windows), [Go](https://go.dev/dl/) and [Tailscale](https://tailscale.com/download/windows) first, then open PowerShell in the extracted project directory.

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\Build.ps1
Copy-Item .\examples\config.example.json .\config.local.json
notepad .\config.local.json
# Run the next command from an elevated PowerShell 7 terminal:
pwsh -ExecutionPolicy Bypass -File .\Install.ps1 -ConfigPath .\config.local.json
```

Set your target Tailscale IPv4, subscription URL and benchmark URL in the configuration. The installer opens the official Tailscale device authorization page once. Subsequent node changes and restarts reuse the same auxiliary identity.

For a target without a suitable HTTP resource, copy the built benchmark server to the target Windows device and run:

```powershell
.\benchmark-server.exe -listen 100.64.0.20:8080
```

Keep the server running for background measurements; startup instructions are in the deployment guide. This exposes `/routebench.bin`, generated entirely in memory. Use the target's own Tailscale address and permit that port through its firewall.

The floating switch controls the channel. Every genuine OFF-to-ON action requires one bounded download comparison, independently metered and exempt from the automatic daily/monthly budgets. Each run still has a 12 MiB cap. The UI distinguishes a connected channel from an unfinished comparison, and reports completion only after the matching request has qualified measurements and its selected target route is confirmed active. Failed, cancelled or deferred measurements remain pending. A completed comparison can retain the current route; it does not imply that every node in the subscription was tested. Its settings entry manages the independent subscription, measurement budgets and usage history. To change the target, edit the configuration and rerun the installer with `-Reconfigure`.

Measurements require 60 seconds of target inactivity. A normal two-hour check uses at most 12 nodes including the current route, four valid 128 KiB screens, and two finalists with two complete downloads each. Recent same-network throughput results help order candidates; geography never decides the winner. Each batch remains bounded by 12 MiB and five minutes of measurement, plus idle time and cleanup; budgets and large resources can reduce its size.

Only two attributed current-route measurements below the configured floor (128 KiB/s by default) can expand the search across the subscription. A single dip or unattributed failure does not trigger expansion. Expanded search stops at the first twice-confirmed route whose minimum speed exceeds the floor by 10%. Deferred finalists remain eligible in later batches. If all currently testable nodes have been attempted without success, the UI reports the unmet floor and waits two hours before another check. Coverage distinguishes attempted nodes, full confirmations, and failures. This is a usable-speed search, not a claim of an exhaustive global optimum. Automatic budgets default to 64 MiB daily and 1024 MiB monthly; manual switch requests remain separately metered and exempt from those automatic caps.

```powershell
pwsh -ExecutionPolicy Bypass -File .\Uninstall.ps1
pwsh -ExecutionPolicy Bypass -File .\scripts\Test.ps1
pwsh -ExecutionPolicy Bypass -File .\scripts\Package.ps1
```

Uninstall keeps the local auxiliary identity for reuse. Add `-PurgeIdentity` for full local identity removal.

See the [Chinese README](README.md), [deployment guide](docs/DEPLOYMENT.md), [architecture](docs/ARCHITECTURE.md) and [configuration reference](docs/CONFIGURATION.md).

## Upload to GitHub

Upload the contents of this directory to the repository root. Keep `README.md`, `Install.ps1`, `src/` and `.github/` at the top level, and include `.gitignore` and `.gitattributes`. Do not add an extra enclosing `TailRoute/` directory.

Keep personal configuration, subscription URLs, device identity, logs and local build outputs out of the upload. On pushes and pull requests, the included workflow attempts to build, test and verify the source archive. Successful runs retain a source ZIP and its SHA-256 file in Actions artifacts for 14 days. Install and run TailRoute on your Windows device using the deployment steps above. See the [GitHub upload guide](docs/GITHUB.md) for details.

Project code: [MIT](LICENSE). Dependency notices: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
