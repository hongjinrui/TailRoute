# Third-party components

The source ZIP contains TailRoute source and dependency manifests. The build script copies the installed PowerShell runtime by default and obtains other runtime distributions from their upstream release locations. An optional flag downloads the pinned upstream PowerShell distribution instead.

| Component | Use | License / upstream |
| --- | --- | --- |
| Tailscale / tsnet | Auxiliary tailnet identity and encrypted peer networking | [BSD-3-Clause](https://github.com/tailscale/tailscale/blob/v1.104.7/LICENSE) |
| Mihomo | Independent subscription proxy and dedicated TUN | [GPL-3.0](https://github.com/MetaCubeX/mihomo/blob/v1.19.21/LICENSE) |
| PowerShell | Runtime supervision, routing and installer | [MIT](https://github.com/PowerShell/PowerShell/blob/v7.6.9/LICENSE.txt) |
| Node.js | Download measurement runner | [Node.js license and bundled notices](https://github.com/nodejs/node/blob/v24.19.0/LICENSE) |
| Wintun | Windows TUN driver | [Signed distribution and its included license](https://www.wintun.net/) |
| Go | Building the auxiliary and benchmark services | [BSD-3-Clause and bundled notices](https://go.dev/LICENSE) |

Go dependency versions and checksums are recorded in `src/peer-node/go.mod` and `go.sum`. Each dependency retains its own license. Runtime versions, official download URLs and archive checksums are recorded in `dependencies.lock.json`.

For a binary distribution, retain the notices shipped with the dependencies and satisfy the redistribution terms of the included components, including Mihomo's corresponding-source requirements. The Wintun project supplies signed DLLs under the license included with its archive.
