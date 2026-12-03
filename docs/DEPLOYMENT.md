# 部署

## 端点准备

本机与目标设备先加入同一个 Tailnet。执行 `tailscale status --json`，确认目标的 Tailscale IPv4、在线状态及 `Relay: hkg`。

目标服务需要允许辅助设备访问。辅助设备在首次安装时加入 Tailnet，名称为 `tailroute-电脑名`。目标防火墙及 Tailnet 访问规则按这个辅助设备的身份生效。

测速 URL 使用目标的 Tailscale IPv4，不使用域名或公网地址。例如：

```text
http://100.64.0.20:8080/routebench.bin
```

资源长度大于 128 KiB、至多 2 MiB，HEAD 返回 Content-Length，Range 请求返回 206 和正确的 Content-Range。建议使用附带测速服务提供的 1 MiB 数据。

## 可选测速服务

Windows 构建结果位于 `.build/bin/benchmark-server.exe`。复制到目标后运行：

```powershell
.\benchmark-server.exe -listen 100.64.0.20:8080
```

Linux 目标可在具有 Go 的环境中构建：

```bash
cd src/benchmark-server
GOOS=linux GOARCH=amd64 go build -trimpath -o benchmark-server .
./benchmark-server -listen 100.64.0.20:8080
```

服务只处理 `/routebench.bin` 的 GET、HEAD 和字节范围读取。数据在内存中生成，进程重启时重新生成。为该进程设置系统服务或登录启动项，可以让测速资源随目标设备恢复。

已有符合条件的静态 HTTP 服务时，将它的地址填入 `Benchmark.Url` 即可。

## 测速服务开机启动（Windows）

在目标 Windows 设备上，以管理员身份打开 PowerShell。将下例 IP 换成目标自己的 Tailscale IPv4，并将 `$server` 换成已复制的 `benchmark-server.exe` 的完整路径：

```powershell
$target = '100.64.0.20'
$server = 'C:\TailRouteBenchmark\benchmark-server.exe'
$action = New-ScheduledTaskAction -Execute $server -Argument ('-listen ' + $target + ':8080')
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([timespan]::Zero) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'TailRoute-Benchmark' -Action $action -Trigger $trigger -Settings $settings -User SYSTEM -RunLevel Highest -Force
New-NetFirewallRule -Name 'TailRoute-Benchmark' -DisplayName 'TailRoute benchmark (Tailscale)' -Direction Inbound -Action Allow -Protocol TCP -LocalAddress $target -LocalPort 8080 -RemoteAddress '100.64.0.0/10' -InterfaceAlias 'Tailscale'
Start-ScheduledTask -TaskName 'TailRoute-Benchmark'
```

手动启动的同端口测速进程应先退出。服务绑定目标的 Tailscale 地址；目标开机时 Tailscale 地址尚未就绪，计划任务会每分钟重试，最多十次。使用已有常驻 HTTP 服务时，继续使用该服务即可。

移除这项可选服务：

```powershell
Stop-ScheduledTask -TaskName 'TailRoute-Benchmark'
Unregister-ScheduledTask -TaskName 'TailRoute-Benchmark' -Confirm:$false
Remove-NetFirewallRule -Name 'TailRoute-Benchmark'
```

## 构建网络

默认构建复制已安装的 PowerShell 7 运行时，过滤启动配置文件，并在项目的独立目录中运行后台脚本。使用 `Build.ps1 -DownloadPowerShell` 可改为下载清单内固定版本的官方 PowerShell 分发包。

构建需要访问 Go 模块服务、GitHub Releases、nodejs.org 和 wintun.net。Go 模块代理通过标准的 [`GOPROXY` 环境变量](https://go.dev/ref/mod#environment-variables)选择。例如在当前 PowerShell 终端使用可访问的模块镜像：

```powershell
$env:GOPROXY = 'https://goproxy.cn,direct'
pwsh -ExecutionPolicy Bypass -File .\scripts\Build.ps1
```

该变量只影响从当前终端启动的 Go 构建。依赖仍由 `go.sum` 和官方校验数据库核验，运行时压缩包由 `dependencies.lock.json` 中的 SHA-256 核验。

## 本机构建与安装

1. 安装 PowerShell 7.5+、Go 1.27.4+、Tailscale 和 .NET Framework 4.8。
2. 运行 `pwsh -ExecutionPolicy Bypass -File .\scripts\Build.ps1`。
3. 将示例配置复制为 `config.local.json`，填写目标与自己的订阅。
4. 以管理员身份运行 `pwsh -ExecutionPolicy Bypass -File .\Install.ps1 -ConfigPath .\config.local.json`。
5. 在浏览器中完成辅助设备的 Tailscale 授权。
6. 安装程序启动后台通道，并创建浮标及桌面快捷方式。

安装程序会读取目标的稳定设备 ID，生成独立安装 ID，将通道与该目标绑定。首次接入后，身份资料持久保存在本机，后续启动使用原身份。

私有代理/API 端口默认为 `17897`、`17898`。端口被占用时可在配置中更换。目标专用 TUN 名称为 `PeerRouteOnly`，使用 `198.19.247.0/30`；本机原 Tailscale 接口保持原设置，其接口 metric 需大于 1。

## 文件和任务

| 位置 | 内容 |
| --- | --- |
| `C:\ProgramData\TailRoute` | 后台程序、渲染后的配置、统计与状态 |
| `C:\ProgramData\TailRoute\pair-node` | 辅助身份及其认证资料 |
| `C:\ProgramData\TailRouteInbox` | 浮标提交的配置请求 |
| `%LOCALAPPDATA%\TailRouteWidget` | 浮标程序 |

后台使用 SYSTEM 计划任务运行，包括主进程、通道管理、任务看护、订阅更新、配置和统计。浮标通过固定任务提交开关或配置操作。任务在启动和用户登录时恢复，看护任务每两分钟检查一次。

## 调整配置

浮标中的“连接与流量…”可直接更新独立订阅和自动测速预算。

目标地址或测速资源变化后，编辑部署配置，再执行：

```powershell
pwsh -ExecutionPolicy Bypass -File .\Install.ps1 -ConfigPath .\config.local.json -Reconfigure
```

重新应用部署配置会关闭旧通道，更新目标绑定并重新开启。辅助身份、订阅用量账本与月度历史保留。首次安装中断后也可使用 `-Reconfigure` 继续，或运行卸载脚本清理。部署配置中的订阅字段也会重新应用。

安装参数：

| 参数 | 行为 |
| --- | --- |
| `-ConfigPath` | 部署配置文件 |
| `-Reconfigure` | 将配置重新应用到已有安装 |
| `-NoEnable` | 完成安装，保持通道关闭 |
| `-NoWidget` | 安装后台组件，跳过浮标 |
| `-LoginTimeoutSeconds` | 首次设备授权等待时间，默认 600 秒 |

## 卸载与身份复用

`Uninstall.ps1` 先关闭通道，再移除计划任务、开机项、浮标、订阅配置和程序文件。辅助身份默认保存到 `C:\ProgramData\TailRoute-identity-backup`，重新安装时复用。

使用 `Uninstall.ps1 -PurgeIdentity` 同时删除本机身份备份；已卸载时也可单独执行此命令清理保留的备份。更换 Tailscale 账户前，先清理本机辅助身份，再按新账户重新授权。Tailnet 设备列表由 Tailscale 管理，可以在其设备页删除辅助设备。
