# TailRoute

**利用已有节点订阅，按实际下载速度优化访问 Tailscale 设备的路线。**

TailRoute 面向这样的使用场景：两台设备已经通过 Tailscale 互联，原生中继路线的传输效率较低，而手头的节点订阅中存在更好的网络出口。填写订阅链接、目标设备地址和测速资源地址后，TailRoute 在后台比较候选路线，自动选用下载表现更好的节点。

## 已实现的功能

- 按目标设备的实际下载吞吐选路，包含当前路线前后对照、候选初筛和两次完整下载确认。
- 自动发现 Clash/Mihomo 订阅中的节点；更换订阅后重新建立候选池。
- 目标专用 IPv4 `/32` 路由，仅处理本机主动访问该目标的 TCP/UDP。其他 Tailscale 设备继续使用原有路线。
- 独立 Mihomo 进程与配置，现有代理软件的订阅、节点选择及系统代理设置保持独立。
- 固定辅助 Tailscale 身份、开机恢复、进程看护、断网重试、故障节点隔离和目标路由租约。
- 浮标总开关，以及“连接与流量…”配置入口。
- 自动测速的日/月预算、按订阅归属的工具用量、服务商全账户额度快照和历史记录。

当前发布面向 **Windows x64 客户端、香港 `hkg` 中继地区、一个目标设备**。目标端可运行 Windows、Linux 或其他 Tailscale 支持的平台。

## 实现思路

TailRoute 保留 Tailscale 的 WireGuard 端到端加密及 DERP 中继机制。它建立一个独立的 `tsnet` 辅助身份，将这条辅助通道访问香港 DERP 的连接交给独立订阅出口，然后通过目标设备的真实下载测试选择出口节点。

```mermaid
flowchart LR
    A[本机应用] --> B[目标专用 /32 路由]
    B --> C[专用 TUN]
    C --> D[认证 SOCKS · 固定 tsnet 身份]
    D --> E[独立 Mihomo · 订阅节点]
    E --> F[香港 DERP]
    F --> G[目标 Tailscale 设备]
    H[下载测速与选路] --> E
```

辅助身份只转发到安装时绑定的目标。目标路由采用 30 秒租约，由通道健康检查持续续约。关闭开关后撤销目标路由，目标重新使用原生 Tailscale 路径。

## 部署前准备

| 项目 | 要求 |
| --- | --- |
| 本机 | Windows 10/11 x64、管理员权限、.NET Framework 4.8 |
| Tailscale | 两端已登录同一 Tailnet，目标在线，并允许加入一个辅助设备 |
| 目标中继 | 本机 `tailscale status --json` 中目标的 `Relay` 为 `hkg` |
| 节点订阅 | 可从本机网络获取的 HTTPS Clash/Mihomo 格式订阅，节点可访问香港 DERP |
| 测速资源 | 目标 Tailscale IPv4 上的 HTTP 静态资源，128 KiB～2 MiB，支持 HEAD、Content-Length 和字节 Range |
| 构建工具 | PowerShell 7.5+、Go 1.27.4+，以及访问 Go 模块和依赖下载站点的网络 |

TailRoute 自身无需注册账户。首次部署时，需要使用现有 Tailscale 账户授权一个名为 `tailroute-电脑名` 的辅助设备；之后切换节点、订阅和重启均复用这个身份。

## 快速部署

### 1. 构建

先安装 [PowerShell 7](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-windows)、[Go](https://go.dev/dl/) 和 [Tailscale](https://tailscale.com/download/windows)。解压 ZIP，进入包含 `README.md` 的项目目录，再在 PowerShell 7 中运行：

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\Build.ps1
```

构建脚本编译辅助节点与测速服务，复制已安装的 PowerShell 7 运行时，并从官方地址下载固定版本的 Node.js、Mihomo 和 Wintun，校验 SHA-256。后台使用项目自己的运行时副本。依赖与构建结果写入 `.build/`。若网络无法访问 Go 的默认模块服务，可在当前终端设置可访问的 `GOPROXY` 后重新构建，见[部署说明](docs/DEPLOYMENT.md#构建网络)。

### 2. 准备目标端测速资源

已有符合要求的静态 HTTP 文件时，直接使用其地址。

也可以把 `.build/bin/benchmark-server.exe` 复制到目标 Windows 设备，执行：

```powershell
.\benchmark-server.exe -listen 100.64.0.20:8080
```

将示例 IP 换成目标的 Tailscale IPv4。服务提供 `http://100.64.0.20:8080/routebench.bin`，内容为内存生成的 1 MiB 随机数据。测速服务需要持续运行，目标防火墙需允许通过 Tailscale 访问该端口。Windows 的开机启动和防火墙命令见[部署说明](docs/DEPLOYMENT.md#测速服务开机启动windows)。Linux 目标的构建命令见[部署说明](docs/DEPLOYMENT.md)。

### 3. 填写配置

```powershell
Copy-Item .\examples\config.example.json .\config.local.json
notepad .\config.local.json
```

修改：

```json
{
  "SchemaVersion": 1,
  "Target": { "TailscaleIp": "100.64.0.20" },
  "Subscription": { "Url": "https://subscription.example.invalid/clash.yaml" },
  "Benchmark": { "Url": "http://100.64.0.20:8080/routebench.bin" },
  "Network": { "ProxyPort": 17897, "ApiPort": 17898 },
  "Budget": { "DailyMiB": 64, "MonthlyMiB": 1024 },
  "Optimization": { "MinimumSpeedKiBps": 128 }
}
```

`config.local.json` 用来保存自己的订阅链接，已由 `.gitignore` 排除。

### 4. 安装并授权

以管理员身份打开 PowerShell 7，在项目目录执行：

```powershell
pwsh -ExecutionPolicy Bypass -File .\Install.ps1 -ConfigPath .\config.local.json
```

按浏览器提示，将辅助设备加入原有 Tailnet。安装完成后，通道自动开启，桌面出现 TailRoute 浮标。

## 日常使用

- **设备路线优化**：开启或关闭目标专用通道。每次真正关闭后再开启，都会执行一轮实际下载比较。这一轮由手动开关触发，不受自动测速的日/月剩余额度限制，仍保留每轮 12 MiB 上限并单独记录流量。
- **连接与流量…**：更换独立订阅、调整测速预算、查看节点进度及流量记录。
- **更换目标设备**：修改配置文件中的目标 IP 与测速 URL，再运行 `Install.ps1 -ConfigPath .\config.local.json -Reconfigure`。辅助身份继续复用。

测速等待目标业务流量连续空闲 60 秒后执行。正常每两小时比较一个有限候选批次：最多 12 个节点（含当前路线），最多 4 个有效的 128 KiB 初筛、2 个候选各做两次完整下载。近期同网络的完整测速历史优先；节点位置只帮助安排初筛，不决定胜者。流量或时间不足时自动缩小批次。

只有当前路线前后两次真实测速均低于下限（默认 **128 KiB/s**），且本批未找到稳定达标路线，才扩大到整个订阅的可测叶子节点，分批继续寻找。新路线两次完整下载的较低速度须达到下限的 110%，找到后即停止；业务忙、一次波动或无法归属的超时不会触发扩大搜索。初筛通过但尚未完整复测的候选保留到后续批次。全部可测候选尝试后仍不达标时，明确显示未达标，并等待两小时再检查，避免无止境消耗流量。

每批仍最多 12 MiB，完整测速阶段最多 5 分钟（另加空闲等待和清理）；较大的测速资源或较慢线路可能只允许复测一个候选。以约 842 KiB 资源为例，正常 4 个初筛加 2 个候选复测的响应正文约 5.5 MiB，此外还有握手、保活、重试和协议开销。扩大搜索可能跨多个批次，手动开关请求独立计量，自动请求继续受日/月预算约束。

通道连通后界面先显示“优化中”。只有当前线路前后对照、候选两次完整下载比较完成，且结果已应用并确认目标通道可用后，才显示“本轮已完成”；没有更快候选时明确显示保留当前线路。网络故障、业务忙或比较失败时显示等待或重试，不冒充完成。这里的一轮是一个有流量和时间上限的候选批次，不代表已经遍历订阅中的全部节点。

默认日预算 64 MiB、月预算 1024 MiB，约束定时自动下载测速。手动开关触发的测速独立计量，不占用这两项自动额度。正常访问目标产生的流量另计。统计按 Asia/Shanghai 自然日、自然月组织，历史按订阅保留；服务商全账户额度与本工具用量分开展示。

## 卸载

```powershell
pwsh -ExecutionPolicy Bypass -File .\Uninstall.ps1
```

以管理员身份运行。卸载会关闭通道、移除计划任务、浮标及安装文件。默认保留辅助身份，以便再次安装时继续使用；完全清理本机身份使用 `-PurgeIdentity`。Tailnet 中的辅助设备可在 Tailscale 设备页管理。

## 开发

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\Test.ps1
pwsh -ExecutionPolicy Bypass -File .\scripts\Package.ps1
```

源码目录：

```text
src/peer-node/          固定身份、目标绑定、SOCKS/UDP、流量分类与中继策略
src/runtime/            选路、目标路由、任务看护、订阅及流量统计模板
src/widget/             WPF 浮标与配置界面
src/benchmark-server/   可选的内存测速服务
scripts/                构建、模板渲染、测试与源码打包
tests/                  配置、选路与控制通道测试
```

详细文档：[部署](docs/DEPLOYMENT.md) · [架构](docs/ARCHITECTURE.md) · [配置与流量](docs/CONFIGURATION.md) · [上传到 GitHub](docs/GITHUB.md) · [English](README.en.md)

## 上传到 GitHub

将本目录中的文件和子文件夹上传到仓库根目录，使 `README.md`、`Install.ps1`、`src/` 和 `.github/` 直接位于仓库顶层。请保留 `.github/workflows/ci.yml`、`.gitignore` 和 `.gitattributes`，不要额外套一层 `TailRoute/` 目录。

公开内容仅包含源码、示例配置和文档。自己的 `config.local.json`、订阅链接、辅助设备身份、运行日志，以及 `.build/`、`.dist/` 等本机构建目录不应上传。

提交后，仓库内的 GitHub Actions 工作流会尝试构建、测试并校验源码包；全部成功后，可在该次运行的 Artifacts 中下载源码 ZIP 和 SHA-256 校验文件，保留 14 天。源码托管和 CI 检查完成后，仍需按上方步骤在 Windows 设备上安装使用。具体操作见[上传说明](docs/GITHUB.md)。

## 开源协议

项目代码使用 [MIT License](LICENSE)。依赖组件及其来源见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
