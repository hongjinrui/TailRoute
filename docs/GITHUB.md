# 上传到 GitHub

本仓库保存 TailRoute 的 Windows 程序源码。GitHub Actions 负责构建、测试及生成源码包；访问路线优化功能需要安装到自己的 Windows 设备上运行，见[部署说明](DEPLOYMENT.md)。

## 首次上传

1. 在 GitHub 新建仓库，例如 `TailRoute`。项目已经包含 README、MIT 许可证和 `.gitignore`，创建仓库时无需另外生成这些文件。
2. 在空仓库页面选择 **uploading an existing file**；已有仓库使用 **Add file → Upload files**。
3. 打开本机的 TailRoute 文件夹，选中里面的全部文件及子文件夹，拖入上传区域。不要只上传 ZIP，也不要拖入外面整层 `TailRoute` 文件夹。
4. 确认上传列表中有 `.github/workflows/ci.yml`、`.gitignore` 和 `.gitattributes`。缺少点号开头的文件时，在资源管理器中启用“显示隐藏的项目”后补选。
5. 确认 `README.md`、`Install.ps1`、`src/`、`scripts/`、`tests/`、`docs/`、`examples/` 和 `.github/` 都直接位于仓库根目录，随后提交。

`.gitignore` 是 Git 的忽略规则。通过网页手动选文件时，仍应自行确认没有选入私密配置或运行数据。

## 公开内容

| 内容 | 是否上传 |
| --- | --- |
| `src/`、`scripts/`、`tests/`、`docs/` | 上传 |
| `examples/config.example.json` | 上传，其中为示例地址 |
| `.github/`、`.gitignore`、`.gitattributes` | 上传，保留原有层级 |
| README、许可证、第三方声明、依赖锁定文件、安装及卸载脚本 | 上传 |
| 自己的 `config.local.json`、`.env`、订阅链接或认证密钥 | 不上传 |
| `.build/`、`.dist/`、`.runtime/`、下载的 EXE/DLL/ZIP | 不上传 |
| Tailscale 身份、节点订阅缓存、日志、流量记录、运行状态 | 不上传 |

安装产生的运行文件位于本机 ProgramData 等位置，不属于源码仓库。

## 自动检查与下载

工作流名称为 **build-and-test**，配置位于 `.github/workflows/ci.yml`，在推送、拉取请求或手动触发时运行：

1. 准备 Go 和 Node.js。
2. 构建辅助节点及测速服务，下载并校验固定版本的运行时依赖。
3. 运行项目测试，检查公开源码中是否混入私密或运行文件。
4. 打包源码，并上传源码 ZIP 及 SHA-256 校验文件。

提交后，进入 **Actions → build-and-test → 对应运行** 查看结果。成功运行的 **Artifacts** 中提供 `tailroute-source-提交标识`，保留 14 天；这是源码包，安装前仍需执行构建步骤。首次上传后的实际运行结果以 Actions 页面为准。

如果仓库提示工作流未启用，按页面提示启用 GitHub Actions，再通过 **Run workflow** 触发。下载依赖或测试失败时，先查看失败步骤日志。

## 本地检查

在包含 `README.md` 的项目根目录运行：

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\Verify-PublicPackage.ps1
```

完整构建及测试需要 README 所列工具链和网络：

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\Build.ps1
```

上传方式和界面操作参考 [GitHub 官方上传说明](https://docs.github.com/en/repositories/working-with-files/managing-files/adding-a-file-to-a-repository)。
