# 用 Web.Config 临时缓解 NemesIIS（CVE-2026-142748）

> 🌐 语言：**简体中文** | [English](web-config-mitigation.md)

本文说明如何通过修改 ASP.NET 应用的 `web.config`，**临时降低** CVE-2026-142748（NemesIIS）的暴露面。它主要针对两类场景：暂时无法停机打补丁；以及微软已不再提供官方更新（如 Windows Server 2008/2012/2012 R2）的系统。

> ⚠️ **务必先读这三条**
>
> 1. **这不是补丁，只是临时缓解。** 微软官方 MSRC 明确：本漏洞没有官方 workaround，根治唯一办法是安装 2026-12-08 的 .NET Framework 安全更新并**重启服务器**。本方法只堵住攻击链中的一环，可被应用配置覆盖或被后续利用变体绕过。
> 2. **仅对运行在 CLR 4.0 应用池的 .NET Framework 4.x 应用有效。** 微软原文明确：**无法**关闭 .NET Framework 2.0/3.5（CLR 2.0 池）的旧版路径处理，因此本文的两项开关**对 .NET 3.5 完全无效**。
> 3. **改前必须灰度验证。** 修改 `targetFramework` 会改变 ASP.NET 的运行时行为（请求验证、URL 处理、TLS 默认值等），可能导致老应用异常；写高于服务器实际安装的版本会直接触发 HTTP 500。先在测试环境验证，再逐台上线，并保留回滚方案。

## 为什么有效（原理）

公开利用链依赖一个旧行为：当站点 `targetFramework` 低于 4.6.2 或未设置时，ASP.NET 保留"旧版路径处理"（`Switch.System.IO.UseLegacyPathHandling` 默认为 `true`），URL 里的 `...` 会被当成 `..`，从而穿越到系统目录、命中一个随 Windows 分发的、按 VB 编译的 `.aspx` 页面，最终把文件名当作 VB 代码注入并执行。

从 **.NET Framework 4.6.2 起**，新的路径规范化默认开启，旧版路径处理默认关闭，`...` 不再被折叠成 `..`，这条公开利用链即告失效。我们的目标就是确保应用运行在这一行为下。

## 适用判断（先确认，别白忙）

按顺序确认三点，任何一点不满足就走其它措施（见文末"不适用时怎么办"）：

1. **应用跑在 CLR 4.0 应用池**：IIS 管理器 → 应用程序池 → 检查".NET CLR 版本"为 `v4.0`。若是 `v2.0`（.NET 3.5），本文方法不适用。
2. **服务器上确实装了要写的版本**：`targetFramework` 的值不能高于服务器已安装的 .NET Framework 4.x（例如 Server 2016/2019 上没有 4.8.1，写 `4.8.1` 会导致 HTTP 500）。查已装版本：
   ```bat
   (Get-Item "%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo.FileVersion
   ```
3. **能访问应用的 web.config**：需要修改每个暴露应用的 `web.config`，包括每个 IIS 站点的根应用和子应用（不止 `C:\inetpub` 下的）。

## 方法一：提升 httpRuntime targetFramework（首选）

在每个 ASP.NET 应用的 `web.config` 的 `<system.web>` 节中加入或确认：

```xml
<configuration>
  <system.web>
    <httpRuntime targetFramework="4.6.2" />
  </system.web>
</configuration>
```

- 值可填 **4.6.2 或更高**，但**不要超过服务器实际安装的 .NET Framework 版本**（装了 4.8 就填 `4.8`）。
- **必须是 `<httpRuntime targetFramework="…">`，不是 `<compilation targetFramework="…">`。** 只改 `compilation` 不会关闭旧版路径处理，这是最常见的错误。
- 未设置 `targetFramework`，或设为 4.6.1 及以下，旧版路径处理仍默认开启。

命令行批量定位需要修改的应用（检查是否设置了 targetFramework）：

```bat
Get-ChildItem C:\inetpub -Recurse -Filter web.config -ErrorAction SilentlyContinue | Select-String -Pattern 'targetFramework|UseLegacyPathHandling'
```

> 输出为空说明这些应用没有设置，属于需要处理的范围。别忘了检查机器级 `web.config` / `machine.config` 和其它站点根目录。

## 方法二：显式关闭 UseLegacyPathHandling 开关

如果因兼容性原因不能改 `targetFramework`，可显式把开关设为 `false`。微软给出的写法（二选一）：

```xml
<!-- 写法 A：appSettings（注意键名） -->
<configuration>
  <appSettings>
    <add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false" />
  </appSettings>
</configuration>
```

```xml
<!-- 写法 B：AppContextSwitchOverrides -->
<configuration>
  <runtime>
    <AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false" />
  </runtime>
</configuration>
```

> ⚠️ **注意键名**：正确的是 `AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling` 或 `AppContextSwitchOverrides`。网上流传的 `aspnet:UseLegacyPathHandling` 这个键名**不存在，不会生效**，请勿使用。

排查任何会把开关又设回 `true` 的地方，发现即改为 `false`：

- `web.config` / `machine.config` 的 `<runtime><AppContextSwitchOverrides>`
- `web.config` 的 `<appSettings>` 中上述键
- 注册表：`HKLM\SOFTWARE\Microsoft\.NETFramework\AppContext`
- 应用启动代码中的 `AppContext.SetSwitch(...)`

## 方法三：关闭 URL line pragmas（对 3.5 也有效）

这是攻击链的另一环，与上面两项并行，且**对 .NET 3.5 同样适用**：

```xml
<configuration>
  <system.web>
    <compilation urlLinePragmas="false" />
  </system.web>
</configuration>
```

同时在 `.aspx / .ascx / .master` 的 `@ Page` / `@ Control` / `@ Master` 指令中，把任何显式 `LinePragmas="true"` 去掉或改为 `false`（默认即 `false`，只需改显式设为 `true` 的地方）。

## 改完后

1. 回收对应的应用程序池（overlapped recycle），例如：
   ```bat
   %WINDIR%\System32\inetsrv\appcmd.exe recycle apppool /apppool.name:"DefaultAppPool"
   ```
2. 校验生效：重新读取应用的有效配置，确认 `targetFramework` ≥ 4.6.2，或开关已为 `false`。
   > 注意：这只完成"配置缓解"，**不等于补丁已装**。补丁状态仍需用本工具检测 `System.Web.dll` 的文件版本来确认。
3. 复验漏洞修复仍以文件版本为准：4.8 需 ≥ `4.8.4813.0`，4.8.1 需 ≥ `4.8.9366.0`（Win11 26H2 为 `4.8.10011.0`），4.6.2~4.7.2 需 ≥ `4.7.4152.0`。

## 回滚

保留修改前的 `web.config` 备份；把改动的行删除或改回原值，回收应用池即可。使用 IIS 的自动化脚本通常会先备份原 `web.config` 并生成回滚脚本，手工修改时请先自行备份。

## 不适用时怎么办

| 场景 | 应采取的措施 |
|---|---|
| .NET 3.5 / CLR 2.0 应用池 | 本文开关无效。按[从 IIS 移除不再使用的 .NET 2.0 / 3.5](remove-dotnet35-from-iis.zh-CN.md)处理；确实要保留的，安装 3.5 对应的安全更新，并叠加 WAF/限制访问。 |
| 无法停机打补丁 | 先做本文缓解 + WAF（Azure WAF 已有对应自定义规则），并尽快安排窗口装补丁重启。 |
| 已停止支持的 OS（2012/2012 R2 等） | 无官方补丁。CLR 4.0 应用可按本文降低暴露面，但不能称为"已保护"；应尽快迁移到受支持 OS，在迁移前避免直接对外提供服务。 |
| 怀疑已被入侵 | 不要只打补丁或只改配置：隔离主机、保留日志，轮换 machineKey 及数据库连接串/密钥，排查 `w3wp.exe → vbc.exe → cmd/powershell` 进程链；确认失陷应从干净镜像重建。 |

## 参考

- 微软安全公告（含 Step 4c 缓解说明）：https://microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance
- .NET Framework 路径规范化说明（AppContext 开关）：https://learn.microsoft.com/en-us/dotnet/framework/migration-guide/mitigation-path-normalization
- MSRC CVE-2026-142748：https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
- 研究方（Searchlight Cyber）：https://www.slcyber.io/research/nemesiis
- 腾讯云安全通告：https://cloud.tencent.com.cn/announce/detail/2613

相关：本工具 README 中的[三条处理原则](../README.zh-CN.md)（第 2、3 条的补充）。

## 附：同月 IIS 漏洞的应急处置清单（CVE-2026-105519 / CVE-2026-145705）

本文主体针对 CVE-2026-142748（NemesIIS）。2026 年 12 月同批还有两个相互独立的 IIS 侧漏洞，处置口径如下（本工具会在检测到 IIS 时自动核对带外 KB 并比对修复基线）：

1. **CVE-2026-105519**（IIS 路径与查询解同步，访问限制绕过 → 源码/`web.config` 泄露 → 静态 machineKey 时可伪造 ViewState 走到 RCE；**已在野利用**，CISA KEV 12-10 收录）：
   - 修复 = 2026-12-10 带外更新（按 OS：Win10 1607/Server 2016 → KB5143581；1809/2019 → KB5143582；21H2/22H2 → KB5143583；Server 2022 → KB5143584；Server 2025 → KB5143580；Win11 24H2+ → KB5143579/5143578），**装完必须整机重启**（回收应用池不算）。
   - 与 12-08 的 .NET Framework 更新（本文主题）相互独立：12-10 的包累积含当月 Windows 更新但**不含** .NET 更新，两者都要装，一次重启即可覆盖。
   - **怀疑被利用必须轮换 machineKey**：补丁不能收回已泄露的密钥；`validationKey` 与 `decryptionKey` 成对更换、场点一致；删掉 `<machineKey>` 节点不等于轮换。
   - 过渡缓解：WAF 拦截 `(X(`+`/..?`、`%2e%2e`、异常 `WebResource.axd` 等请求形态；收敛受管 `*.js` 处理器与 `WebResource.axd` 暴露面。IIS 日志是主要取证来源（利用不留磁盘痕迹）。
   - **安装报"不适用/数据无效/不支持该请求"时**（wusa 0x8007000D、dism 0x80070032，两台独立机器现场实测同码）：组件存储损坏、注册表版本漂移、或服务事务卡死均可导致。自查三项：`dism /online /get-intl` 的"映像版本"对比系统 build（**一致也不排除存储损坏**）；`C:\Windows\WinSxS\pending.xml` 是否存在（存在且无安装在途 = 事务卡死）；`certutil -hashfile <包> SHA1` 排除摆渡损坏。修复顺序：`dism /online /cleanup-image /restorehealth` → `sfc /scannow` → 重启 → 先装最新 SSU 再装带外包；确切原因看 `C:\Windows\Logs\DISM\dism.log` 与 `CBS\CBS.log`。

2. **CVE-2026-145705**（IIS2Bleed，HTTP.sys 处理 HTTP/2/3 多部分范围请求越界读 → 内存泄露 `web.config`/连接串，特定配置可 RCE）：
   - 无独立 KB，随 2026 年 12 月月度累积更新修复（修复基线：17763.9623 / 19044.7940 / 19045.7940 / 20348.6016 / 26100.34029 / 26100.10248 / 26200.10248 / 26300.10248 / 28000.3779；Server 2016 及更早不在受影响清单）。12-10 带外累积包含月更，装其一即达标。
   - 过渡缓解：无法立即打补丁时，将 `HKLM\SYSTEM\CurrentControlSet\Services\Http\Parameters` 下 `EnableHttp2Tls` / `EnableHttp2Cleartext` / `EnableHttp3` 置 0 并重启；监控 `WEB~1.CON` 404 后紧跟同客户端 206 的日志形态。

## 附：nemesiis-waf 缓解层（server 级拦截，本文 web.config 开关的强化选项）

对**无官方补丁的停服 OS**，本文的 web.config 开关只覆盖"能改配置的应用"；[nemesiis-waf](https://github.com/jeo-ch/nemesiis-waf)（原生 C++ IIS 全局模块，MIT，零依赖，~200KB×2）在 HTTP.sys 请求进入 IIS 管道**之前**按原始字节拦截 NemesIIS 利用请求，一次安装全站全应用池生效（IIS 7.0–10.0 / Server 2008–2022，含 32 位池）。本工具会在【缓解层】一节自动检测其安装/启用/拦截状态。

- **安装**（管理员 cmd）：`scripts\install-iis-module.bat`（自动 appcmd 快照备份 + ACL 加固；`strict` 为推荐模式；中文弯引号文件名的下载站用 `observe_quotes`）
- **验证**：`bin\nemesiis_waf_verify.exe --host 127.0.0.1 --port 80 --domain <站点绑定>`（原始 TCP 直测，勿用浏览器——客户端会先把攻击字节规范化掉）
- **审计**：`C:\ProgramData\nemesiis-waf\audit.jsonl`（BLOCK/DETECT 逐条 JSONL，20MiB 轮转）+ IIS 日志 `sc-status=403`
- **紧急旁路**（零停机）：把 `C:\Program Files\nemesiis-waf\nemesiis_waf.ini` 的 `enabled=1` 改为 `enabled=0`，5 秒内热生效，无需 iisreset
- **回滚**：`uninstall-iis-module.bat --recycle`（干净卸载）/ `--purge`（清场）/ `--restore <快照名>`（还原安装前 applicationHost.config）
- **边界（务必知晓）**：WAF 是缓解不是补丁——规则只覆盖公开利用形态，可被变体绕过；能装补丁的机器**永远以补丁为准**，WAF 只作纵深防御。
