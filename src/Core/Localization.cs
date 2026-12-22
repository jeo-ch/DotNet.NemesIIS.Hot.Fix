using System;
using System.Collections.Generic;
using System.Globalization;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>界面语言。</summary>
    public enum AppLanguage
    {
        Chinese,
        English
    }

    /// <summary>
    /// 内置双语字符串表。中文与英文通过同一个 Add(key, zh, en) 写入两本字典，
    /// 从结构上保证键集合完全一致；不生成卫星程序集，保持单文件 EXE 与零第三方依赖。
    /// </summary>
    public static class L
    {
        private static readonly Dictionary<string, string> _zh = new Dictionary<string, string>(StringComparer.Ordinal);
        private static readonly Dictionary<string, string> _en = new Dictionary<string, string>(StringComparer.Ordinal);
        private static AppLanguage _language = AppLanguage.Chinese;

        static L()
        {
            Build();
        }

        /// <summary>当前语言。</summary>
        public static AppLanguage Language
        {
            get { return _language; }
            set { _language = value; }
        }

        /// <summary>按系统 UI 区域自动选择：zh* → 中文，其余 → 英文。</summary>
        public static void InitializeFromSystem()
        {
            CultureInfo culture = CultureInfo.CurrentUICulture;
            if (culture == null) culture = CultureInfo.InstalledUICulture;
            string name = culture == null ? string.Empty : culture.Name ?? string.Empty;
            _language = name.StartsWith("zh", StringComparison.OrdinalIgnoreCase)
                ? AppLanguage.Chinese : AppLanguage.English;
        }

        /// <summary>按 key 取当前语言文本；缺失时返回醒目的占位符，便于自测暴露漏译。</summary>
        public static string Get(string key)
        {
            Dictionary<string, string> dict = _language == AppLanguage.English ? _en : _zh;
            string value;
            if (key != null && dict.TryGetValue(key, out value)) return value;
            return "!!" + (key ?? "null") + "!!";
        }

        /// <summary>带格式化参数的文本。</summary>
        public static string Format(string key, params object[] args)
        {
            return string.Format(CultureInfo.InvariantCulture, Get(key), args);
        }

        /// <summary>当前语言推荐使用的 UI 字体。</summary>
        public static string FontName
        {
            get { return _language == AppLanguage.English ? "Segoe UI" : "Microsoft YaHei UI"; }
        }

        /// <summary>供自测遍历的全部键。</summary>
        public static IEnumerable<string> AllKeys
        {
            get { return _zh.Keys; }
        }

        /// <summary>自测用：取指定语言的原始文本。</summary>
        public static string Peek(string key, AppLanguage language)
        {
            Dictionary<string, string> dict = language == AppLanguage.English ? _en : _zh;
            string value;
            return key != null && dict.TryGetValue(key, out value) ? value : null;
        }

        private static void Add(string key, string zh, string en)
        {
            if (_zh.ContainsKey(key))
                throw new InvalidOperationException("Duplicate localization key: " + key);
            _zh.Add(key, zh);
            _en.Add(key, en);
        }

        private static void Build()
        {
            // ---------- 窗口通用 ----------
            Add("app.title", "NemesIIS 漏洞修复工具  ·  CVE-2026-142748", "NemesIIS Vulnerability Fix Tool  ·  CVE-2026-142748");
            Add("ui.header.title", "CVE-2026-142748 (NemesIIS) 漏洞检测与修复工具", "CVE-2026-142748 (NemesIIS) Detection and Fix Tool");
            Add("ui.header.sub", "针对 IIS + 经典 ASP.NET (.NET Framework) 远程代码执行漏洞 · 免安装绿色工具 · 零第三方依赖", "Remote code execution in IIS + classic ASP.NET (.NET Framework) · Portable, no-install · Zero third-party dependencies");
            Add("ui.language", "语言：", "Language:");
            Add("ui.status.ready", "就绪", "Ready");
            Add("ui.status.scanning", "正在检测...", "Scanning...");
            Add("ui.status.scanned", "检测完成 · ", "Scan complete · ");
            Add("ui.status.failed", "检测失败", "Scan failed");
            Add("msg.scanFailed", "检测失败: ", "Scan failed: ");
            Add("ui.tab.welcome", "1 · 说明", "1 · Overview");
            Add("ui.tab.scan", "2 · 环境检测", "2 · Scan");
            Add("ui.tab.plan", "3 · 修复方案", "3 · Fix Plan");
            Add("ui.tab.fix", "4 · 执行修复", "4 · Apply Fix");
            Add("ui.tab.report", "5 · 复验报告", "5 · Verification Report");
            Add("ui.tab.about", "6 · 关于", "6 · About");
            Add("ui.ready.log", "工具已就绪。点击【开始检测】评估本机 CVE-2026-142748 漏洞情况。", "Tool is ready. Click Start Scan to assess this machine for CVE-2026-142748.");
            Add("ui.demo.log", "【演示模式】本页数据为内置示例（模拟主机 WEB-SRV-01 / Windows Server 2022），非本机真实检测结果；修复动作已禁用。", "[Demo mode] All data on these pages is built-in sample data (simulated host WEB-SRV-01 / Windows Server 2022), NOT a real scan of this machine; fix actions are disabled.");
            Add("ui.privilege.admin", "● 当前：管理员权限", "● Current: Administrator");
            Add("ui.privilege.user", "○ 当前：普通权限（安装时将请求提权）", "○ Current: Standard user (elevation will be requested on install)");
            Add("ui.notScanned", "尚未检测", "Not scanned yet");
            Add("ui.overall.vulnerable", "⚠ 检测到漏洞：存在低于修复基线的 .NET Framework 分支", "⚠ VULNERABLE: a .NET Framework branch is below the fixed baseline");
            Add("ui.overall.unknown", "？ 部分分支无法判定，请检查日志", "? Some branches could not be determined; check the log");
            Add("ui.overall.safe", "✓ 未检测到受影响的分支", "✓ No affected branch detected");
            Add("ui.col.branch", ".NET 分支", ".NET Branch");
            Add("ui.col.fileVersion", "文件版本(判定依据)", "File Version (basis)");
            Add("ui.col.required", "修复基线", "Fixed Baseline");
            Add("ui.col.release", "Release", "Release");
            Add("ui.col.risk", "风险", "Risk");
            Add("ui.col.reason", "说明", "Details");
            Add("ui.plan.hint", "针对受影响分支，按本机系统动态匹配的官方更新（双击一行打开官方页面）：", "Official updates matched to this machine's OS and affected branches (double-click a row to open the official page):");
            Add("ui.principles.title", "★ 修复三原则（务必先读）", "★ Three key principles (read this first)");
            Add("ui.principles.body",
                "① 优先用 Windows Update 并更新到最新——把所有补丁打齐。\r\n" +
                "② IIS 中不再使用的 .NET 2/3.5：从 IIS 移除，而不是打补丁。\r\n" +
                "③ 官方已停止更新支持的系统：根治只能升级 OS；升级前 CLR 4.0 的 ASP.NET 应用可用 web.config（targetFramework≥4.6.2）临时缓解，对 .NET 3.5 无效，详见说明页。",
                "① Prefer Windows Update and update to the latest — apply ALL patches.\r\n" +
                "② Unused .NET 2/3.5 in IIS: remove it from IIS instead of patching.\r\n" +
                "③ OS with no more Microsoft updates: upgrade the OS to fix it for good; until then CLR 4.0 ASP.NET apps may use a temporary web.config (targetFramework>=4.6.2) mitigation — ineffective for .NET 3.5, see Overview.");
            Add("ui.plan.col.branch", "分支", "Branch");
            Add("ui.plan.col.current", "当前版本", "Current");
            Add("ui.plan.col.required", "目标基线", "Target Baseline");
            Add("ui.plan.col.os", "操作系统", "Operating System");
            Add("ui.plan.col.note", "备注", "Notes");
            Add("ui.label.target", "目标方案：", "Target plan:");
            Add("ui.label.source", "补丁包来源：", "Package source:");
            Add("ui.label.mode", "修复方式：", "Fix method:");
            Add("ui.label.progress", "进度：", "Progress:");
            Add("ui.label.log", "执行日志：", "Log:");
            Add("ui.mode.wua", "① Windows Update 一键安装（推荐，无需手动下载补丁）", "① One-click install via Windows Update (recommended, no manual download)");
            Add("ui.mode.online", "② 在线下载补丁包 → 验签 → 安装（粘贴官方直链）", "② Download package → verify signature → install (paste an official direct URL)");
            Add("ui.mode.offline", "③ 离线导入本地补丁包 → 验签 → 安装（无网络服务器）", "③ Import local package → verify signature → install (offline servers)");
            Add("ui.button.start", "开始 →", "Start →");
            Add("ui.button.rescan", "重新检测", "Rescan");
            Add("ui.button.nextPlan", "下一步：查看修复方案 →", "Next: View fix plan →");
            Add("ui.button.nextFix", "下一步：执行修复 →", "Next: Apply fix →");
            Add("ui.button.openPage", "打开官方下载页", "Open official download page");
            Add("ui.button.openPageShort", "仅打开下载页", "Open page only");
            Add("ui.button.pickPackage", "选择本地补丁包", "Select local package");
            Add("ui.button.fix", "一键修复（安装→复验）", "One-click Fix (Install → Verify)");
            Add("ui.button.rescanReport", "重新检测并生成报告", "Rescan and generate report");
            Add("ui.button.exportReport", "导出报告到文件", "Export report to file");
            Add("ui.button.cancel", "取消下载", "Cancel download");

            // ---------- 欢迎页长文本 ----------
            Add("ui.welcome.text",
                "漏洞简介\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "CVE-2026-142748（代号 NemesIIS）是 ASP.NET 运行时编译管线中的代码注入漏洞（CWE-94），CVSS 9.8。\r\n" +
                "未经身份认证的攻击者发送特制 HTTP 请求，即可在 IIS/ASP.NET 服务器上以 Web 应用进程权限执行任意代码。\r\n" +
                "影响 .NET Framework 3.5、4.6.2、4.7、4.7.1、4.7.2、4.8、4.8.1；.NET Core / .NET 5+ 不受影响。\r\n\r\n" +
                "本工具做什么\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "1. 检测本机操作系统、已安装的 .NET Framework 分支、IIS/ASP.NET 状态。\r\n" +
                "2. 以 System.Web.dll / mscorwks.dll 的文件版本为判定依据（x64/x86 双路径与 3.5 双文件交叉核对、取低者为准；注册表 Version 会误判，不可靠）。\r\n" +
                "3. 按“操作系统 + .NET 版本”动态匹配微软官方 2026-12-08 安全更新（KB 号）。\r\n" +
                "4. 支持在线下载或离线导入补丁包，校验微软数字签名后静默安装，安装后自动复验。\r\n" +
                "5. 检测待重启标志（版本达标但未重启≠已修复）、核对 KB 安装状态、提示同月独立的 IIS 漏洞（如 CVE-2026-105519，已在野利用）。\r\n\r\n" +
                "★ 修复三原则（务必先读）\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "① 优先用 Windows Update 并更新到最新——把所有补丁打齐。\r\n" +
                "② IIS 中不再使用的 .NET 2/3.5：从 IIS 移除，而不是打补丁。\r\n" +
                "③ 官方已停止更新支持的系统：根治只能升级 OS。\r\n" +
                "补充：暂时无法打补丁或 OS 已停服时，CLR 4.0 的 ASP.NET 应用可在 web.config 设 targetFramework≥4.6.2 临时缓解；这只是缓解而非补丁，对 .NET 3.5 无效，改前先灰度验证。详见 docs/web-config-mitigation.zh-CN.md。\r\n\r\n" +
                "使用建议\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "· 检测本身不需要管理员权限；只有安装补丁时才会请求 UAC 提权。\r\n" +
                "· 安装补丁后通常需要重启服务器或至少重启 IIS 才能彻底生效。\r\n" +
                "· 生产环境建议先在测试机验证。修复后如怀疑已被入侵，应轮换数据库连接串/API 密钥等机密。\r\n\r\n" +
                "开源与可验证性\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "本工具采用 MIT 开源协议，源代码公开。如对安全性有疑问，可自行检查代码并从源码编译。\r\n\r\n" +
                "免责声明\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "本工具仅用于授权范围内的安全加固。补丁包来自微软官方，请通过官方渠道获取。",
                "About the vulnerability\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "CVE-2026-142748 (NemesIIS) is a code-injection flaw (CWE-94, CVSS 9.8) in the ASP.NET runtime compilation pipeline.\r\n" +
                "An unauthenticated attacker can send a crafted HTTP request and execute arbitrary code on an IIS/ASP.NET server with the web application's privileges.\r\n" +
                "Affects .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 and 4.8.1; .NET Core / .NET 5+ are NOT affected.\r\n\r\n" +
                "What this tool does\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "1. Detects the OS, installed .NET Framework branches, and IIS/ASP.NET status.\r\n" +
                "2. Uses the FILE VERSION of System.Web.dll / mscorwks.dll as the basis for judgment, cross-checked across both x64/x86 pipelines (and both files for 3.5) - the lower version wins (the registry Version value can mislead).\r\n" +
                "3. Dynamically matches the official Microsoft 2026-12-08 security update (KB number) by OS + .NET version.\r\n" +
                "4. Supports online download or offline import of the package, verifies the Microsoft signature, installs silently, then re-verifies.\r\n" +
                "5. Detects reboot-pending flags (baseline met but not rebooted is NOT fixed), cross-checks KB installation state, and alerts on same-month independent IIS vulnerabilities (e.g. CVE-2026-105519, exploited in the wild).\r\n\r\n" +
                "★ Three key principles (read this first)\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "① Prefer Windows Update and update to the latest — apply ALL patches.\r\n" +
                "② Unused .NET 2/3.5 in IIS: remove it from IIS instead of patching.\r\n" +
                "③ OS with no more Microsoft updates: upgrade the OS to fix it for good.\r\n" +
                "Supplement: when patching is not possible right now or the OS is out of support, CLR 4.0 ASP.NET apps can set targetFramework>=4.6.2 in web.config as a temporary mitigation. It is a mitigation, NOT a patch, does not work for .NET 3.5, and must be tested in staging first. See docs/web-config-mitigation.md.\r\n\r\n" +
                "Recommendations\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "· Scanning needs no administrator rights; elevation is requested only when installing an update.\r\n" +
                "· A server restart (or at least an IIS restart) is normally required for the fix to take effect.\r\n" +
                "· Validate in a test environment first. If compromise is suspected, rotate database connection strings / API keys and other secrets.\r\n\r\n" +
                "Open source and verifiability\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "This tool is MIT licensed and its source code is public. If you have security concerns, inspect the code and build it from source yourself.\r\n\r\n" +
                "Disclaimer\r\n" +
                "────────────────────────────────────────────────────\r\n" +
                "For authorized security hardening only. Packages come from Microsoft official sources; obtain them through official channels.");

            // ---------- 关于页 ----------
            Add("about.title", "关于本程序", "About This Tool");
            Add("about.desc",
                "DotNet.NemesIIS.Hot.Fix 是一款免安装、零第三方依赖的绿色工具，用于检测并修复 Windows 上的 CVE-2026-142748（NemesIIS）远程代码执行漏洞。\r\n" +
                "支持 Windows 服务器与客户端，基于 .NET Framework 4.6.2 构建，双击即可运行。",
                "DotNet.NemesIIS.Hot.Fix is a portable, zero-third-party-dependency tool for detecting and remediating CVE-2026-142748 (NemesIIS) RCE on Windows.\r\n" +
                "It supports Windows Server and client, is built on .NET Framework 4.6.2, and runs by double-clicking.");
            Add("about.version", "版本：", "Version: ");
            Add("about.license",
                "开源协议：MIT。本工具为全开源项目（仓库地址见下方），任何人都可以审阅源代码、自行编译。\r\n" +
                "若对二进制文件的安全性有疑问，请自行检查代码并从源码编译，无需信任任何预编译分发包。",
                "License: MIT. This tool is fully open source (repository link below); anyone can review the source code and build it independently.\r\n" +
                "If you have security concerns about the binary, inspect the code and compile from source yourself instead of trusting any pre-built package.");
            Add("about.links", "项目链接（点击可在浏览器中打开）", "Project links (click to open in browser)");
            Add("about.link.toolRepo", "本工具 GitHub 仓库", "Tool GitHub repository");
            Add("about.link.utilRepo", "Wangcaisoft.DotNet.Util（图标来源）GitHub", "Wangcaisoft.DotNet.Util (icon source) GitHub");
            Add("about.link.utilNuget", "Wangcaisoft.DotNet.Util NuGet", "Wangcaisoft.DotNet.Util NuGet");
            Add("about.link.newlifeCore", "NewLife.Core（版本号方案参考）NuGet", "NewLife.Core (versioning reference) NuGet");
            Add("about.link.msrc", "微软 CVE-2026-142748 安全公告", "Microsoft CVE-2026-142748 security advisory");
            Add("about.link.releaseNotes", "微软 2026-12-08 .NET Framework 更新说明", "Microsoft 2026-12-08 .NET Framework update notes");
            Add("about.iconsrc", "程序图标取自 Wangcaisoft.DotNet.Util 的 NuGet 包图标，已转换为多尺寸 ICO 嵌入本程序。", "The app icon is taken from the Wangcaisoft.DotNet.Util NuGet package icon, converted to a multi-size ICO and embedded in this tool.");
            Add("about.footer", "仅用于授权范围内的安全加固。", "For authorized security hardening only.");

            // ---------- UI 消息与对话框 ----------
            Add("msg.selectPlan", "请先选择一个修复方案。", "Please select a fix plan first.");
            Add("msg.demoTitle", "演示模式", "Demo mode");
            Add("msg.demoFixBlocked", "当前为演示模式（--demo）：页面数据为内置示例，非本机真实状态，已禁用下载/安装等修复动作。\r\n\r\n对本机执行修复请去掉 --demo 参数后重新启动工具。", "Demo mode (--demo) is active: page data is built-in sample data, not the real state of this machine. Download/install actions are disabled.\r\n\r\nTo fix this machine, restart the tool without --demo.");
            Add("msg.scanDoneLog", "检测完成：", "Scan complete: ");
            Add("msg.foundVulnerable", "发现受影响的 .NET 分支", "Affected .NET branches found");
            Add("msg.noVulnerable", "未发现受影响分支", "No affected branch found");
            Add("msg.error", "错误", "Error");
            Add("msg.hint", "提示", "Information");
            Add("msg.host", "主机: ", "Host: ");
            Add("msg.os", "操作系统: ", "OS: ");
            Add("msg.profileReason", "画像依据: ", "Profile basis: ");
            Add("ui.profileUncertain", "⚠ 系统画像不确定：已按最严格基线判定，请核对实际 Windows 版本。", "⚠ OS profile uncertain: the strictest baseline was applied; verify the actual Windows version.");
            Add("ui.osUnsupported", "⚠ 该 Windows 版本已停止支持，官方本次更新无对应补丁，建议升级系统。", "⚠ This Windows version is out of support; no matching update is available. Upgrade the OS.");
            Add("msg.noOfficialFix", "该操作系统已停止支持，本次官方更新不提供对应补丁，无法自动修复。", "This OS is out of support; the official update provides no matching package, so automatic repair is unavailable.");
            Add("msg.iis", "IIS: ", "IIS: ");
            Add("msg.aspnet", " · ASP.NET: ", " · ASP.NET: ");
            Add("msg.w3svc", " · W3SVC: ", " · W3SVC: ");
            Add("ui.yes", "已安装", "Installed");
            Add("ui.no", "未安装", "Not installed");
            Add("ui.registered", "已注册", "Registered");
            Add("ui.unregistered", "未注册", "Not registered");
            Add("text.unreadable", "<读取失败>", "<unreadable>");
            Add("text.none", "<无>", "<none>");
            Add("text.yes", "是", "Yes");
            Add("text.no", "否", "No");
            Add("msg.openPageLog", "已打开官方页面: ", "Opened official page: ");
            Add("msg.browserFail", "无法打开浏览器: ", "Could not open browser: ");
            Add("dlg.package.title", "选择从微软官方下载的补丁包", "Select a package downloaded from Microsoft");
            Add("dlg.package.filter", "更新包 (*.msu;*.exe)|*.msu;*.exe|所有文件 (*.*)|*.*", "Update packages (*.msu;*.exe)|*.msu;*.exe|All files (*.*)|*.*");
            Add("msg.packageSelected", "已选择本地补丁包: ", "Selected local package: ");
            Add("msg.offlineNeedPackage", "离线模式下请先选择本地补丁包。", "Select a local package first in offline mode.");
            Add("msg.onlineNeedUrl",
                "在线下载模式需要补丁包的官方直接下载地址（从微软更新目录复制下载链接）。\n\n" +
                "如果没有直链，建议使用【① Windows Update 一键安装】或先打开官方页面手动下载后改用离线导入。\n\n" +
                "点击“确定”打开官方下载页面。",
                "Online mode requires an official direct download URL for the package (copy it from the Microsoft Update Catalog).\n\n" +
                "Without a direct URL, use One-click Windows Update install, or download manually from the official page and switch to offline import.\n\n" +
                "Click OK to open the official download page.");
            Add("dlg.getUrl", "获取下载地址", "Get download URL");
            Add("msg.needElevate",
                "安装补丁需要管理员权限。点击“确定”将以管理员身份重新启动本工具。\n（UAC 提示时请允许，然后重新选择方案与本流程）",
                "Installing an update requires administrator rights. Click OK to restart this tool as Administrator.\n(Allow the UAC prompt, then select the plan and repeat the steps.)");
            Add("dlg.elevate", "需要提权", "Elevation required");
            Add("msg.fixException", "修复过程异常: ", "Fix process error: ");
            Add("msg.fixDone", "修复流程结束。", "Fix workflow finished.");
            Add("msg.reverifyAsk", "修复流程已结束，是否立即重新检测以复验？", "The fix workflow finished. Rescan now to verify?");
            Add("dlg.reverify", "复验", "Verification");
            Add("progress.wuaSearch", "正在通过 Windows Update 搜索 KB", "Searching Windows Update for KB");
            Add("msg.restartNeeded", "注意：需要重启服务器（或至少重启 IIS）后修复才会生效。", "Note: restart the server (or at least IIS) for the fix to take effect.");
            Add("msg.cancelRequested", "已请求取消下载，正在中止...", "Cancellation requested; aborting the download...");
            Add("progress.done", "完成", "Done");
            Add("progress.acquire", "正在获取补丁包...", "Acquiring the update package...");
            Add("progress.downloadMB", "已下载 {0:F1} MB", "Downloaded {0:F1} MB");
            Add("progress.verifySig", "正在校验微软数字签名...", "Verifying the Microsoft digital signature...");
            Add("msg.sigPrefix", "签名校验: ", "Signature: ");
            Add("msg.signer", " 签名者=", " Signer=");
            Add("msg.sigAborted", "签名校验未通过，出于安全考虑已中止安装。", "Signature verification failed; installation aborted for safety.");
            Add("progress.installSilent", "正在静默安装补丁（可能弹出 UAC）...", "Silently installing the update (UAC may appear)...");
            Add("progress.waitVerify", "安装完成，等待复验...", "Installation finished; awaiting verification...");
            Add("msg.elevateFail", "无法以管理员身份启动: ", "Could not start as Administrator: ");
            Add("msg.scanFirst", "请先执行检测。", "Please run a scan first.");
            Add("dlg.export.title", "导出检测报告", "Export scan report");
            Add("dlg.export.filter", "文本文件 (*.txt)|*.txt", "Text files (*.txt)|*.txt");
            Add("dlg.export.prefix", "CVE-2026-142748-scan-report-", "CVE-2026-142748-scan-report-");
            Add("msg.exported", "报告已导出: ", "Report exported: ");
            Add("msg.exportFail", "导出失败: ", "Export failed: ");

            // ---------- 报告与风险 ----------
            Add("report.title", "CVE-2026-142748 (NemesIIS) 漏洞检测报告", "CVE-2026-142748 (NemesIIS) Scan Report");
            Add("report.host", "主机: ", "Host: ");
            Add("report.time", "扫描时间(UTC): ", "Scan time (UTC): ");
            Add("report.section.os", "【操作系统】", "[Operating System]");
            Add("report.profileReason", "  画像依据: ", "  Profile basis: ");
            Add("report.profileUncertain", "  ⚠ 系统画像不确定：已按最严格基线判定。请核对实际 Windows 版本（尤其 26H1/26H2），避免误判。", "  ⚠ OS profile uncertain: the strictest baseline was applied. Verify the actual Windows version (especially 26H1/26H2) to avoid misjudgment.");
            Add("report.osUnsupported", "  ⚠ 该 Windows 版本已停止支持，微软 2026-12-08 更新未提供对应补丁；建议升级到受支持版本。", "  ⚠ This Windows version is out of support and has no update in the 2026-12-08 release; upgrade to a supported version.");
            Add("report.section.iis", "【IIS / ASP.NET】", "[IIS / ASP.NET]");
            Add("report.iisInstalled", "  IIS 安装: ", "  IIS installed: ");
            Add("report.aspRegistered", "  ASP.NET 注册: ", "  ASP.NET registered: ");
            Add("report.w3svc", "  W3SVC 状态: ", "  W3SVC status: ");
            Add("report.section.framework", "【.NET Framework 检测结果】", "[.NET Framework Results]");
            Add("report.noFramework", "  未检测到受影响范围内的 .NET Framework (3.5 / 4.6.2+)。", "  No .NET Framework in the affected range (3.5 / 4.6.2+) detected.");
            Add("report.fileVersion", "      文件版本: ", "      File version: ");
            Add("report.registryRelease", "      注册表Release: ", "      Registry Release: ");
            Add("report.registryVersion", "  注册表Version: ", "  Registry Version: ");
            Add("report.required", "      修复基线: ", "      Fixed baseline: ");
            Add("report.verdict", "      判定: ", "      Verdict: ");
            Add("report.section.conclusion", "【总体结论】", "[Overall Conclusion]");
            Add("report.vulnerable", "  检测到受漏洞影响的 .NET Framework 分支，请尽快安装对应安全更新并重启。", "  Affected .NET Framework branches detected. Install the matching security updates and restart as soon as possible.");
            // CVE-2026-105519 IIS 带外修复方案（修复方案页独立条目）
            Add("branch.iisOob", "IIS 带外更新 (CVE-2026-105519)", "IIS out-of-band update (CVE-2026-105519)");
            Add("patch.note.iisOob", "CVE-2026-105519（IIS 访问限制绕过，2026-12-10 带外更新，已在野利用，CVSS 8.1）的修复。与 12-08 的 .NET Framework 更新相互独立、需分别安装；安装后必须整机重启（回收应用池不算生效）。安装报\"不适用/数据无效/不支持该请求\"时，见【关联风险】节 CVE-2026-105519 条目下的分诊清单（语言/SSU/服务栈状态）。", "Fix for CVE-2026-105519 (IIS access-restriction bypass, 2026-12-10 out-of-band update, exploited in the wild, CVSS 8.1). Independent from the 12-08 .NET Framework update - install both; a full reboot is required afterwards (recycling app pools does not count). If installation reports \"not applicable / invalid data / request not supported\", see the triage checklist under the CVE-2026-105519 entry in the Related Risks section (language / SSU / servicing-stack state).");
            Add("report.vulnerableEol", "  检测到受漏洞影响的 .NET Framework 分支，但本 OS 已停止支持，微软不提供官方补丁——不存在可安装的更新。请：① 部署缓解降低暴露（缓解指南的 web.config 临时开关 + nemesiis-waf 缓解层；修复方案页因无补丁不提供下载项）；② 规划升级到受支持的 OS（根治）；③ 互联网暴露的机器优先隔离/收敛暴露面。", "  Affected .NET Framework branches detected, but this OS is out of support and Microsoft provides no official update - there is no update to install. Please: (1) deploy mitigations to reduce exposure (the web.config temporary switches in the mitigation guide + the nemesiis-waf mitigation layer; the fix-plan page offers no download because no patch exists); (2) plan an upgrade to a supported OS (the only real fix); (3) isolate/reduce public exposure first for internet-facing machines.");
            Add("report.unknownBranches", "  存在无法判定的分支（见上方“无法判定”项），不能确认安全，请人工核对后重新检测。", "  Some branches could not be determined (see the Unknown verdicts above); safety is NOT confirmed. Verify manually and rescan.");
            Add("report.safe", "  未检测到受漏洞影响的分支。", "  No affected branch detected.");
            Add("report.note", "说明：以 System.Web.dll / mscorwks.dll 文件版本为判定依据，注册表 Version 仅作参考。", "Note: the file version of System.Web.dll / mscorwks.dll is the basis for judgment; the registry Version value is informational only.");
            Add("risk.safe", "安全", "Patched");
            Add("risk.vulnerable", "受影响", "Vulnerable");
            Add("risk.unknown", "无法判定", "Unknown");
            Add("risk.notInstalled", "未安装", "Not installed");

            // ---------- OS / IIS / 框架检测 ----------
            Add("os.dv26H2", " 判定为 26H2（4.8.1 阈值特殊）", " resolved as 26H2 (special 4.8.1 threshold)");
            Add("os.dv26H1", " 判定为 26H1", " resolved as 26H1");
            Add("os.server.ge26100", "Server 构建号 >= 26100", "Server build >= 26100");
            Add("os.server.20348", "Server 构建号 20348 段", "Server build 20348 range");
            Add("os.server.17763", "Server 构建号 17763 段", "Server build 17763 range");
            Add("os.server.14393", "Server 构建号 14393 段", "Server build 14393 range");
            Add("os.server.unknown", "无法识别的 Server 构建号 ", "Unrecognized Server build ");
            Add("os.dv24H2", " 判定为 24H2/25H2（与 Server 2025 共用阈值）", " resolved as 24H2/25H2 (shares threshold with Server 2025)");
            Add("os.dv23H2", " 判定为 23H2（官方本次更新未覆盖）", " resolved as 23H2 (not covered by this update)");
            Add("os.build11", "构建号判定为 Windows 11", "build indicates Windows 11");
            Add("os.build10", "构建号判定为 Windows 10", "build indicates Windows 10");
            Add("os.modernFallback", "构建号 ", "Build ");
            Add("os.conservative26H2", " 缺少版本标签，无法区分 26H1/26H2，已按更严格的 26H2 阈值判定（需人工核对）", " lacks a version label; cannot distinguish 26H1/26H2. Applied the stricter 26H2 baseline (manual verification advised)");
            Add("os.legacy", "构建号 ", "Build ");
            Add("os.legacyName", "已停止支持的旧版 Windows", "Unsupported legacy Windows");
            Add("os.eolTag", "已停止支持", "out of support");
            Add("os.26100", "构建号 26100 段", "Build 26100 range");
            Add("os.22631", "构建号 22631 段", "Build 22631 range");
            Add("os.22621", "构建号 22621 段", "Build 22621 range");
            Add("os.22000", "构建号 22000 段", "Build 22000 range");
            Add("os.19045", "构建号 19045 段", "Build 19045 range");
            Add("os.19041", "构建号 19041/19044 段", "Build 19041/19044 range");
            Add("os.17763", "构建号 17763 段", "Build 17763 range");
            Add("os.14393", "构建号 14393 段", "Build 14393 range");
            Add("os.unknownBuild", "无法识别的构建号 ", "Unrecognized build ");
            Add("os.unknown", "未识别操作系统", "Unrecognized operating system");
            Add("iis.unreadable", "无法读取", "Unavailable");
            Add("iis.detail.none", "未检测到 IIS，漏洞无 HTTP 暴露面（仍建议修复框架组件）。", "IIS not detected; no HTTP attack surface (updating the framework is still recommended).");
            Add("iis.detail.limited", "检测到 IIS 但未注册经典 ASP.NET，HTTP 暴露面有限。", "IIS detected but classic ASP.NET is not registered; limited HTTP exposure.");
            Add("iis.detail.exposed", "检测到 IIS 且已注册经典 ASP.NET，存在 HTTP 暴露面，应优先修复。", "IIS detected with classic ASP.NET registered; HTTP attack surface exists. Prioritize remediation.");
            Add("service.notFound", "不存在", "Not found");
            Add("service.enabled", "已启用(检测到 aspnet_filter.dll)", "Enabled (aspnet_filter.dll detected)");
            Add("service.disabled", "未检测到 ASP.NET ISAPI 过滤器", "ASP.NET ISAPI filter not detected");
            Add("service.unknown", "未知", "Unknown");
            Add("fw.noBaseline", "该分支在本 OS 上无对应修复基线数据。", "No fixed-baseline data for this branch on this OS.");
            Add("fw.fileReadFail", "无法读取 {0} 的文件版本，无法判定。", "Could not read the file version of {0}; verdict unavailable.");
            Add("fw.vulnerable", "文件版本 {0} 低于修复基线 {1}，受 CVE-2026-142748 影响。", "File version {0} is below the fixed baseline {1}; affected by CVE-2026-142748.");
            Add("fw.safe", "文件版本 {0} 达到修复基线 {1}。", "File version {0} meets the fixed baseline {1}.");
            Add("fw.badVersion", "版本格式异常: ", "Malformed version: ");
            Add("fw.mscorwksLag", "交叉核对提示：mscorwks.dll {0} 低于基线 {1}，但本 CVE 攻击面（ASP.NET 编译管线）所在的 System.Web.dll 已达基线，判定以 System.Web 为准；mscorwks 滞后提示服务状态不一致，建议 dism /online /cleanup-image /restorehealth 或修复 .NET 3.5 功能后复查。", "Cross-check note: mscorwks.dll {0} is below the baseline {1}, but System.Web.dll - which hosts this CVE's attack surface (the ASP.NET compilation pipeline) - meets the baseline, so the verdict follows System.Web; the stale mscorwks indicates an inconsistent servicing state. Run dism /online /cleanup-image /restorehealth or repair the .NET 3.5 feature, then re-check.");

            // ---------- 补丁矩阵 ----------
            Add("patch.note.26h1", "26H1 上 .NET Framework 3.5 以完整产品更新 (KB5138063) 交付，替换既有版本。", "On 26H1, .NET Framework 3.5 ships as a full product update (KB5138063) that replaces the existing version.");
            Add("patch.note.26h2", "26H2 上 4.8.1 修复基线为 4.8.10011.0（不同于其它 OS 的 4.8.9366.0）。", "On 26H2 the 4.8.1 fixed baseline is 4.8.10011.0 (other OS versions use 4.8.9366.0).");
            Add("patch.note.unknown", "未识别的操作系统，无法确定 KB。请前往官方发布说明按 OS 手工选择更新。", "Unrecognized OS; KB cannot be determined. Consult the official release notes and select the update manually.");
            Add("patch.note.unsupported", "该 Windows 版本已停止支持，本次官方更新不提供对应补丁，无法自动修复。请升级到受支持的版本（如 Windows 11 24H2/25H2 或 Server 2022/2025）后再运行本工具。\r\n无法立即升级时，官方通告的临时缓解：WAF 拦截异常请求、在网络层收敛 IIS 暴露面、禁用非必要的 ASP.NET 运行时编译（改为预编译部署）。", "This Windows version is out of support; the official update provides no matching package, so automatic repair is unavailable. Upgrade to a supported version (e.g. Windows 11 24H2/25H2 or Server 2022/2025), then run this tool again.\r\nIf you cannot upgrade immediately, the official advisory's temporary mitigations are: WAF blocking of anomalous requests, reducing IIS exposure at the network layer, and disabling unnecessary ASP.NET runtime compilation (precompiled deployment).");
            Add("patch.note.unsupported4x",
                "【临时缓解（缓解 ≠ 补丁）】4.x/CLR 4.0 池：在各 ASP.NET 应用 web.config 的 <system.web> 中设置 <httpRuntime targetFramework=\"4.6.2\" />（或更高，不得超过实际安装版本），关闭旧版路径处理以切断公开利用链；改前务必先在测试环境验证。",
                "[Temporary mitigation (mitigation ≠ patch)] 4.x / CLR 4.0 pools: set <httpRuntime targetFramework=\"4.6.2\" /> (or higher, never above the installed version) in <system.web> of each ASP.NET app's web.config to turn off legacy path handling and break the public exploit chain; validate in staging first.");
            Add("patch.note.unsupported35",
                "【临时缓解（缓解 ≠ 补丁）】3.5/CLR 2.0 池对 targetFramework 开关无效：可在各应用 web.config 中设置 <compilation urlLinePragmas=\"false\" /> 切断利用链的 pragma 环节；若 IIS 中的 .NET 3.5 已不再使用，应直接移除以消除攻击面。",
                "[Temporary mitigation (mitigation ≠ patch)] 3.5 / CLR 2.0 pools cannot use the targetFramework switch: set <compilation urlLinePragmas=\"false\" /> in each app's web.config to break the pragma link of the exploit chain; if .NET 3.5 in IIS is no longer used, remove it to eliminate the attack surface.");
            Add("msg.mitigationAsk",
                "官方补丁不存在，但可先采取临时缓解措施降低暴露（缓解 ≠ 补丁，改配置前先在测试环境验证）。\r\n\r\n是否打开完整的缓解指南？",
                "No official patch exists, but temporary mitigations can reduce exposure (mitigation ≠ patch; validate in staging first).\r\n\r\nOpen the full mitigation guide?");
            Add("msg.openMitigationLog", "已打开缓解指南: ", "Opened mitigation guide: ");
            Add("guide.title", "缓解指南（临时降低 CVE-2026-142748 暴露，缓解 ≠ 补丁）", "Mitigation Guide (temporarily reduces CVE-2026-142748 exposure; mitigation is NOT a patch)");
            Add("guide.openOnline", "打开在线版（需要网络）", "Open online version (requires network)");
            Add("guide.close", "关闭", "Close");
            Add("guide.missing", "未能读取内嵌的缓解指南文本。离线机器请直接参考仓库 docs/web-config-mitigation.zh-CN.md 的副本。", "Failed to load the embedded mitigation guide text. Offline machines: refer to a copy of docs/web-config-mitigation.md from the source repository.");
            Add("patch.val.missingBaseline", "缺失修复基线: OS={0} Branch={1}", "Missing fixed baseline: OS={0} Branch={1}");
            Add("patch.val.malformed", "修复基线格式非法: OS={0} Branch={1} Value={2}", "Malformed fixed baseline: OS={0} Branch={1} Value={2}");
            Add("patch.val.noPlan", "无法生成方案: OS={0} Branch={1}", "Could not build a plan: OS={0} Branch={1}");
            Add("patch.val.noKb", "方案缺失 KB: OS={0} Branch={1}", "Plan is missing KB: OS={0} Branch={1}");
            Add("patch.val.26h2", "26H2 的 4.8.1 阈值必须为 ", "The 26H2 4.8.1 threshold must be ");
            Add("patch.val.24h2", "24H2/25H2 的 4.8.1 阈值必须为 ", "The 24H2/25H2 4.8.1 threshold must be ");
            Add("patch.val.1607", "1607 的 3.5 阈值错误", "Wrong 3.5 threshold for 1607");
            Add("patch.val.1809", "1809 的 3.5 阈值错误", "Wrong 3.5 threshold for 1809");
            Add("patch.val.unsupportedHasKb", "已停服 OS 不应带 KB: OS={0} Branch={1}", "Out-of-support OS must not carry a KB: OS={0} Branch={1}");
            Add("patch.val.unsupportedNoNote", "已停服 OS 缺少升级提示: OS={0} Branch={1}", "Out-of-support OS is missing the upgrade note: OS={0} Branch={1}");
            Add("patch.val.conservative481", "保守基线的 4.8.1 阈值必须为 4.8.10011.0", "The conservative 4.8.1 baseline must be 4.8.10011.0");
            Add("patch.val.conservativeTooLow", "保守基线不得低于普通 OS 阈值", "The conservative baseline must not be lower than the normal OS threshold");

            // ---------- 版本 / 获取 / 签名 / 安装 ----------
            Add("version.badActual", "无法解析实际版本号: ", "Could not parse the actual version: ");
            Add("version.badRequired", "无法解析基线版本号: ", "Could not parse the baseline version: ");
            Add("version.badVersion", "无法解析版本号: ", "Could not parse the version: ");
            Add("http.emptyUrl", "下载 URL 为空", "Download URL is empty");
            Add("fix.local", "已从本地导入补丁包: ", "Imported package from local file: ");
            Add("fix.remote", "已下载补丁包: ", "Downloaded package: ");
            Add("fix.unknownSource", "无法识别的来源（既不是本地文件也不是 http(s) 地址）: ", "Unrecognized source (neither a local file nor an http(s) URL): ");
            Add("fix.acquireFail", "获取补丁包失败: ", "Failed to acquire the package: ");
            Add("fix.cancelled", "下载已取消（补丁包未获取）。", "Download cancelled (package not acquired).");
            Add("sig.notFound", "文件不存在，无法校验签名。", "File does not exist; signature cannot be verified.");
            Add("sig.valid", " Authenticode 签名有效，文件未被篡改。", " Authenticode signature is valid and the file has not been tampered with.");
            Add("sig.invalid", "签名校验失败（WinVerifyTrust 错误码 ", "Signature verification failed (WinVerifyTrust error code ");
            Add("sig.invalidTail", "）。文件可能无有效签名或已被篡改，拒绝安装。", "). The file may be unsigned or tampered with; installation refused.");
            Add("sig.notMicrosoft", " 签名者不是 Microsoft（实际为：", " Signer is not Microsoft (actual: ");
            Add("sig.notMicrosoftTail", "），拒绝安装。", "); installation refused.");
            Add("sig.noName", " 无法读取签名者名称，请确认包来源为微软官方。", " Could not read the signer name; confirm the package came from Microsoft.");
            Add("install.notFound", "补丁文件不存在: ", "Package file does not exist: ");
            Add("install.unsupported", "不支持的补丁文件类型: ", "Unsupported package type: ");
            Add("install.startFail", "无法启动安装进程: ", "Could not start the installer process: ");
            Add("install.uacCancel", "用户取消了管理员授权（UAC），未安装。", "The user cancelled administrator authorization (UAC); nothing was installed.");
            Add("install.success", "更新安装成功。", "Update installed successfully.");
            Add("install.restart", "更新安装成功，但需要重启才能使修复生效。", "Update installed successfully; a restart is required for the fix to take effect.");
            Add("install.fail", "安装失败，退出码 {0}（0x{1:X8}）。{2}", "Installation failed, exit code {0} (0x{1:X8}). {2}");
            Add("install.notApplicable", "更新不适用于此系统（0x80240017）。常见原因：① 包架构不符（x64/x86/arm64）；② 本机未安装该包覆盖的 .NET 分支（各分支对应 KB 见【修复方案】页；如 KB5137295 官方前置为“已装 .NET Framework 4.8”，无 4.8 的机器报不适用属正确行为）；③ OS 版本不符；④ 已被后续累积更新覆盖（此时文件版本应已达基线，请对照检测报告）；⑤ OS 基线过旧：2016/1607 官方前置要求已装 2025-07-08 或之后发布的 Windows 更新（如 KB5062560），否则本包判不适用；⑥ 服务栈（SSU）过旧——Server 2016 请先装 KB5134638（≥10.0.14393.9773）。", "The update is not applicable to this system (0x80240017). Common causes: (1) wrong package architecture (x64/x86/arm64); (2) the .NET branches covered by this package are not installed (see the Fix Plan page for the KB matching each branch; e.g. KB5137295 officially requires .NET Framework 4.8 - \"not applicable\" on machines without 4.8 is correct behavior); (3) OS version mismatch; (4) already covered by a later cumulative update (in which case file versions should already meet the baseline - verify against the scan report); (5) OS baseline too old: on 2016/1607 the official prerequisite is a Windows update released on or after July 8, 2025 (e.g. KB5062560), otherwise this package is judged not applicable; (6) the servicing stack (SSU) is too old - on Server 2016 install KB5134638 (>=10.0.14393.9773) first.");
            Add("patch.note.oslcuPrereq2016", "前置：须已装 2025-07-08 或之后发布的 Windows 更新（如 KB5062560；官方 KB5134786 页，Catalog/WSUS 离线安装同样适用），OS 基线过旧会判不适用——请先从更新目录装一个 2016 月度 OS 累积更新。", "Prerequisite: a Windows update released on or after July 8, 2025 (e.g. KB5062560) must be installed (official KB5134786 page; applies to Catalog/WSUS standalone installs too) - a too-old OS baseline is judged not applicable; install a recent 2016 monthly OS cumulative update from the Update Catalog first.");
            Add("patch.note.ssuPrereq2016", "前置：先装最新服务栈更新 SSU KB5134638（≥10.0.14393.9773），否则本更新可能不提供/无法安装（官方 KB5134786 页前置条件）；WSUS 需同时审批 KB5134638 与本 KB。", "Prerequisite: install the latest servicing stack update SSU KB5134638 (>=10.0.14393.9773) first, otherwise this update might not be offered or installable (official KB5134786 prerequisite); WSUS must approve KB5134638 together with this KB.");
            Add("install.alreadyInstalled", "该更新已安装（0x00240006）。若文件版本仍未达基线，通常因安装后未重启（更新文件待重启换入）——请重启服务器后用【重新检测】复验，勿重复安装。", "This update is already installed (0x00240006). If file versions still look below baseline, the server most likely has not been restarted since installation (update files are swapped in on reboot) - restart and re-verify with Rescan instead of reinstalling.");
            Add("install.ssuTooOld", "服务栈（SSU）版本过旧，更新被拒绝（0x800F0823）。请先安装最新的 Servicing Stack Update（Server 2016 可用 KB5134638），再重新安装本补丁包。", "The servicing stack (SSU) is too old and the update was rejected (0x800F0823). Install the latest Servicing Stack Update first (KB5134638 for Server 2016), then install this package again.");
            Add("install.dataInvalid", "安装失败：包数据无效（0x8007000D）。按序排查：①包语言/架构与系统不匹配（dism /online /get-intl 核对）；②包损坏（certutil -hashfile <文件> SHA1 核对公示值）；③服务栈状态异常——先 dism /online /cleanup-image /restorehealth 与 sfc /scannow，重启后重试。", "Install failed: the package data is invalid (0x8007000D). Check in order: (1) package language/architecture mismatch (verify via dism /online /get-intl); (2) corrupt package (verify the published SHA1 with certutil -hashfile <file> SHA1); (3) servicing-stack state anomaly - run dism /online /cleanup-image /restorehealth and sfc /scannow, reboot, then retry.");
            Add("install.storeStateBad", "安装失败：不支持该请求（0x80070032）。CBS 拒绝应用该包，常见于组件存储（WinSxS）损坏、注册表版本与组件存储实际版本漂移、或服务事务卡死（C:\\Windows\\WinSxS\\pending.xml 存在且无安装在途）。处置：dism /online /cleanup-image /restorehealth → sfc /scannow → 重启 → 先装最新 SSU 再装本包；确切原因见 C:\\Windows\\Logs\\DISM\\dism.log 与 C:\\Windows\\Logs\\CBS\\CBS.log。", "Install failed: the request is not supported (0x80070032). CBS refused to apply the package - typically a corrupt component store (WinSxS), the registry version drifting from the store's real version, or a stuck servicing transaction (C:\\Windows\\WinSxS\\pending.xml present with no installation in progress). Remedy: dism /online /cleanup-image /restorehealth, then sfc /scannow, reboot, install the latest SSU before this package; see C:\\Windows\\Logs\\DISM\\dism.log and C:\\Windows\\Logs\\CBS\\CBS.log for the exact cause.");
            Add("wua.pollTimeout", "安装进度轮询超时（超过 45 分钟未完成）：安装可能仍在系统侧进行，请勿重复触发安装；查看 C:\\Windows\\Logs\\DISM\\dism.log 与 WindowsUpdate.log 确认终态后，用本工具复验。", "Install progress polling timed out (not completed within 45 minutes): the installation may still be running system-side - do not trigger it again; check C:\\Windows\\Logs\\DISM\\dism.log and WindowsUpdate.log for the final state, then re-verify with this tool.");
            Add("http.tooLarge", "下载超过体积上限（8 GB）：源异常或链接被替换，已中止并清理临时文件。", "Download exceeds the size cap (8 GB): the source is anomalous or the link was substituted; aborted and the temp file was cleaned up.");
            Add("install.procTimeout", "安装进程超过等待上限（60 分钟）仍在运行：为避免组件存储中间态未强行终止。请勿重复安装；查看 C:\\Windows\\Logs\\DISM\\dism.log 确认终态后用本工具复验。", "The install process is still running after the 60-minute wait limit: it was NOT force-killed to avoid leaving the component store in an intermediate state. Do not reinstall; check C:\\Windows\\Logs\\DISM\\dism.log for the final state, then re-verify with this tool.");
            Add("proc.exitTimeout", "子进程超过等待上限仍在运行（未强杀）。", "The child process is still running after the wait limit (not force-killed).");

            // ---------- Windows Update (WUA) ----------
            Add("wua.connecting", "正在连接 Windows Update 搜索更新 ", "Connecting to Windows Update to search for ");
            Add("wua.notFound", "Windows Update 未找到适用于本机的 KB", "Windows Update found no applicable update for KB");
            Add("wua.notFoundTail", "。可能原因：更新不适用、已安装、或服务器使用 WSUS 且该更新未审批。可改用离线导入补丁包。", ". Possible reasons: not applicable, already installed, or a WSUS-managed server where the update is not approved. You can import a package offline instead.");
            Add("wua.found", "找到 ", "Found ");
            Add("wua.foundTail", " 个匹配更新，正在下载...", " matching updates; downloading...");
            Add("wua.success", " 安装成功，无需重启。", " installed successfully; no restart required.");
            Add("wua.restart", " 安装成功，需要重启。", " installed successfully; a restart is required.");
            Add("wua.fail", " 安装失败", " installation failed");
            Add("wua.partial", " 安装完成但有错误", " completed with errors");
            Add("wua.abort", " 安装被中止。", " installation was aborted.");
            Add("wua.progress", "下载/安装进度 ", "Download/install progress ");
            Add("wua.unknown", " 安装返回未知结果码 ", " installation returned an unknown result code ");
            Add("wua.unknownTail", "。", ".");
            Add("wua.comFail", "Windows Update 安装失败: ", "Windows Update installation failed: ");
            Add("wua.exception", "Windows Update 安装异常: ", "Windows Update installation error: ");

            // ---------- 重启检测（重启纪律：文件达标 ≠ 修复生效） ----------
            Add("reboot.signal.cbs", "组件服务等待重启 (CBS RebootPending)", "Component Based Servicing pending reboot (CBS RebootPending)");
            Add("reboot.signal.wu", "Windows Update 等待重启 (RebootRequired)", "Windows Update reboot required (RebootRequired)");
            Add("reboot.signal.pfro", "待替换文件等待重启 (PendingFileRenameOperations)", "Pending file rename operations (PendingFileRenameOperations)");
            Add("report.section.reboot", "【重启状态】", "[Reboot Status]");
            Add("report.reboot.pending", "  ⚠ 检测到待重启标志——已安装/待安装的更新需重启才会对运行中的进程生效：", "  ⚠ Reboot-pending flags detected - installed or pending updates only take effect for running processes after a restart:");
            Add("report.reboot.none", "  未检测到待重启标志。", "  No reboot-pending flags detected.");
            Add("report.reboot.pfrStale",
                "  ℹ PendingFileRenameOperations 存在残留条目，但经时间比对判定与本次开机无关：该注册表键最后写入于 {0:yyyy-MM-dd HH:mm}（UTC），早于系统本次开机 {1:yyyy-MM-dd HH:mm}（UTC，含保守裕量）。这类残留多为某安装程序未能完成的重命名，与本 CVE 补丁无关——若补丁的文件替换仍待完成，CBS/WU 权威信号或磁盘文件版本滞后应同时出现。判定：磁盘文件版本已达基线即修复生效，无需为此残留重启。可选处置：确认无安装在途后删除该值并重启复验，或运行 dism /online /cleanup-image /restorehealth 后复查。",
                "  ℹ PendingFileRenameOperations has leftover entries, but a time comparison shows they predate this boot: the registry key was last written at {0:yyyy-MM-dd HH:mm} (UTC), before this system boot at {1:yyyy-MM-dd HH:mm} (UTC, with a conservative margin). Such leftovers are typically renames an installer failed to complete, unrelated to this CVE's patch - if the patch's file replacement were still pending, the authoritative CBS/WU signals or a lagging on-disk file version would appear together. Verdict: baseline met on disk means the fix is live; no reboot is needed for this leftover. Optional: after confirming no installation is in progress, delete the value and reboot to re-verify, or run dism /online /cleanup-image /restorehealth and re-check.");
            // PFR 判定透明度：计入待重启时也输出依据（原因 + 双时间戳 + 条目样本），
            // 现场可自证"为什么重启后仍提示"——残留/新写入/探针失败一目了然。
            Add("report.reboot.pfrDetail", "  PFR 判定明细：原因={0}；Session Manager 键最后写入={1}；本次开机={2}（UTC）", "  PFR verdict detail: reason={0}; Session Manager key last write={1}; this boot={2} (UTC)");
            Add("report.reboot.pfrEntries", "  PFR 条目样本（最多前 5 条，条目与 .NET 路径无关即为残留/第三方遗留的直接证据）：{0}", "  PFR entry samples (first 5; entries unrelated to .NET paths are direct evidence of leftovers/third-party residue): {0}");
            Add("reboot.reason.writtenAfterBoot", "键写入时间不早于本次开机（含 5 分钟裕量）→ 按口径计入待重启（本次会话内可能有新的文件替换，重启前勿视为已生效）", "the key was written at or after this boot (within the 5-minute margin) - counted as reboot-pending (a new file replacement may have occurred in this session; do not treat as effective before rebooting)");
            Add("reboot.reason.probeUnavailable", "时间戳不可读（注册表探针失败/权限不足）→ 保守口径计入待重启", "timestamps unreadable (registry probe failed / insufficient permission) - conservatively counted as reboot-pending");
            Add("reboot.pfrNonNetNote", "ℹ 提示：所列 PFR 条目均与 .NET 组件路径无关——这是本 PFR 与 CVE-2026-142748 补丁替换无关的直接证据（多为打印驱动等系统/第三方组件遗留）。修复生效与否以文件版本基线为准；真正重启（开始菜单→重启）后系统通常会自动清理该条目。", "ℹ Note: none of the listed PFR entries touch .NET component paths - direct evidence that this PFR is unrelated to the CVE-2026-142748 patch replacement (typically leftover from printer drivers or other system/third-party components). Whether the fix is effective is judged by the file-version baseline; a real reboot (Start > Restart) usually lets the system clean the entry automatically.");
            Add("report.conclusion.rebootPending", "  ⚠ 文件版本已达基线，但存在待重启标志：运行中的 w3wp/CLR 仍可能加载旧运行时。请重启后再次复验，在此之前勿视为已修复。", "  ⚠ File versions meet the baseline, but a reboot is pending: running w3wp/CLR processes may still hold the old runtime. Restart and re-verify before considering the fix effective.");
            Add("ui.overall.safeRebootPending", "✓ 未发现受影响分支（但有待重启标志：请重启后复验确认生效）", "✓ No affected branch detected (reboot pending: restart and re-verify to confirm the fix took effect)");
            Add("msg.rebootPending", "⚠ 待重启：补丁生效需要重启（w3wp 仍可能加载旧运行时）", "⚠ Reboot pending: a restart is required for the fix to take effect (w3wp may still hold the old runtime)");

            // ---------- KB 安装状态交叉核对（辅助信号） ----------
            Add("kb.state.installed", "已安装", "Installed");
            Add("kb.state.notFound", "未在已安装列表中找到", "Not found in the installed-updates list");
            Add("kb.state.checkFailed", "核对失败（WUA 不可用）", "Check failed (WUA unavailable)");
            Add("kb.state.notChecked", "未核对", "Not checked");
            Add("kb.installedOn", "（安装于 {0}）", " (installed on {0})");
            Add("ui.col.kb", "KB 核对", "KB Check");
            Add("report.kbCheck", "      KB 核对: ", "      KB check: ");
            Add("report.kbCheck2", "KB 核对: ", "KB check: ");
            Add("kb.note.installedButVulnerable", "KB 显示已安装但文件版本未达基线：最常见原因是安装后未重启（更新文件待重启换入，w3wp 仍用旧运行时）——请重启后复验；重启后仍低于基线，才考虑装错包/部分安装/被回退等异常：用【复验报告】的逐文件版本定位未换入的文件，卸载 KB 重装或修复对应 .NET 功能后重启复验。", "The KB shows as installed but the file version is below the baseline: most likely the server has not been restarted since installation (update files are swapped in on reboot and w3wp still runs the old runtime) - restart and re-verify; only if it is still below after a restart should you suspect a wrong package, a partial install, or a rollback: locate the stale file via the per-file versions in the Verification Report, then uninstall and reinstall the KB or repair the .NET feature, and restart and re-verify.");
            Add("patch.note.kbInstalledPending", "⚠ KB 已安装但文件版本未达基线：多为未重启（文件待重启换入），请重启后复验，勿重复安装。", "⚠ KB already installed but file versions are below the baseline: most likely no reboot yet (files swap in on reboot) - restart and re-verify instead of reinstalling.");
            Add("patch.note.kbInstalledStillLow", "⚠ KB 已安装且无待重启标志，但文件版本仍未达基线：疑似部分更新/文件未换入。请查看【复验报告】页的逐文件版本（mscorwks / System.Web，x64 / x86 各路径）定位未换入的文件；处置：卸载该 KB 后重新安装，或修复对应 .NET 功能（NetFx3 先禁用再启用），重启后复验。", "⚠ KB installed and no reboot-pending flag, yet file versions stay below the baseline: likely a partial update / files not swapped in. Check the per-file versions on the Verification Report page (mscorwks / System.Web, each x64 / x86 path) to locate the stale file; remediation: uninstall and reinstall the KB, or repair the corresponding .NET feature (disable then re-enable NetFx3), then restart and re-verify.");
            Add("msg.kbInstalledAsk", "检测到目标更新 KB{0} 已安装，但文件版本未达基线——最常见原因是安装后未重启（更新文件待重启换入，w3wp 仍用旧运行时）。\r\n建议：重启服务器后用【重新检测】复验，而非重复安装。\r\n若已重启仍低：属部分更新/文件未换入，请查【复验报告】逐文件版本，建议卸载 KB 重装或修复 .NET 功能。\r\n\r\n仍要继续尝试安装吗？", "The target update KB{0} is already installed but file versions are below the baseline - most likely the server has not been restarted since installation (files are swapped in on reboot and w3wp still runs the old runtime).\r\nRecommended: restart the server, then verify with Rescan, instead of reinstalling.\r\nIf already restarted and still below: this is a partial update / files not swapped in - check the per-file versions on the Verification Report; uninstalling and reinstalling the KB or repairing the .NET feature is recommended.\r\n\r\nTry installing anyway?");
            Add("msg.kbInstalledSkip", "已跳过安装：KB 已安装，请重启服务器后用【重新检测】复验。", "Install skipped: the KB is already installed. Restart the server and verify with Rescan.");
            Add("msg.rebootPendingInstallWarn", "存在待重启标志：未重启状态下继续安装其它更新可能返回 0x80070652（有安装挂起），建议先重启。", "Reboot-pending flags exist: installing more updates before restarting may return 0x80070652 (another install is pending); restart first if possible.");
            Add("report.conclusion.installedPendingReboot", "  ⚠ 部分受影响分支的补丁已安装但未重启生效（文件待重启换入）：请重启服务器后复验，勿重复安装。", "  ⚠ Some affected branches already have the patch installed but the server has not been restarted (files pending swap-in): restart and re-verify instead of reinstalling.");
            Add("wua.svc.stopped", "Windows Update 服务（wuauserv）未运行——请启动服务后重试，或改用离线导入。", "The Windows Update service (wuauserv) is not running - start it and retry, or switch to offline import.");
            Add("wua.svc.other", "Windows Update 服务（wuauserv）状态异常，请检查服务或改用离线导入。", "The Windows Update service (wuauserv) is in an unusual state; check the service or switch to offline import.");
            Add("kb.note.safeButNotFound", "文件版本已达基线但 WUA 已安装列表未找到该 KB：可能已被后续累积更新替代（属正常情形），判定以文件版本为准。", "The file version meets the baseline but the KB is absent from the installed-updates list: it may have been superseded by a later cumulative update (normal). The file version remains the basis for judgment.");
            Add("kb.note.checkFailed", "无法核对 KB 安装状态（WUA 不可用），判定以文件版本为准。", "Could not verify the KB installation status (WUA unavailable); the file version remains the basis for judgment.");
            Add("kb.note.checkTimeout", "KB 核对超时（Windows Update / WMI 组件无响应，已跳过该核对）；判定以文件版本为准。", "KB check timed out (Windows Update / WMI component unresponsive; the check was skipped); the file version remains the basis for judgment.");

            // ---------- ASP.NET 配置姿态（利用前提参考） ----------
            Add("report.aspnetConfig", "  ASP.NET 配置姿态（利用前提参考）:", "  ASP.NET configuration posture (exploitation-prerequisite reference):");
            Add("report.fileVersion2", "      交叉核对路径: ", "      Secondary path: ");
            Add("config.unreadable", "无法读取机器级 web.config 与 applicationHost.config，配置姿态未知（可能需要管理员权限）。", "Could not read the machine-level web.config or applicationHost.config; configuration posture unknown (administrator rights may be required).");
            Add("config.legacy.disabled", "旧式路径处理已显式关闭（UseLegacyPathHandling=false，临时缓解生效）", "Legacy path handling is explicitly disabled (UseLegacyPathHandling=false; temporary mitigation in effect)");
            Add("config.legacy.enabled", "旧式路径处理被显式开启（UseLegacyPathHandling=true，利用链前提之一仍在）", "Legacy path handling is explicitly enabled (UseLegacyPathHandling=true; an exploitation prerequisite remains)");
            Add("config.legacy.notSet", "旧式路径处理未显式设置（按框架默认；默认配置即可被利用）", "Legacy path handling is not explicitly set (framework default applies; the default configuration is exploitable)");
            Add("config.cookieless.enabled", "⚠ cookieless 会话已启用（利用链一环，建议显式关闭）", "⚠ Cookieless sessions are enabled (part of the exploitation chain; explicitly disable them)");
            Add("config.cookieless.disabled", "cookieless 会话未启用（默认）", "Cookieless sessions are not enabled (default)");
            Add("config.pools", "应用池：共 {0} 个，其中 {1} 个为 No Managed Code（不加载 CLR，不参与 ASP.NET 编译管线）", "Application pools: {0} total, of which {1} are No Managed Code (no CLR loaded; not part of the ASP.NET compilation pipeline)");
            Add("config.appHostNoAccess", "applicationHost.config 不可读（需要管理员权限），应用池姿态未核对。", "applicationHost.config is not readable (administrator rights required); application pool posture not checked.");
            Add("config.scopeNote", "口径说明：仅反映机器级配置；站点级 targetFramework / web.config 开关可能不同，本检查不改变风险判定。", "Scope note: only machine-level configuration is reflected; site-level targetFramework / web.config settings may differ, and this check does not change the risk verdict.");
            // CVE-2026-105519 利用前提姿态行（只报存在性；密钥值永不输出）
            Add("config.105519.handlersFound", "  [105519 前提] 静态扩展名映射到托管处理器：{0}——路径与查询解同步的落点（ASP.NET 管道介入静态请求）", "  [105519 precondition] static extensions mapped to managed handlers: {0} - the landing point of the path/query desync (ASP.NET pipeline handles static requests)");
            Add("config.105519.handlersNone", "  [105519 前提] 未发现静态扩展名映射到托管处理器（未见典型落点；\"未发现\"不等于不受影响）", "  [105519 precondition] no static extension mapped to a managed handler found (no typical landing point seen; absence does not mean unaffected)");
            Add("config.105519.machineKeyFound", "  [105519 前提] 检出静态 machineKey（{0}）——web.config 泄露后可伪造 ViewState 并维持访问；打补丁不能收回已泄露的密钥，怀疑被利用时须轮换（值未读取，仅报位置）", "  [105519 precondition] static machineKey detected ({0}) - after web.config disclosure it enables ViewState forgery and access persistence; patching cannot retract leaked keys, rotate them if compromise is suspected (value not read; location only)");
            Add("config.105519.machineKeyNone", "  [105519 前提] 未发现静态 machineKey（AutoGenerate 或未配置；ViewState 伪造链受限）", "  [105519 precondition] no static machineKey found (AutoGenerate or unset; the ViewState forgery chain is limited)");
            Add("config.105519.compat", "  [105519 前提] compatibilityMode={0}——旧算法兼容模式，ViewState 链的前置条件之一", "  [105519 precondition] compatibilityMode={0} - legacy crypto compatibility mode, a prerequisite of the ViewState chain");
            Add("config.105519.forms", "  [105519 前提] 检出 Forms 身份验证——访问限制绕过的典型目标形态", "  [105519 precondition] Forms authentication detected - the typical target shape of the access-restriction bypass");
            Add("config.105519.scope", "  注：以上为 CVE-2026-105519（路径与查询解同步）的利用前提参考，仅覆盖机器级与可读站点配置；\"未发现\"不等于不受影响，修复仍以带外更新为准。", "  Note: the items above are CVE-2026-105519 (path/query desynchronization) exploit-precondition references, covering machine-level and readable site configuration only; absence does not mean unaffected - the out-of-band update remains the fix.");
            // nemesiis-waf 缓解层状态（只读检测；详见内嵌缓解指南附录的部署/回滚说明）
            Add("report.section.waf", "【缓解层（nemesiis-waf）】", "[Mitigation layer (nemesiis-waf)]");
            Add("waf.notInstalled", "未部署 nemesiis-waf 缓解层（可选：原生 IIS 全局模块，在 HTTP.sys 层按原始字节拦截 NemesIIS 利用请求；部署/回滚见缓解指南附录）", "nemesiis-waf mitigation layer not deployed (optional: native IIS global module blocking NemesIIS exploit requests at the HTTP.sys layer on raw bytes; see the mitigation guide appendix for deployment/rollback)");
            Add("waf.bypassed", "nemesiis-waf 已部署但处于紧急旁路（ini enabled=0，5 秒内热生效；确认风险解除后改回 enabled=1）", "nemesiis-waf is deployed but in emergency bypass (ini enabled=0, hot-reloaded within 5s; set it back to enabled=1 once the risk is resolved)");
            Add("waf.installedEnabled", "nemesiis-waf 已部署并启用（模式={0}，全局模块注册={1}）", "nemesiis-waf is deployed and enabled (mode={0}, global module registered={1})");
            Add("waf.modeUnknown", "未知", "unknown");
            Add("waf.regUnknown", "未知（applicationHost.config 不可读，无法核实注册状态；需管理员权限）", "unknown (applicationHost.config unreadable - registration cannot be verified; admin rights needed)");
            Add("waf.notRegistered", "⚠ 已部署但全局模块未注册：模块不会加载进 w3wp，当前等于无防护。处置：以管理员身份重跑部署包内 scripts\\install-iis-module.bat（2026-12-22 起导出的包已修复老 cmd.exe 的行尾兼容问题），完成后复扫应显示\"注册=是\"。", "⚠ deployed but the global module is NOT registered: it is never loaded into w3wp - effectively unprotected. Remedy: re-run scripts\\install-iis-module.bat from the deployment package as administrator (packages exported since 2026-12-22 fix the legacy cmd.exe line-ending issue), then re-scan - it should show \"registered=yes\".");
            Add("waf.audit", "WAF 审计日志：累计拦截 BLOCK {0} 次 / 观察 DETECT {1} 次；最近一次拦截：{2}（JSONL 明细见 %ProgramData%\\nemesiis-waf\\audit.jsonl）", "WAF audit log: {0} BLOCK(s) / {1} DETECT(s) in total; last block: {2} (JSONL details in %ProgramData%\\nemesiis-waf\\audit.jsonl)");
            Add("waf.auditNoBlock", "WAF 审计日志：无拦截记录（观察 DETECT {0} 次）", "WAF audit log: no blocked requests (DETECT observed {0} time(s))");
            Add("waf.recommend", "本机 OS 已无官方补丁：建议部署 nemesiis-waf 缓解层作为 server 级临时缓解（与 web.config 缓解开关互补；部署/回滚/紧急旁路见缓解指南附录）", "This OS has no official patch left: deploying the nemesiis-waf mitigation layer is recommended as a server-level temporary mitigation (complements the web.config mitigation switches; see the mitigation guide appendix for deployment/rollback/emergency bypass)");
            // WAF 部署包导出（半自动线路：只校验+解包，安装由操作员提权执行）
            Add("msg.wafExportAsk", "是否导出 nemesiis-waf 缓解层部署包？\r\n\r\n导出到桌面（逐文件 SHA256 校验，来源固定于上游 v1.0.0），随后由您在管理员命令提示符中运行 scripts\\install-iis-module.bat 完成安装（本工具不会自动执行任何解包产物）。", "Export the nemesiis-waf mitigation-layer deployment package?\r\n\r\nIt will be extracted to the Desktop (per-file SHA256 verification, pinned to upstream v1.0.0); installation is then performed by you from an elevated command prompt via scripts\\install-iis-module.bat (this tool never executes extracted artifacts automatically).");
            Add("dlg.wafExport", "导出 WAF 部署包", "Export WAF deployment package");
            Add("msg.wafExported", "WAF 部署包已导出并通过 SHA256 校验: {0}（部署步骤见包内 部署说明.txt 与缓解指南附录）", "WAF deployment package exported and SHA256-verified: {0} (see the README-en.txt in the package and the mitigation guide appendix for the steps)");
            Add("msg.wafExportFail", "WAF 部署包导出失败: ", "WAF deployment package export failed: ");
            Add("msg.wafInstalledSkipExport", "nemesiis-waf 缓解层已部署，无需重复导出部署包（安装/启用状态见复验报告【缓解层】节）。", "nemesiis-waf mitigation layer is already deployed - no need to export the package again (install/enable status: see the [Mitigation layer] section of the re-verification report).");
            Add("msg.wafInstalledBypassed", "nemesiis-waf 缓解层已部署但处于紧急旁路（ini enabled=0）：确认风险解除后把 enabled 改回 1 即可生效（5 秒热载），无需重新部署。", "nemesiis-waf mitigation layer is deployed but in emergency bypass (ini enabled=0): once the risk is resolved, set enabled back to 1 (hot-reloaded within 5s) - no redeployment needed.");
            Add("waf.export.noTarget", "导出目标目录为空。", "The export target directory is empty.");
            Add("waf.export.badEntry", "清单条目非法（疑似路径穿越）: {0}", "Invalid manifest entry (suspected path traversal): {0}");
            Add("waf.export.missing", "内嵌资源缺失: {0}", "Embedded resource missing: {0}");
            Add("waf.export.sizeMismatch", "大小不符（{1} 字节，应为 {2} 字节）: {0}", "Size mismatch ({1} bytes, expected {2}): {0}");
            Add("waf.export.hashMismatch", "SHA256 不符（实际 {1}）: {0}——包完整性校验失败，已拒绝导出", "SHA256 mismatch (actual {1}): {0} - package integrity check failed, export rejected");
            Add("waf.export.exists", "目标目录已存在（不覆盖已有内容）: {0}", "The target directory already exists (refusing to overwrite): {0}");
            Add("waf.export.writeFail", "写入失败: ", "Write failed: ");
            Add("waf.readme", "nemesiis-waf {0} 部署步骤（来源 {1}@{2}，MIT）\r\n\r\n1. 以管理员身份打开命令提示符\r\n2. cd /d \"{3}\"\r\n3. scripts\\install-iis-module.bat            （推荐 strict 模式；中文弯引号文件名的下载站用 observe_quotes）\r\n4. 验证: bin\\nemesiis_waf_verify.exe --host 127.0.0.1 --port 80 --domain <站点绑定>\r\n5. 回到本工具点\"重新检测\"，【缓解层】一节应显示\"已部署并启用\"\r\n\r\n紧急旁路（零停机）: 把 C:\\Program Files\\nemesiis-waf\\nemesiis_waf.ini 的 enabled=1 改为 enabled=0（5 秒热生效）\r\n卸载回滚: scripts\\uninstall-iis-module.bat --recycle / --purge / --restore <快照名>\r\n审计日志: C:\\ProgramData\\nemesiis-waf\\audit.jsonl\r\n\r\n注意: WAF 是缓解不是补丁——能装官方补丁的机器永远以补丁为准。", "nemesiis-waf {0} deployment steps (source {1}@{2}, MIT)\r\n\r\n1. Open an elevated command prompt\r\n2. cd /d \"{3}\"\r\n3. scripts\\install-iis-module.bat            (strict mode recommended; use observe_quotes for download sites with CJK curly quotes in filenames)\r\n4. Verify: bin\\nemesiis_waf_verify.exe --host 127.0.0.1 --port 80 --domain <site-binding>\r\n5. Back in this tool click \"Re-scan\" - the [Mitigation layer] section should show deployed+enabled\r\n\r\nEmergency bypass (zero downtime): set enabled=0 in C:\\Program Files\\nemesiis-waf\\nemesiis_waf.ini (hot-reloaded within 5s)\r\nUninstall/rollback: scripts\\uninstall-iis-module.bat --recycle / --purge / --restore <snapshot>\r\nAudit log: C:\\ProgramData\\nemesiis-waf\\audit.jsonl\r\n\r\nNote: the WAF is a mitigation, not a patch - where the official patch can be installed, the patch always wins.");

            // ---------- 同月相关漏洞提示 ----------
            Add("report.section.related", "【关联风险提示（同月 IIS/ASP.NET 漏洞）】", "[Related Advisories (same-month IIS/ASP.NET vulnerabilities)]");
            Add("report.related.bothNeeded", "  说明：2026-12-08 的 .NET Framework 更新与 2026-12-10 的 IIS 带外更新相互独立，两者都安装并重启才算全面防护。KB 编号请以微软官方页面（MSRC / 更新目录）为准。", "Note: the 2026-12-08 .NET Framework update and the 2026-12-10 IIS out-of-band update are independent; both must be installed (and the system restarted) for full protection. Verify KB numbers against Microsoft official pages (MSRC / Update Catalog).");
            Add("msg.relatedHint", "⚠ 检测到 IIS：同月另有独立 IIS 漏洞 CVE-2026-105519（已在野利用），仅装 .NET 更新不够，详见复验报告。", "⚠ IIS detected: a separate same-month IIS flaw CVE-2026-105519 (exploited in the wild) also needs attention - the .NET update alone is not enough. See the verification report.");
            Add("adv.105519.title", "IIS 访问限制绕过 RCE（2026-12-10 带外更新，已发现在野利用，CVSS 8.1）", "IIS access-restriction bypass RCE (2026-12-10 out-of-band update, exploited in the wild, CVSS 8.1)");
            Add("adv.105519.note", "独立于 CVE-2026-142748 的 IIS 漏洞：仅装 .NET 更新不能修复它，微软官方明确两者需分别安装。注意：KB5143579 对 Win11 24H2 仅适用企业版/教育版；Server 2025 Hotpatch 为 KB5143588、Windows 11 Hotpatch 为 KB5143587（仅限满足 Hotpatch 条件的设备）。", "An IIS flaw independent of CVE-2026-142748: installing only the .NET update does NOT fix it; Microsoft states both updates must be installed separately. Note: KB5143579 applies to Windows 11 24H2 Enterprise/Education editions only; Server 2025 Hotpatch is KB5143588; Windows 11 Hotpatch is KB5143587 (eligible devices only).");
            Add("adv.105519.noKb", "该操作系统无公开的带外补丁（已停止支持或画像未知），请升级 OS 或采取缓解措施。", "No public out-of-band update exists for this OS (out of support or unknown profile); upgrade the OS or apply mitigations.");
            Add("adv.145705.title", "IIS2Bleed：HTTP.sys 信息泄露（随 2026 年 12 月 Windows 更新修复）", "IIS2Bleed: HTTP.sys information disclosure (fixed in the December 2026 Windows update)");
            Add("adv.145705.note", "属 Windows 月度累积更新范畴，无独立 .NET KB；保持系统更新到最新即可覆盖。", "Covered by the monthly Windows cumulative update; there is no separate .NET KB. Keeping the system updated is sufficient.");
            Add("adv.145705.belowBaseline", "本机 build {0}.{1} 低于修复基线 {2}（2026 年 12 月月更修复；12-10 带外累积包已含月更，装其一即可）：请安装最新累积更新并重启。", "This machine's build {0}.{1} is below the fixed baseline {2} (fixed in the December 2026 monthly update; the 12-10 out-of-band cumulative includes it, so either one suffices): install the latest cumulative update and reboot.");
            Add("adv.145705.covered", "本机 build {0}.{1} 已达修复基线 {2}：已安装更新覆盖本漏洞。", "This machine's build {0}.{1} meets the fixed baseline {2}: installed updates cover this vulnerability.");
            Add("adv.145705.notAffected", "本 OS 画像不在官方受影响清单内（该漏洞载体为 HTTP.sys 的 HTTP/2/HTTP/3 范围请求处理；更早版本无此形态）。", "This OS profile is not on the official affected list (the vulnerability lives in HTTP.sys HTTP/2/HTTP/3 multipart range handling; earlier versions lack that shape).");
            Add("adv.145705.h2Mitigation", "检测到 HTTP/2 或 HTTP/3 当前启用（Http\\Parameters）：无法立即打补丁时，可将 EnableHttp2Tls / EnableHttp2Cleartext / EnableHttp3 置 0 并重启作为过渡缓解，或以 WAF 拦截异常范围请求；缓解不能替代补丁。", "HTTP/2 or HTTP/3 is currently enabled (Http\\Parameters): if patching cannot happen immediately, set EnableHttp2Tls / EnableHttp2Cleartext / EnableHttp3 to 0 and reboot as a transitional mitigation, or block anomalous range requests at a WAF; mitigations do not replace the patch.");
            // 105519 带外补丁"不适用"分诊（现场反馈驱动：两台 Server 均提示不适用）
            Add("adv.oob.diagInstalled", "KB{0} 已核实安装：\"不适用\"提示源于重复安装或已被取代——无需再装，重启生效后复验即可。", "KB{0} is verified installed: the \"not applicable\" message comes from a duplicate or superseded install - no need to reinstall; reboot and re-verify.");
            Add("adv.oob.diagCovered", "本机 build {0}.{1} 已达 KB{2} 修复基线 {3}：后续累积更新已包含本修复，无需安装该包（\"不适用\"属预期行为）。", "This machine's build {0}.{1} meets KB{2}'s fixed baseline {3}: a later cumulative update already includes this fix, so the package is unnecessary (\"not applicable\" is expected).");
            Add("adv.oob.diagNeeded", "本机 build {0}.{1} 低于 KB{2} 修复基线 {3}——确需安装本补丁，\"不适用\"属异常，请按以下顺序排查前置条件：", "This machine's build {0}.{1} is below KB{2}'s fixed baseline {3} - this patch is genuinely required and \"not applicable\" is abnormal; check the prerequisites in order:");
            Add("adv.oob.diagLanguage", "  ① 包语言不匹配：.msu 累积包按语言分发，运行 dism /online /get-intl 核对系统语言，从更新目录重新下载与系统显示语言一致的包；", "  (1) Package language mismatch: .msu cumulatives are per-language; run dism /online /get-intl, then download the package matching the system display language from the Update Catalog;");
            Add("adv.oob.diagSsu", "  ② 服务堆栈（SSU）过旧：先安装该系统分支的最新 SSU，再装本包（Server 2016 已知 SSU：KB5134638；其它分支在更新目录检索 \"SSU\" + 构建号）；", "  (2) Outdated servicing stack (SSU): install the latest SSU for this OS branch first, then this package (known SSU for Server 2016: KB5134638; for other branches search the Update Catalog for \"SSU\" + the build number);");
            Add("adv.oob.diagDism", "  ③ 用 dism /online /add-package /packagepath:\"<路径>\" 安装以获取确切原因：失败时写 CBS 日志，能定位是前置缺失、语言还是架构问题。", "  (3) Install via dism /online /add-package /packagepath:\"<path>\" to get the exact cause: failures write CBS logs that pinpoint missing prerequisites, language, or architecture.");
            Add("adv.oob.diagStore", "  ④ 服务栈状态异常（现场高频，两台独立机器同码验证）：wusa 报 0x8007000D（数据无效）或 dism 报 0x80070032（不支持该请求）即属此类——组件存储损坏、注册表版本漂移、或服务事务卡死均可导致（自查三项：dism /online /get-intl 的\"映像版本\"对比系统 build【一致也不排除存储损坏】；是否存在 C:\\Windows\\WinSxS\\pending.xml【存在且无安装在途=事务卡死】；certutil -hashfile 核对包 SHA1 排除摆渡损坏）。处置：dism /online /cleanup-image /restorehealth 与 sfc /scannow，重启后按 ①② 重试；细节看 C:\\Windows\\Logs\\CBS\\CBS.log。", "  (4) Servicing-stack state anomaly (common in the field, verified on two independent machines with identical codes): wusa 0x8007000D (invalid data) or dism 0x80070032 (request not supported) both belong here - a corrupt component store, a registry/store version drift, or a stuck servicing transaction can each cause it (three self-checks: compare the \"image version\" from dism /online /get-intl with the system build [a match does NOT rule out store corruption]; check whether C:\\Windows\\WinSxS\\pending.xml exists [present with no installation in progress = stuck transaction]; verify the package SHA1 with certutil -hashfile to rule out transfer corruption). Remedy: dism /online /cleanup-image /restorehealth and sfc /scannow, reboot, then retry per (1)(2); see C:\\Windows\\Logs\\CBS\\CBS.log for details.");
            Add("adv.118158.title", "同批 Exchange Server RCE（Exchange 服务器需一并排查）", "Same-batch Exchange Server RCE (check Exchange servers as well)");
            Add("adv.118158.note", "与 CVE-2026-142748 同批发布的 Exchange 远程代码执行漏洞；Exchange 依靠 OS 层 .NET 更新修复，建议安排在同一维护窗口。", "An Exchange RCE released in the same batch as CVE-2026-142748; Exchange is fixed by OS-level .NET updates. Schedule it in the same maintenance window.");

            // ---------- 停服口径差异提示（经官方矩阵核对） ----------
            Add("patch.note.win11_23h2", "口径说明（已核实）：官方通告将 Windows 11 23H2 列入受影响范围（3.5 修复基线 2.0.50727.9192、4.8.1 基线 4.8.9366.0，本工具已按此判定），但微软 2026-12-08 更新矩阵与 KB5137282 的官方适用列表（仅 24H2/25H2/Server 2025）均不含 23H2——23H2 已于 2026 年 11 月结束支持，其 .NET 更新线止于 2026 年 10 月（KB5127692），12 月无补丁可装。部分第三方提及的 KB5137286 经核实并非本更新的编号（其支持页未指向 12 月更新）。处置：升级到受支持版本，或隔离/收敛暴露面；WAF 等仅为临时缓解。", "Note (verified): the official advisory lists Windows 11 23H2 among affected platforms (3.5 fixed baseline 2.0.50727.9192, 4.8.1 baseline 4.8.9366.0 - this tool already applies them), but neither Microsoft's 2026-12-08 update matrix nor the official applicability list of KB5137282 (24H2/25H2/Server 2025 only) includes 23H2. Windows 11 23H2 reached end of support in November 2026; its .NET update line ended in October 2026 (KB5127692) and no December patch exists. The KB5137286 mentioned by some third parties has been verified as not this update's number (its support page does not point to a December update). Remediation: upgrade to a supported version, or isolate/reduce exposure; WAF and similar measures are temporary mitigations only.");
            Add("patch.note.legacyScope", "口径说明：微软本次受影响产品清单未包含 Server 2012/2012 R2 等更旧的 Windows，但第三方研究（Searchlight、Expel 等）已确认这些版本可复现该漏洞。它们已停止支持、无补丁可用：请从公网摘除或升级操作系统，WAF/IPS 只能作为临时缓解。", "Note: Microsoft's affected-product list for this update does not include older Windows versions such as Server 2012/2012 R2, but third-party research (Searchlight, Expel, etc.) has confirmed the flaw is reproducible on them. They are out of support with no update available: remove them from public exposure or upgrade the OS; WAF/IPS is only a temporary mitigation.");
        }
    }
}
