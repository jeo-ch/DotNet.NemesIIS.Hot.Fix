using System;
using System.Collections.Generic;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>漏洞风险判定结果。</summary>
    public enum RiskLevel
    {
        /// <summary>未检测到该 .NET 分支，不适用。</summary>
        NotInstalled,
        /// <summary>版本达到或超过修复基线，安全。</summary>
        Safe,
        /// <summary>版本低于修复基线，受漏洞影响。</summary>
        Vulnerable,
        /// <summary>无法可靠判定（版本读取失败或格式异常）。</summary>
        Unknown
    }

    /// <summary>.NET Framework 主分支。3.5 与 4.x 是两条独立的可共存产品线。</summary>
    public enum FrameworkBranch
    {
        Net35,
        Net462,
        Net47,
        Net471,
        Net472,
        Net48,
        Net481,
        /// <summary>
        /// 非 .NET 分支的伪条目：CVE-2026-105519 IIS 带外更新（已在野利用）。
        /// 只用于修复方案列表（FixPlanBuilder 生成、修复入口安装），
        /// FrameworkDetector 永远不会产出它；基线/KB 来自 RelatedAdvisories 的带外映射。
        /// </summary>
        IisOutOfBand
    }

    /// <summary>操作系统画像，用于匹配 3.5/4.8.1 的不同阈值与 KB。</summary>
    public enum OsProfile
    {
        Unknown,
        Win10_1607_Server2016,
        Win10_1809_Server2019,
        Win10_21H2,
        Win10_22H2,
        Win11_21H2,
        Win11_22H2,
        Win11_23H2,
        Win11_24H2_25H2_Server2025,
        Win11_26H1,
        Win11_26H2,
        Server2022,
        /// <summary>已停止支持的旧版 Windows（Server 2008/2012 系列、Win10 1507~1803 等），官方不再提供本次更新。</summary>
        LegacyUnsupported
    }

    /// <summary>OS 画像分析结果，含不确定性标志。不确定性用于触发保守阈值与人工核对提示。</summary>
    public sealed class OsProfileAnalysis
    {
        public OsProfile Profile { get; set; }
        public string Reason { get; set; }
        /// <summary>true 表示缺少 DisplayVersion 等关键信息、只能按构建号推测，需人工核对。</summary>
        public bool Uncertain { get; set; }
    }

    /// <summary>补丁包类型。</summary>
    public enum PackageKind
    {
        Ms,      // .msu 独立更新
        Runtime  // NDPxx x64/allos 运行时安装程序 .exe
    }

    /// <summary>操作系统识别结果。</summary>
    public sealed class OsInfo
    {
        public string ProductName { get; set; }
        public string DisplayVersion { get; set; }
        public int CurrentBuild { get; set; }
        public int Ubr { get; set; }
        public bool Is64Bit { get; set; }
        public OsProfile Profile { get; set; }
        public string ProfileReason { get; set; }
        /// <summary>画像是否不确定（缺 DisplayVersion 等），为真时应按保守阈值并提示人工核对。</summary>
        public bool IsProfileUncertain { get; set; }

        /// <summary>
        /// 与检测画像一致的展示名称。
        /// 关键：Windows 11 注册表 ProductName 至今仍写 "Windows 10 Pro"（微软历史遗留），
        /// 直接用它展示会与 Profile=Win11_* 自相矛盾。此处以 Profile 为准输出正确的产品代数，
        /// 仅从 ProductName 抽取版本类型后缀（Pro / Home / Enterprise …）。
        /// </summary>
        public string DisplayName
        {
            get
            {
                string p = (ProductName ?? string.Empty).Trim();
                // 服务器与旧版/未知系统：注册表 ProductName 本身准确，原样展示，
                // 避免把 "Windows Server 2022 Standard" 错拼成 "Windows 11 …"。
                if (p.IndexOf("server", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    Profile == OsProfile.LegacyUnsupported || Profile == OsProfile.Unknown)
                    return p;

                string family = OsDetector.DisplayFamily(Profile);
                string edition = EditionOf(p);
                return string.IsNullOrEmpty(edition) ? family : family + " " + edition;
            }
        }

        /// <summary>从注册表 ProductName 抽取版本类型后缀（Pro / Home China / Enterprise …）。</summary>
        private static string EditionOf(string productName)
        {
            string p = (productName ?? string.Empty).Trim();
            if (p.Length == 0) return string.Empty;
            int i = p.IndexOf("Windows ", StringComparison.OrdinalIgnoreCase);
            if (i < 0) return string.Empty;
            string tail = p.Substring(i + "Windows ".Length).Trim();
            // 跳过代数段：如 "10 Pro" / "11 Home China" → 取 "Pro" / "Home China"。
            int sp = tail.IndexOf(' ');
            if (sp < 0) return string.Empty;
            return tail.Substring(sp + 1).Trim();
        }

        public override string ToString()
        {
            // 体系结构随 OS 行展示：选 x64/x86/arm64 补丁包时不再靠猜。
            return string.Format("{0} ({1}) build {2}.{3} [{4}] {5}",
                DisplayName, DisplayVersion, CurrentBuild, Ubr, Profile,
                Is64Bit ? "x64" : "x86");
        }
    }

    /// <summary>单个 .NET Framework 分支的检测结果（证据 + 判定）。</summary>
    public sealed class FrameworkInfo
    {
        public FrameworkBranch Branch { get; set; }
        public string DisplayName { get; set; }
        /// <summary>注册表 Release DWORD（4.x）；3.5 为 0。</summary>
        public int Release { get; set; }
        /// <summary>注册表 Version 字符串（仅作展示，不作为判定依据）。</summary>
        public string RegistryVersion { get; set; }
        /// <summary>System.Web.dll 或 mscorwks.dll 的文件版本（判定依据）。</summary>
        public string FileVersion { get; set; }
        /// <summary>用于取文件版本的实际路径。</summary>
        public string FilePath { get; set; }
        /// <summary>该文件版本是否读取成功。</summary>
        public bool FileVersionReadOk { get; set; }
        /// <summary>最后一次写文件的 UTC 时间（辅助佐证）。</summary>
        public DateTime? FileLastWriteUtc { get; set; }

        /// <summary>
        /// 交叉核对路径及其文件版本。4.x 为另一体系结构管线（Framework64 ↔ Framework）；
        /// 3.5 为同目录下的 System.Web.dll（与 mscorwks.dll 同为判定对象，取低者为准）。
        /// 不存在或读取失败时保持 null，不影响主判定。
        /// </summary>
        public string SecondaryFilePath { get; set; }
        public string SecondaryFileVersion { get; set; }
        public bool SecondaryFileReadOk { get; set; }
        /// <summary>
        /// true = 交叉路径仅作警示项不参与判定（3.5：主判 System.Web.dll，mscorwks 滞后只提示服务状态不一致）；
        /// false = 交叉路径参与取低判定（4.x：两条管线的 System.Web.dll 都是漏洞组件）。
        /// </summary>
        public bool SecondaryIsCrossCheckOnly { get; set; }

        /// <summary>该分支对应的微软 KB（补丁矩阵给出；已停服 OS 为 null）。</summary>
        public string KbNumber { get; set; }
        /// <summary>KB 安装状态核对结果（辅助信号，判定仍以文件版本为准）。</summary>
        public KbInstallState KbState { get; set; }
        /// <summary>KB 安装时间（UTC，核对到且能取到时提供）。</summary>
        public DateTime? KbInstalledDateUtc { get; set; }
        /// <summary>KB 核对异常/提示的本地化备注（一致且无异常时为 null）。</summary>
        public string KbNote { get; set; }

        public RiskLevel Risk { get; set; }
        /// <summary>本分支在该 OS 上应达到的修复基线版本。</summary>
        public string RequiredVersion { get; set; }
        public string RiskReason { get; set; }

        /// <summary>用于判定的文件版本：主路径与交叉核对路径中较低的可读版本（保守取低）。</summary>
        public string VerdictFileVersion
        {
            get
            {
                if (!FileVersionReadOk) return SecondaryFileReadOk ? SecondaryFileVersion : null;
                if (SecondaryIsCrossCheckOnly) return FileVersion;
                if (!SecondaryFileReadOk) return FileVersion;
                try
                {
                    return VersionUtil.Compare(SecondaryFileVersion, FileVersion) < 0
                        ? SecondaryFileVersion : FileVersion;
                }
                catch (ArgumentException)
                {
                    // 版本格式异常时退回主路径版本，由判定逻辑统一报错。
                    return FileVersion;
                }
            }
        }

        public override string ToString()
        {
            return string.Format("{0}: file={1} required={2} => {3}",
                DisplayName, FileVersion, RequiredVersion, Risk);
        }
    }

    /// <summary>KB 安装状态核对结果（WUA 本机已安装更新查询，仅作辅助信号）。</summary>
    public enum KbInstallState
    {
        /// <summary>未核对（无核对器或该分支无对应 KB）。</summary>
        NotChecked,
        /// <summary>WUA 已安装列表中找到该 KB。</summary>
        Installed,
        /// <summary>未找到该 KB（可能已被后续累积更新替代，属正常情形之一）。</summary>
        NotFound,
        /// <summary>核对失败（WUA 不可用等），不作任何推断。</summary>
        CheckFailed
    }

    /// <summary>旧式路径处理开关姿态（CVE-2026-142748 利用链前提之一）。</summary>
    public enum LegacyPathHandlingState
    {
        /// <summary>无法判定（配置未读取）。</summary>
        Unknown,
        /// <summary>未显式设置，按框架默认。</summary>
        NotSet,
        /// <summary>被显式开启（UseLegacyPathHandling=true）。</summary>
        Enabled,
        /// <summary>被显式关闭（UseLegacyPathHandling=false，临时缓解措施生效）。</summary>
        Disabled
    }

    /// <summary>cookieless 会话姿态（利用链 Gadget B 前提）。</summary>
    public enum CookielessState
    {
        /// <summary>无法判定。</summary>
        Unknown,
        /// <summary>未启用（默认 cookieless="false" 或未设置）。</summary>
        Disabled,
        /// <summary>已启用（true / UseDeviceProfile / AutoPostBack）。</summary>
        Enabled
    }

    /// <summary>
    /// ASP.NET 利用前提的配置姿态（只读检查机器级 web.config）。
    /// 仅作 posture 参考，不改变风险判定：默认配置即可被利用，
    /// "没看到开关"不等于安全，站点级配置也可能与机器级不同。
    /// </summary>
    public sealed class AspNetConfigInfo
    {
        /// <summary>是否成功读取并解析了机器级 web.config。</summary>
        public bool Checked { get; set; }
        /// <summary>是否成功读取了 applicationHost.config（需要管理员权限，失败时优雅降级）。</summary>
        public bool AppHostChecked { get; set; }
        public LegacyPathHandlingState LegacyPathHandling { get; set; }
        public CookielessState Cookieless { get; set; }
        /// <summary>applicationHost.config 中的应用池总数（AppHostChecked 为真时有效）。</summary>
        public int AppPoolCount { get; set; }
        /// <summary>managedRuntimeVersion 为空（No Managed Code，不加载 CLR）的应用池数。</summary>
        public int NoManagedCodePoolCount { get; set; }
        // ---- CVE-2026-105519（路径与查询解同步）利用前提，只报存在性，绝不输出密钥内容 ----
        /// <summary>可读配置（机器级 + applicationHost 站点根）中检出静态 machineKey。</summary>
        public bool StaticMachineKeyDetected { get; set; }
        /// <summary>静态 machineKey 所在文件（仅位置；密钥值永不读取输出）。</summary>
        public List<string> StaticMachineKeyLocations { get; set; }
        /// <summary>检出的 compatibilityMode 值（null = 未检出）。</summary>
        public string CompatibilityMode { get; set; }
        /// <summary>检出 Forms 身份验证（105519 绕过所针对的访问限制形态）。</summary>
        public bool FormsAuthDetected { get; set; }
        /// <summary>静态扩展名映射到托管处理器的条目（如 "*.js -> System.Web.StaticFileHandler"）。</summary>
        public List<string> ManagedStaticHandlers { get; set; }
        /// <summary>本地化描述行（扫描时按当前语言生成，含口径说明）。</summary>
        public List<string> Lines { get; set; }

        public AspNetConfigInfo()
        {
            Lines = new List<string>();
            StaticMachineKeyLocations = new List<string>();
            ManagedStaticHandlers = new List<string>();
        }
    }

    /// <summary>单个 KB 的安装状态核对结果（WUA 本机已安装更新查询）。</summary>
    public sealed class KbCheckResult
    {
        public KbInstallState State { get; set; }
        /// <summary>安装时间（UTC，能取到时提供；WUA 查询失败或未安装时为 null）。</summary>
        public DateTime? InstalledDateUtc { get; set; }
        /// <summary> true 表示核对超时（组件无响应被放弃），用于区分普通核对失败。</summary>
        public bool TimedOut { get; set; }
    }

    /// <summary>同月相关 IIS/ASP.NET 漏洞提示（本工具主体修复之外的关联风险）。</summary>
    public sealed class RelatedAdvisory
    {
        public string CveId { get; set; }
        /// <summary>扫描时按当前语言解析的标题。</summary>
        public string Title { get; set; }
        /// <summary>对应的带外/关联 KB（无公开 KB 或画像未知时为 null）。</summary>
        public string KbNumber { get; set; }
        public string CatalogSearchUrl { get; set; }
        public string OfficialPageUrl { get; set; }
        /// <summary>KB 安装状态（无 KB 时保持 NotChecked）。</summary>
        public KbInstallState KbState { get; set; }
        /// <summary>本地化备注。</summary>
        public string Note { get; set; }
        /// <summary>安装诊断行（当前仅 105519 带外补丁："不适用"分诊清单；可为 null）。</summary>
        public List<string> DiagnosisLines { get; set; }
    }

    /// <summary>待重启标志检测结果。补丁安装后若存在待重启标志，
    /// 已加载旧 System.Web 的 w3wp/CLR 不会自动更换运行时，
    /// "文件版本达标"不等于"修复已生效"。</summary>
    public sealed class RebootInfo
    {
        public bool RebootPending { get; set; }
        /// <summary>命中的待重启信号（本地化描述）。</summary>
        public List<string> Signals { get; set; }
        /// <summary>PendingFileRenameOperations 值是否存在（无论是否被判为残留）。</summary>
        public bool PfrPresent { get; set; }
        /// <summary>PFR 值存在，但键最后写入时间早于本次开机（含保守裕量）——
        /// 判定为与本次开机无关的残留重命名，不计入待重启信号。</summary>
        public bool PfrStale { get; set; }
        /// <summary>Session Manager 键最后写入时间（UTC；不可得为 null）。</summary>
        public DateTime? PfrKeyLastWriteUtc { get; set; }
        /// <summary>系统本次开机时间（UTC；不可得为 null）。</summary>
        public DateTime? BootTimeUtc { get; set; }
        /// <summary>PFR 判定原因（无 PFR 时为 null）：stale / writtenAfterBoot / probeUnavailable。</summary>
        public string PfrReason { get; set; }
        /// <summary>PFR 条目是否涉及 .NET 组件路径（有样本时才有结论；null = 无样本/未判定）。</summary>
        public bool? PfrTouchesNet { get; set; }
        /// <summary>PFR 条目样本（最多前 5 条；读取失败为空表）。</summary>
        public List<string> PfrEntries { get; set; }

        public RebootInfo()
        {
            Signals = new List<string>();
            PfrEntries = new List<string>();
        }
    }

    /// <summary>IIS / ASP.NET 运行时状态。</summary>
    public sealed class IisInfo
    {
        public bool IisInstalled { get; set; }
        public bool AspNetRegistered { get; set; }
        public string W3SvcStatus { get; set; }
        public string AspNetFeatureState { get; set; }
        public string Detail { get; set; }
        /// <summary>ASP.NET 配置姿态（未注入配置读取器或未注册 ASP.NET 时为 null）。</summary>
        public AspNetConfigInfo Config { get; set; }
    }

    /// <summary>完整检测快照。</summary>
    public sealed class ScanSnapshot
    {
        public DateTime ScannedAtUtc { get; set; }
        public string MachineName { get; set; }
        public OsInfo Os { get; set; }
        public IisInfo Iis { get; set; }
        public List<FrameworkInfo> Frameworks { get; set; }
        /// <summary>待重启标志检测结果（未注入读取器时为 null）。</summary>
        public RebootInfo Reboot { get; set; }
        /// <summary>同月相关 IIS/ASP.NET 漏洞提示（仅在检测到 IIS 时生成）。</summary>
        public List<RelatedAdvisory> RelatedAdvisories { get; set; }
        /// <summary>nemesiis-waf 缓解层状态（未注入配置读取器时为 null）。</summary>
        public NemesiisWafInfo Waf { get; set; }

        public bool HasVulnerability
        {
            get
            {
                if (Frameworks == null) return false;
                foreach (var f in Frameworks)
                {
                    if (f.Risk == RiskLevel.Vulnerable) return true;
                }
                return false;
            }
        }

        /// <summary>
        /// 文件版本全部达标、但仍存在待重启标志：
        /// 运行中的 w3wp/CLR 仍可能加载旧运行时，修复尚未真正生效，不能宣告"已修复"。
        /// </summary>
        public bool AwaitingReboot
        {
            get { return !HasVulnerability && Reboot != null && Reboot.RebootPending; }
        }

        public ScanSnapshot()
        {
            Frameworks = new List<FrameworkInfo>();
            RelatedAdvisories = new List<RelatedAdvisory>();
        }
    }

    /// <summary>针对某一受影响分支的修复方案（下载/安装所需全部信息）。</summary>
    public sealed class PatchPlan
    {
        public FrameworkBranch Branch { get; set; }
        public string DisplayName { get; set; }
        public string RequiredVersion { get; set; }
        public string CurrentVersion { get; set; }
        public string OsProfileName { get; set; }
        /// <summary>微软安全更新 KB 编号，如 5137282。</summary>
        public string KbNumber { get; set; }
        /// <summary>微软官方发布说明 / KB 支持页地址。</summary>
        public string OfficialPageUrl { get; set; }
        /// <summary>微软更新目录搜索地址（用户可手动下载）。</summary>
        public string CatalogSearchUrl { get; set; }
        /// <summary>建议的更新包文件名（用于离线导入时提示）。</summary>
        public string SuggestedFileName { get; set; }
        public PackageKind PackageKind { get; set; }
        /// <summary>安装后是否需要重启才能生效。</summary>
        public bool RequiresRestart { get; set; }
        /// <summary>补充提示（如 26H2 特殊阈值、3.5 完整产品更新等）。</summary>
        public string Note { get; set; }
        /// <summary>
        /// 扫描时已核出该 KB 安装（WUA/QFE）。为真且分支仍判"受影响"时，
        /// 最常见原因是安装后未重启（更新文件待重启换入）——修复入口应提示重启复验而非重复安装。
        /// </summary>
        public bool KbAlreadyInstalled { get; set; }
        /// <summary>扫描时存在待重启标志（安装更多更新可能返回 0x80070652，建议先重启）。</summary>
        public bool RebootPending { get; set; }

        /// <summary>下拉框中显示的可读文本：分支 + KB + 修复基线。</summary>
        public override string ToString()
        {
            string kb = string.IsNullOrEmpty(KbNumber) ? "-" : "KB" + KbNumber;
            return DisplayName + "  (" + kb + "  →  " + RequiredVersion + ")";
        }
    }

    /// <summary>补丁获取结果。</summary>
    public sealed class PackageAcquireResult
    {
        public bool Success { get; set; }
        public string LocalPath { get; set; }
        public string Message { get; set; }
    }

    /// <summary>签名校验结果。</summary>
    public sealed class SignatureResult
    {
        public bool Valid { get; set; }
        public bool SignedByMicrosoft { get; set; }
        public string SignerName { get; set; }
        public string Message { get; set; }
    }

    /// <summary>安装执行结果。</summary>
    public sealed class InstallResult
    {
        public bool Success { get; set; }
        public int ExitCode { get; set; }
        public bool RestartRequired { get; set; }
        public string Message { get; set; }
    }
}
