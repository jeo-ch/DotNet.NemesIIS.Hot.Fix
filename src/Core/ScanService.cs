using System;
using System.Collections.Generic;
using System.Text;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>检测编排：把 OS / .NET / IIS / 重启状态四个检测器组合成完整快照。</summary>
    public sealed class ScanService
    {
        private readonly IOsRegistryReader _osReader;
        private readonly INetFxRegistryReader _netFxReader;
        private readonly IFileInspector _files;
        private readonly IIisInspector _iis;
        private readonly string _windowsDir;
        private readonly IRebootSignalReader _rebootSignals;
        private readonly IKbInstalledChecker _kbChecker;
        private readonly IFileTextReader _configFiles;
        private readonly int? _kbTimeoutMs;
        private readonly string _machineName;
        private readonly Func<DateTime?> _bootTimeUtc;

        public ScanService(IOsRegistryReader osReader, INetFxRegistryReader netFxReader,
                           IFileInspector files, IIisInspector iis, string windowsDir = null,
                           IRebootSignalReader rebootSignals = null,
                           IKbInstalledChecker kbChecker = null,
                           IFileTextReader configFiles = null,
                           int? kbCheckTimeoutMs = null,
                           string machineName = null,
                           Func<DateTime?> bootTimeUtcProvider = null)
        {
            _osReader = osReader ?? throw new ArgumentNullException("osReader");
            _netFxReader = netFxReader ?? throw new ArgumentNullException("netFxReader");
            _files = files ?? throw new ArgumentNullException("files");
            _iis = iis ?? throw new ArgumentNullException("iis");
            _windowsDir = windowsDir;
            _rebootSignals = rebootSignals;
            _kbChecker = kbChecker;
            _configFiles = configFiles;
            _kbTimeoutMs = kbCheckTimeoutMs;
            // 演示模式（--demo）可覆盖报告中的主机名；null 时使用真实机器名。
            _machineName = machineName;
            // 开机时间提供者（UI 层注入 BootClock）；null 时 PFR 残留判定退化为保守语义。
            _bootTimeUtc = bootTimeUtcProvider;
        }

        public ScanSnapshot Scan()
        {
            var os = new OsDetector(_osReader).Detect();
            var frameworks = new FrameworkDetector(_netFxReader, _files, _windowsDir)
                .Detect(os.Profile, os.IsProfileUncertain);
            AspNetConfigInspector configInspector = _configFiles == null
                ? null
                : new AspNetConfigInspector(_configFiles, _windowsDir);
            var iis = new IisDetector(_iis, configInspector).Detect();

            var snapshot = new ScanSnapshot
            {
                ScannedAtUtc = DateTime.UtcNow,
                MachineName = _machineName ?? Environment.MachineName,
                Os = os,
                Iis = iis,
                Frameworks = frameworks,
                Reboot = _rebootSignals == null ? null : new RebootDetector(_rebootSignals, _bootTimeUtc).Detect(),
                // nemesiis-waf 缓解层状态：与配置姿态同 gate（注入文件读取器才检查），只读降级。
                Waf = _configFiles == null ? null : new NemesiisWafInspector(_configFiles, _windowsDir).Inspect()
            };

            CrossCheckKb(snapshot);
            // 共用画像（Win11 24H2/25H2 与 Server 2025 同用 26100 段构建号）的带外 KB
            // 客户端与服务器不同，按 ProductName 判定服务器代数后传入。
            bool isServer = os.ProductName != null &&
                os.ProductName.IndexOf("server", StringComparison.OrdinalIgnoreCase) >= 0;
            // 145705（IIS2Bleed）：HTTP/2/3 启用状态（Http\Parameters DWORD，1=启用）。
            // 读取失败保持 null（未知），只影响过渡缓解提示，不影响基线判定。
            bool? http2OrHttp3Enabled = null;
            try
            {
                const string httpParams = @"SYSTEM\CurrentControlSet\Services\Http\Parameters";
                int h2tls = _osReader.GetInt(httpParams, "EnableHttp2Tls");
                int h2clear = _osReader.GetInt(httpParams, "EnableHttp2Cleartext");
                int h3 = _osReader.GetInt(httpParams, "EnableHttp3");
                http2OrHttp3Enabled = (h2tls == 1 || h2clear == 1 || h3 == 1);
            }
            catch (Exception) { }
            snapshot.RelatedAdvisories = RelatedAdvisories.For(
                os.Profile, iis != null && iis.IisInstalled, _kbChecker, isServer, _kbTimeoutMs,
                os.CurrentBuild, os.Ubr, http2OrHttp3Enabled);
            return snapshot;
        }

        /// <summary>
        /// KB 安装状态交叉核对（辅助信号）。
        /// 判定口径（与微软官方说明一致）：修复与否永远以文件版本基线为准；
        /// KB 核对只用于发现异常（已装 KB 但版本未达标）与解释差异（版本达标但查无 KB，
        /// 可能已被后续累积更新替代）。OS 层"提供更新"的 KB 不会出现在已安装列表，
        /// 因此这里只核对 .NET 版本组件 KB。
        /// </summary>
        private void CrossCheckKb(ScanSnapshot snapshot)
        {
            int timeout = _kbTimeoutMs.HasValue ? _kbTimeoutMs.Value : KbCheckTimeout.DefaultTimeoutMs;
            foreach (var f in snapshot.Frameworks)
            {
                f.KbState = KbInstallState.NotChecked;
                var plan = PatchCatalog.BuildPlan(snapshot.Os.Profile, f.Branch, f.FileVersion);
                f.KbNumber = plan == null ? null : plan.KbNumber;
                if (_kbChecker == null || string.IsNullOrEmpty(f.KbNumber)) continue;
                // 带超时保护：WUA/WMI 组件损坏的机器上探针可能无限期阻塞（真机卡死教训）。
                KbCheckResult result = KbCheckTimeout.Check(_kbChecker, f.KbNumber, timeout);
                f.KbState = result.State;
                f.KbInstalledDateUtc = result.InstalledDateUtc;
                f.KbNote = KbNoteFor(f, result.TimedOut);
            }
        }

        /// <summary>KB 核对与文件版本判定不一致时的提示（一致时返回 null）。</summary>
        private static string KbNoteFor(FrameworkInfo f, bool timedOut)
        {
            if (f.KbState == KbInstallState.Installed && f.Risk == RiskLevel.Vulnerable)
                return L.Get("kb.note.installedButVulnerable");
            if (f.KbState == KbInstallState.NotFound && f.Risk == RiskLevel.Safe)
                return L.Get("kb.note.safeButNotFound");
            if (f.KbState == KbInstallState.CheckFailed)
                return timedOut ? L.Get("kb.note.checkTimeout") : L.Get("kb.note.checkFailed");
            return null;
        }
    }

    /// <summary>根据扫描快照生成修复方案列表（仅针对 Vulnerable 分支）。</summary>
    public static class FixPlanBuilder
    {
        public static List<PatchPlan> Build(ScanSnapshot snapshot)
        {
            var plans = new List<PatchPlan>();
            if (snapshot == null || snapshot.Frameworks == null) return plans;
            foreach (var f in snapshot.Frameworks)
            {
                if (f.Risk != RiskLevel.Vulnerable) continue;
                var plan = PatchCatalog.BuildPlan(snapshot.Os.Profile, f.Branch, f.FileVersion);
                if (plan == null) continue;
                // 把扫描期的 KB 核对/重启状态带进方案：修复入口据此区分
                // "真需要安装" 与 "已安装待重启换入"（后者重复安装只会得到 0x240006/不适用）。
                plan.KbAlreadyInstalled = f.KbState == KbInstallState.Installed;
                plan.RebootPending = snapshot.Reboot != null && snapshot.Reboot.RebootPending;
                ApplyInstalledNote(plan);
                plans.Add(plan);
            }

            // CVE-2026-105519 IIS 带外补丁（已在野利用）：与 .NET 分支相互独立，
            // 只要检测到 IIS 且画像有公开带外包就生成安装入口；已装且已达基线（完全覆盖）不生成。
            // 放列表末尾：.NET 方案优先占据默认选中位，OOB 方案在方案页同样可选。
            if (snapshot.Iis != null && snapshot.Iis.IisInstalled && snapshot.Os != null)
            {
                bool isServer = snapshot.Os.ProductName != null &&
                    snapshot.Os.ProductName.IndexOf("server", StringComparison.OrdinalIgnoreCase) >= 0;
                KbInstallState oobState = KbInstallState.NotChecked;
                if (snapshot.RelatedAdvisories != null)
                    foreach (RelatedAdvisory a in snapshot.RelatedAdvisories)
                        if (a.CveId == "CVE-2026-105519") { oobState = a.KbState; break; }
                PatchPlan oob = PatchCatalog.BuildIisOobPlan(snapshot.Os, isServer, oobState,
                    snapshot.Reboot != null && snapshot.Reboot.RebootPending);
                if (oob != null)
                {
                    ApplyInstalledNote(oob);
                    plans.Add(oob);
                }
            }
            return plans;
        }

        /// <summary>方案"KB 已装"备注分流：待重启→重启复验；已重启仍低→卸载重装/修复功能路径。
        /// .NET 方案与 IIS 带外方案共用。</summary>
        private static void ApplyInstalledNote(PatchPlan plan)
        {
            if (!plan.KbAlreadyInstalled) return;
            string noteKey = plan.RebootPending
                ? "patch.note.kbInstalledPending"
                : "patch.note.kbInstalledStillLow";
            plan.Note = string.IsNullOrEmpty(plan.Note)
                ? L.Get(noteKey)
                : plan.Note + " " + L.Get(noteKey);
        }
    }

    /// <summary>检测报告生成（纯文本，供 UI 展示/导出）。</summary>
    public static class ReportGenerator
    {
        /// <summary>PFR 判定明细的时间戳格式（不可得显示"-"）。</summary>
        private static string FmtUtc(DateTime? v)
        {
            return v.HasValue ? v.Value.ToString("yyyy-MM-dd HH:mm") + "Z" : "-";
        }

        public static string Generate(ScanSnapshot snapshot)
        {
            var sb = new StringBuilder();
            sb.AppendLine(L.Get("report.title"));
            sb.AppendLine("========================================");
            sb.AppendLine(L.Get("report.host") + snapshot.MachineName);
            sb.AppendLine(L.Get("report.time") + snapshot.ScannedAtUtc.ToString("u"));
            sb.AppendLine();
            sb.AppendLine(L.Get("report.section.os"));
            sb.AppendLine("  " + snapshot.Os);
            sb.AppendLine(L.Get("report.profileReason") + snapshot.Os.ProfileReason);
            if (snapshot.Os.IsProfileUncertain)
                sb.AppendLine(L.Get("report.profileUncertain"));
            if (PatchCatalog.IsOutOfSupport(snapshot.Os.Profile))
                sb.AppendLine(L.Get("report.osUnsupported"));
            if (snapshot.Reboot != null)
            {
                sb.AppendLine();
                sb.AppendLine(L.Get("report.section.reboot"));
                if (snapshot.Reboot.RebootPending)
                {
                    sb.AppendLine(L.Get("report.reboot.pending"));
                    foreach (string s in snapshot.Reboot.Signals)
                        sb.AppendLine("  - " + s);
                }
                else
                {
                    sb.AppendLine(L.Get("report.reboot.none"));
                }
                // PFR 残留说明：值存在但被判为早于本次开机（不计入待重启信号）。
                if (snapshot.Reboot.PfrStale &&
                    snapshot.Reboot.PfrKeyLastWriteUtc.HasValue && snapshot.Reboot.BootTimeUtc.HasValue)
                {
                    sb.AppendLine(L.Format("report.reboot.pfrStale",
                        snapshot.Reboot.PfrKeyLastWriteUtc.Value, snapshot.Reboot.BootTimeUtc.Value));
                }
                // PFR 判定透明度：计入待重启时也输出判定依据（时间戳 + 原因 + 条目样本），
                // 现场可自证"为什么重启后仍提示"——残留/新写入/探针失败一目了然。
                if (snapshot.Reboot.PfrPresent && !snapshot.Reboot.PfrStale)
                {
                    string reasonKey = "reboot.reason." +
                        (snapshot.Reboot.PfrReason ?? "writtenAfterBoot");
                    sb.AppendLine(L.Format("report.reboot.pfrDetail", L.Get(reasonKey),
                        FmtUtc(snapshot.Reboot.PfrKeyLastWriteUtc), FmtUtc(snapshot.Reboot.BootTimeUtc)));
                    if (snapshot.Reboot.PfrEntries.Count > 0)
                        sb.AppendLine(L.Format("report.reboot.pfrEntries",
                            string.Join(" | ", snapshot.Reboot.PfrEntries.ToArray())));
                }
                // 关联性结论：条目全与 .NET 路径无关 → "与本 CVE 补丁无关"的直接证据提示。
                if (snapshot.Reboot.PfrPresent && snapshot.Reboot.PfrTouchesNet == false)
                    sb.AppendLine("  " + L.Get("reboot.pfrNonNetNote"));
            }
            sb.AppendLine();
            sb.AppendLine(L.Get("report.section.iis"));
            sb.AppendLine(L.Get("report.iisInstalled") + (snapshot.Iis.IisInstalled ? L.Get("text.yes") : L.Get("text.no")));
            sb.AppendLine(L.Get("report.aspRegistered") + (snapshot.Iis.AspNetRegistered ? L.Get("text.yes") : L.Get("text.no")));
            sb.AppendLine(L.Get("report.w3svc") + snapshot.Iis.W3SvcStatus);
            sb.AppendLine("  " + snapshot.Iis.Detail);
            if (snapshot.Iis.Config != null && snapshot.Iis.Config.Lines.Count > 0)
            {
                sb.AppendLine(L.Get("report.aspnetConfig"));
                foreach (string line in snapshot.Iis.Config.Lines)
                    sb.AppendLine("  - " + line);
            }
            // nemesiis-waf 缓解层状态（安装/启用/审计）；停服 OS 未部署时附部署建议。
            if (snapshot.Waf != null)
            {
                sb.AppendLine();
                sb.AppendLine(L.Get("report.section.waf"));
                foreach (string line in snapshot.Waf.Lines)
                    sb.AppendLine("  - " + line);
                if (!snapshot.Waf.Installed && PatchCatalog.IsOutOfSupport(snapshot.Os.Profile))
                    sb.AppendLine("  - " + L.Get("waf.recommend"));
            }
            sb.AppendLine();
            sb.AppendLine(L.Get("report.section.framework"));
            if (snapshot.Frameworks.Count == 0)
            {
                sb.AppendLine(L.Get("report.noFramework"));
            }
            else
            {
                foreach (var f in snapshot.Frameworks)
                {
                    sb.AppendLine("  - " + f.DisplayName + "  [" + RiskText(f.Risk) + "]");
                    sb.AppendLine(L.Get("report.fileVersion") + (f.FileVersion ?? L.Get("text.unreadable")) + "  (" + f.FilePath + ")");
                    if (f.SecondaryFileReadOk)
                        sb.AppendLine(L.Get("report.fileVersion2") + f.SecondaryFileVersion + "  (" + f.SecondaryFilePath + ")");
                    sb.AppendLine(L.Get("report.registryRelease") + f.Release + L.Get("report.registryVersion") + (f.RegistryVersion ?? L.Get("text.none")));
                    sb.AppendLine(L.Get("report.required") + (f.RequiredVersion ?? L.Get("text.none")));
                    sb.AppendLine(L.Get("report.verdict") + f.RiskReason);
                    if (f.KbState != KbInstallState.NotChecked)
                    {
                        sb.Append(L.Get("report.kbCheck") + KbStateText(f.KbState));
                        if (f.KbInstalledDateUtc.HasValue)
                            sb.Append(L.Format("kb.installedOn", f.KbInstalledDateUtc.Value.ToString("yyyy-MM-dd")));
                        if (!string.IsNullOrEmpty(f.KbNumber))
                            sb.Append("  (KB" + f.KbNumber + ")");
                        sb.AppendLine();
                        if (!string.IsNullOrEmpty(f.KbNote))
                            sb.AppendLine("      " + f.KbNote);
                    }
                }
            }
            if (snapshot.RelatedAdvisories != null && snapshot.RelatedAdvisories.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine(L.Get("report.section.related"));
                foreach (RelatedAdvisory a in snapshot.RelatedAdvisories)
                {
                    sb.AppendLine("  - " + a.CveId + "  " + a.Title);
                    if (!string.IsNullOrEmpty(a.KbNumber) && a.KbState != KbInstallState.NotChecked)
                        sb.AppendLine("      " + L.Get("report.kbCheck2") + KbStateText(a.KbState) + "  (KB" + a.KbNumber + ")");
                    else if (!string.IsNullOrEmpty(a.KbNumber))
                        sb.AppendLine("      " + L.Get("report.kbCheck2") + L.Get("kb.state.notChecked") + "  (KB" + a.KbNumber + ")");
                    if (!string.IsNullOrEmpty(a.Note))
                        sb.AppendLine("      " + a.Note);
                    if (a.DiagnosisLines != null)
                        foreach (string d in a.DiagnosisLines)
                            sb.AppendLine("      " + d);
                    if (!string.IsNullOrEmpty(a.CatalogSearchUrl))
                        sb.AppendLine("      " + a.CatalogSearchUrl);
                }
                sb.AppendLine(L.Get("report.related.bothNeeded"));
            }
            sb.AppendLine();
            sb.AppendLine(L.Get("report.section.conclusion"));
            // 结论三分支：有 Vulnerable → 受影响；否则存在 Unknown → 无法判定；
            // 只有全部 Safe/NotInstalled 才允许输出"安全"。
            // 原实现把"全部无法判定（如文件版本读取失败）"误写成"安全"，误导管理员。
            if (snapshot.HasVulnerability)
            {
                // 停服画像专用结论：无补丁可装时，"尽快安装更新"是矛盾指令
                // （现场案例：2008 R2/2012 R2 报告分支备注写着"无官方补丁"，
                // 总体结论却要求安装更新）。改为缓解 + 升级 OS 的明确路线。
                sb.AppendLine(PatchCatalog.IsOutOfSupport(snapshot.Os.Profile)
                    ? L.Get("report.vulnerableEol")
                    : L.Get("report.vulnerable"));
            }
            else if (HasUnknownBranch(snapshot))
                sb.AppendLine(L.Get("report.unknownBranches"));
            else
                sb.AppendLine(L.Get("report.safe"));
            if (snapshot.AwaitingReboot)
                sb.AppendLine(L.Get("report.conclusion.rebootPending"));
            // 受影响 + KB 已装 + 待重启：明确"已安装未生效"，引导重启复验而非重复安装。
            if (snapshot.Reboot != null && snapshot.Reboot.RebootPending)
            {
                foreach (var f in snapshot.Frameworks)
                {
                    if (f.Risk == RiskLevel.Vulnerable && f.KbState == KbInstallState.Installed)
                    {
                        sb.AppendLine(L.Get("report.conclusion.installedPendingReboot"));
                        break;
                    }
                }
            }
            sb.AppendLine();
            sb.AppendLine(L.Get("report.note"));
            return sb.ToString();
        }

        /// <summary>是否存在 RiskLevel.Unknown 的分支（判定不可靠时不得输出"安全"结论）。</summary>
        private static bool HasUnknownBranch(ScanSnapshot snapshot)
        {
            if (snapshot == null || snapshot.Frameworks == null) return false;
            foreach (var f in snapshot.Frameworks)
            {
                if (f.Risk == RiskLevel.Unknown) return true;
            }
            return false;
        }

        public static string RiskText(RiskLevel risk)
        {
            switch (risk)
            {
                case RiskLevel.Safe: return L.Get("risk.safe");
                case RiskLevel.Vulnerable: return L.Get("risk.vulnerable");
                case RiskLevel.Unknown: return L.Get("risk.unknown");
                case RiskLevel.NotInstalled: return L.Get("risk.notInstalled");
                default: return risk.ToString();
            }
        }

        public static string KbStateText(KbInstallState state)
        {
            switch (state)
            {
                case KbInstallState.Installed: return L.Get("kb.state.installed");
                case KbInstallState.NotFound: return L.Get("kb.state.notFound");
                case KbInstallState.CheckFailed: return L.Get("kb.state.checkFailed");
                default: return L.Get("kb.state.notChecked");
            }
        }
    }
}