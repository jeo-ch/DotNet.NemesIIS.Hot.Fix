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

        public ScanService(IOsRegistryReader osReader, INetFxRegistryReader netFxReader,
                           IFileInspector files, IIisInspector iis, string windowsDir = null,
                           IRebootSignalReader rebootSignals = null,
                           IKbInstalledChecker kbChecker = null,
                           IFileTextReader configFiles = null)
        {
            _osReader = osReader ?? throw new ArgumentNullException("osReader");
            _netFxReader = netFxReader ?? throw new ArgumentNullException("netFxReader");
            _files = files ?? throw new ArgumentNullException("files");
            _iis = iis ?? throw new ArgumentNullException("iis");
            _windowsDir = windowsDir;
            _rebootSignals = rebootSignals;
            _kbChecker = kbChecker;
            _configFiles = configFiles;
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
                MachineName = Environment.MachineName,
                Os = os,
                Iis = iis,
                Frameworks = frameworks,
                Reboot = _rebootSignals == null ? null : new RebootDetector(_rebootSignals).Detect()
            };

            CrossCheckKb(snapshot);
            // 共用画像（Win11 24H2/25H2 与 Server 2025 同用 26100 段构建号）的带外 KB
            // 客户端与服务器不同，按 ProductName 判定服务器代数后传入。
            bool isServer = os.ProductName != null &&
                os.ProductName.IndexOf("server", StringComparison.OrdinalIgnoreCase) >= 0;
            snapshot.RelatedAdvisories = RelatedAdvisories.For(
                os.Profile, iis != null && iis.IisInstalled, _kbChecker, isServer);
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
            foreach (var f in snapshot.Frameworks)
            {
                f.KbState = KbInstallState.NotChecked;
                var plan = PatchCatalog.BuildPlan(snapshot.Os.Profile, f.Branch, f.FileVersion);
                f.KbNumber = plan == null ? null : plan.KbNumber;
                if (_kbChecker == null || string.IsNullOrEmpty(f.KbNumber)) continue;
                KbCheckResult result;
                try
                {
                    result = _kbChecker.Check(f.KbNumber);
                }
                catch (Exception)
                {
                    result = null;
                }
                if (result == null)
                {
                    f.KbState = KbInstallState.CheckFailed;
                }
                else
                {
                    f.KbState = result.State;
                    f.KbInstalledDateUtc = result.InstalledDateUtc;
                }
                f.KbNote = KbNoteFor(f);
            }
        }

        /// <summary>KB 核对与文件版本判定不一致时的提示（一致时返回 null）。</summary>
        private static string KbNoteFor(FrameworkInfo f)
        {
            if (f.KbState == KbInstallState.Installed && f.Risk == RiskLevel.Vulnerable)
                return L.Get("kb.note.installedButVulnerable");
            if (f.KbState == KbInstallState.NotFound && f.Risk == RiskLevel.Safe)
                return L.Get("kb.note.safeButNotFound");
            if (f.KbState == KbInstallState.CheckFailed)
                return L.Get("kb.note.checkFailed");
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
                if (plan != null) plans.Add(plan);
            }
            return plans;
        }
    }

    /// <summary>检测报告生成（纯文本，供 UI 展示/导出）。</summary>
    public static class ReportGenerator
    {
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
                    if (!string.IsNullOrEmpty(a.CatalogSearchUrl))
                        sb.AppendLine("      " + a.CatalogSearchUrl);
                }
                sb.AppendLine(L.Get("report.related.bothNeeded"));
            }
            sb.AppendLine();
            sb.AppendLine(L.Get("report.section.conclusion"));
            sb.AppendLine(snapshot.HasVulnerability
                ? L.Get("report.vulnerable")
                : L.Get("report.safe"));
            if (snapshot.AwaitingReboot)
                sb.AppendLine(L.Get("report.conclusion.rebootPending"));
            sb.AppendLine();
            sb.AppendLine(L.Get("report.note"));
            return sb.ToString();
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