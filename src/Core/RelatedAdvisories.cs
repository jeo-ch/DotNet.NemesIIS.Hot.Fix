using System;
using System.Collections.Generic;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 同月（2026-12）相关 IIS/ASP.NET 漏洞提示。
    ///
    /// 背景：CVE-2026-105519（IIS 访问限制绕过，2026-12-10 带外更新，已发现在野利用）
    /// 与 CVE-2026-145705（IIS2Bleed，HTTP.sys）等和 CVE-2026-142748 相互独立。
    /// 微软 KB5143584 官方页面明确："本更新与 2026-12-08 的 .NET Framework 累积更新
    /// （修复 CVE-2026-142748）彼此独立，需分别安装才能都修复。"
    /// 本工具主体只修 NemesIIS，此处做关联提示，避免"装完 .NET 补丁以为 IIS 全安全"。
    ///
    /// KB 编号来源：Server 2022 KB5143584 / Server 2025 KB5143580 已对照微软支持页核实；
    /// 其余条目来自多家安全媒体的一致整理，使用前请以 MSRC / 微软官方页面为准。
    /// </summary>
    public static class RelatedAdvisories
    {
        private const string CatalogSearchRoot =
            "https://www.catalog.update.microsoft.com/Search.aspx?q=";
        private const string MsrcRoot = "https://msrc.microsoft.com/update-guide/vulnerability/";

        /// <summary>
        /// 生成相关漏洞提示。仅在检测到 IIS 时才有意义（三者均为 IIS/ASP.NET 载体漏洞）；
        /// kbChecker 非空时会顺带核对带外 KB 的安装状态（辅助信号）。
        /// isServer 用于区分共用画像 Win11_24H2_25H2_Server2025 的带外 KB：
        /// Server 2025 → KB5143580；Win11 24H2/25H2 客户端 → KB5143579（官方适用列表已核实，
        /// 且 KB5143579 对 24H2 仅适用企业版/教育版）。
        /// </summary>
        public static List<RelatedAdvisory> For(OsProfile profile, bool iisInstalled, IKbInstalledChecker kbChecker, bool isServer, int? timeoutMs = null,
            int osBuild = 0, int osUbr = 0, bool? http2OrHttp3Enabled = null)
        {
            var list = new List<RelatedAdvisory>();
            if (!iisInstalled) return list;

            // 1) CVE-2026-105519 —— IIS 带外紧急补丁（已在野利用，CVSS 8.1）
            string oobKb = OobKbFor(profile, isServer);
            var oob = new RelatedAdvisory
            {
                CveId = "CVE-2026-105519",
                Title = L.Get("adv.105519.title"),
                KbNumber = oobKb,
                OfficialPageUrl = MsrcRoot + "CVE-2026-105519",
                KbState = KbInstallState.NotChecked,
                Note = L.Get("adv.105519.note") +
                       (string.IsNullOrEmpty(oobKb) ? " " + L.Get("adv.105519.noKb") : string.Empty)
            };
            if (!string.IsNullOrEmpty(oobKb))
                oob.CatalogSearchUrl = CatalogSearchRoot + Uri.EscapeDataString("KB" + oobKb);
            list.Add(oob);

            // 2) CVE-2026-145705（IIS2Bleed）—— 随 12 月 Windows 月度更新修复，无独立 .NET KB。
            //    修复以 OS build 基线衡量（12-10 带外累积包含月更，装其一即达标）：
            //    本机 build ≥ 基线 → 已覆盖；低于基线 → 需装最新累积更新；早期 OS 不在受影响清单。
            var bleed = new RelatedAdvisory
            {
                CveId = "CVE-2026-145705",
                Title = L.Get("adv.145705.title"),
                OfficialPageUrl = MsrcRoot + "CVE-2026-145705",
                KbState = KbInstallState.NotChecked,
                Note = L.Get("adv.145705.note")
            };
            Iis2BleedStatus bleedStatus = EvaluateIis2Bleed(profile, isServer, osBuild, osUbr);
            string baseline = Iis2BleedBaseline(profile, isServer, osBuild);
            switch (bleedStatus)
            {
                case Iis2BleedStatus.BelowBaseline:
                    bleed.Note += " " + L.Format("adv.145705.belowBaseline", osBuild, osUbr, baseline);
                    if (http2OrHttp3Enabled == true)
                        bleed.Note += " " + L.Get("adv.145705.h2Mitigation");
                    break;
                case Iis2BleedStatus.Covered:
                    bleed.Note += " " + L.Format("adv.145705.covered", osBuild, osUbr, baseline);
                    break;
                case Iis2BleedStatus.NotAffected:
                    bleed.Note += " " + L.Get("adv.145705.notAffected");
                    break;
                // Unknown：保留通用提示（画像不确定/build 缺失时保守不下结论）。
            }
            list.Add(bleed);

            // 3) CVE-2026-118158 —— 同批 Exchange RCE（Exchange 载体通常也是 IIS）
            list.Add(new RelatedAdvisory
            {
                CveId = "CVE-2026-118158",
                Title = L.Get("adv.118158.title"),
                OfficialPageUrl = MsrcRoot + "CVE-2026-118158",
                KbState = KbInstallState.NotChecked,
                Note = L.Get("adv.118158.note")
            });

            if (kbChecker != null)
            {
                int timeout = timeoutMs ?? KbCheckTimeout.DefaultTimeoutMs;
                foreach (RelatedAdvisory a in list)
                {
                    if (string.IsNullOrEmpty(a.KbNumber)) continue;
                    a.KbState = KbCheckTimeout.Check(kbChecker, a.KbNumber, timeout).State;
                }
            }

            // 105519 带外补丁安装诊断：现场反馈"安装提示不适用"的分诊清单
            // （已装/已被覆盖/确需安装时的前置条件排查），挂在第一条提示上。
            if (list.Count > 0)
                list[0].DiagnosisLines = BuildOobDiagnosis(
                    list[0].KbNumber, list[0].KbState, profile, isServer, osBuild, osUbr);
            return list;
        }

        /// <summary>
        /// CVE-2026-105519 带外 LCU 的安装诊断（"不适用"分诊）。
        /// 已装 → 重复安装口径；build 已达修复基线 → 已被后续累积覆盖；
        /// build 低于基线 → 确需安装，给出前置条件排查清单（语言/SSU/dism 定位）。
        /// 纯函数，无 KB 或画像未知时返回空表。
        /// </summary>
        public static List<string> BuildOobDiagnosis(string kbNumber, KbInstallState kbState,
            OsProfile profile, bool isServer, int osBuild, int osUbr)
        {
            var lines = new List<string>();
            if (string.IsNullOrEmpty(kbNumber)) return lines;
            if (kbState == KbInstallState.Installed)
            {
                lines.Add(L.Format("adv.oob.diagInstalled", kbNumber));
                return lines;
            }
            string baseline = IisOobBaseline(profile, isServer, osBuild);
            bool? meets = CompareBaseline(baseline, osBuild, osUbr);
            if (meets == true)
            {
                lines.Add(L.Format("adv.oob.diagCovered", osBuild, osUbr, kbNumber, baseline));
                return lines;
            }
            if (meets == false)
            {
                lines.Add(L.Format("adv.oob.diagNeeded", osBuild, osUbr, kbNumber, baseline));
                lines.Add(L.Get("adv.oob.diagLanguage"));
                lines.Add(L.Get("adv.oob.diagSsu"));
                lines.Add(L.Get("adv.oob.diagDism"));
                lines.Add(L.Get("adv.oob.diagStore"));
            }
            return lines;
        }

        /// <summary>基线比较核心（纯函数）：null=无法判定，true=已达，false=低于。</summary>
        private static bool? CompareBaseline(string baseline, int osBuild, int osUbr)
        {
            if (baseline == null || osBuild <= 0) return null;
            string[] b = baseline.Split('.');
            int baseBuild = int.Parse(b[0]);
            int baseUbr = b.Length > 1 ? int.Parse(b[1]) : 0;
            if (osBuild > baseBuild) return true;
            if (osBuild < baseBuild) return false;
            return osUbr >= baseUbr;
        }

        /// <summary>
        /// CVE-2026-105519 带外 LCU 的 KB 映射（按 OS 画像 + 客户端/服务器）。已停服/未知画像无公开补丁。
        /// 已对照微软官方支持页核实：KB5143584（Server 2022，OS Build 20348.6019）、
        /// KB5143580（Server 2025，OS Build 26100.34034）、KB5143579（Win11 26H2/25H2 全版本、
        /// 24H2 仅企业版/教育版）、KB5143578（Win11 26H1）。其余条目来自多家安全媒体的一致整理。
        /// 2026-12-17 交叉核验：与两篇独立公开分析（含微软客户指南转载）的 KB 表逐项一致。
        /// </summary>
        internal static string OobKbFor(OsProfile profile, bool isServer)
        {
            switch (profile)
            {
                case OsProfile.Win10_1607_Server2016: return "5143581";
                case OsProfile.Win10_1809_Server2019: return "5143582";
                case OsProfile.Win10_21H2:
                case OsProfile.Win10_22H2: return "5143583";
                case OsProfile.Server2022: return "5143584";
                case OsProfile.Win11_24H2_25H2_Server2025:
                    // 共用画像按客户端/服务器拆分：Server 2025 与 Win11 24H2/25H2 的带外包不同。
                    return isServer ? "5143580" : "5143579";
                case OsProfile.Win11_26H1: return "5143578";
                case OsProfile.Win11_26H2: return "5143579";
                default: return null;
            }
        }

        /// <summary>CVE-2026-145705（IIS2Bleed，HTTP.sys HTTP/2/3 范围请求越界读）的本机覆盖状态。</summary>
        public enum Iis2BleedStatus
        {
            /// <summary>画像不确定或 build 缺失——不下结论。</summary>
            Unknown,
            /// <summary>不在官方受影响清单（更早的 OS 无 HTTP/2/3 载体形态）。</summary>
            NotAffected,
            /// <summary>受影响且本机 build 低于修复基线。</summary>
            BelowBaseline,
            /// <summary>本机 build 已达修复基线（月度或 12-10 带外累积均已覆盖）。</summary>
            Covered
        }

        /// <summary>
        /// 145705 修复基线（2026 年 12 月月更；12-10 带外累积包含月更，装其一即达标）。
        /// 来源：官方受影响版本清单的"修复后版本"下限。Win11 24H2/25H2 共用画像按 build
        /// 前缀拆分（26100=24H2/Server2025，26200=25H2）。返回 null = 无基线（不受影响或未知）。
        /// </summary>
        private static string Iis2BleedBaseline(OsProfile profile, bool isServer, int osBuild)
        {
            switch (profile)
            {
                case OsProfile.Win10_1809_Server2019: return "17763.9623";
                case OsProfile.Win10_21H2: return "19044.7940";
                case OsProfile.Win10_22H2: return "19045.7940";
                case OsProfile.Server2022: return "20348.6016";
                case OsProfile.Win11_24H2_25H2_Server2025:
                    if (isServer) return "26100.34029";
                    return osBuild >= 26200 ? "26200.10248" : "26100.10248";
                case OsProfile.Win11_26H1: return "28000.3779";
                case OsProfile.Win11_26H2: return "26300.10248";
                // Win10 1607/Server 2016 及更早：不在官方受影响清单（无 HTTP/2/3 载体形态）。
                case OsProfile.Win10_1607_Server2016: return null;
                default: return null; // Unknown / LegacyUnsupported / 23H2 停服：不下结论
            }
        }

        /// <summary>本机 build 相对基线的覆盖判定（纯函数）。</summary>
        public static Iis2BleedStatus EvaluateIis2Bleed(OsProfile profile, bool isServer, int osBuild, int osUbr)
        {
            string baseline = Iis2BleedBaseline(profile, isServer, osBuild);
            if (baseline == null)
            {
                switch (profile)
                {
                    // 不在官方受影响清单：更早的 OS（≤1607 与停服旧版）无 HTTP/2/3 载体形态
                    // （IIS 8.5 及更早仅 HTTP/1.1）；停服的 Win11 21H2/22H2/23H2 官方亦未列入。
                    // 注意口径：这是"不在清单/无载体形态"，不是"保证安全"。
                    case OsProfile.Win10_1607_Server2016:
                    case OsProfile.Win11_21H2:
                    case OsProfile.Win11_22H2:
                    case OsProfile.Win11_23H2:
                    case OsProfile.LegacyUnsupported:
                        return Iis2BleedStatus.NotAffected;
                    default:
                        return Iis2BleedStatus.Unknown;
                }
            }
            if (osBuild <= 0) return Iis2BleedStatus.Unknown;
            bool? meets = CompareBaseline(baseline, osBuild, osUbr);
            if (meets == null) return Iis2BleedStatus.Unknown;
            return meets == true ? Iis2BleedStatus.Covered : Iis2BleedStatus.BelowBaseline;
        }

        /// <summary>CVE-2026-105519 带外 LCU 的本机覆盖状态。</summary>
        public enum OobBaselineStatus
        {
            /// <summary>无公开带外包（停服/未知画像）或 build 缺失——不下结论。</summary>
            Unknown,
            /// <summary>受影响且本机 build 低于修复基线（确需安装）。</summary>
            BelowBaseline,
            /// <summary>本机 build 已达修复基线（后续累积已含修复）。</summary>
            Covered
        }

        /// <summary>
        /// CVE-2026-105519 带外 LCU 的修复基线（微软客户指南 2026-12-10 的"修复后版本"下限，
        /// 已对照两篇独立公开分析核实）。Win11 24H2/25H2 共用画像按 build 前缀拆分
        /// （26100=24H2，26200=25H2）。返回 null = 无公开带外包（停服/未知画像）。
        /// </summary>
        internal static string IisOobBaseline(OsProfile profile, bool isServer, int osBuild)
        {
            switch (profile)
            {
                case OsProfile.Win10_1607_Server2016: return "14393.9784";
                case OsProfile.Win10_1809_Server2019: return "17763.9625";
                case OsProfile.Win10_21H2: return "19044.7943";
                case OsProfile.Win10_22H2: return "19045.7943";
                case OsProfile.Server2022: return "20348.6019";
                case OsProfile.Win11_24H2_25H2_Server2025:
                    if (isServer) return "26100.34034";
                    return osBuild >= 26200 ? "26200.10251" : "26100.10251";
                case OsProfile.Win11_26H1: return "28000.3782";
                case OsProfile.Win11_26H2: return "26300.10251";
                default: return null; // 停服/未知画像：无公开带外包
            }
        }

        /// <summary>带外补丁的基线判定（纯函数）。</summary>
        public static OobBaselineStatus EvaluateOobBaseline(OsProfile profile, bool isServer, int osBuild, int osUbr)
        {
            string baseline = IisOobBaseline(profile, isServer, osBuild);
            if (baseline == null) return OobBaselineStatus.Unknown;
            bool? meets = CompareBaseline(baseline, osBuild, osUbr);
            if (meets == null) return OobBaselineStatus.Unknown;
            return meets == true ? OobBaselineStatus.Covered : OobBaselineStatus.BelowBaseline;
        }
    }
}