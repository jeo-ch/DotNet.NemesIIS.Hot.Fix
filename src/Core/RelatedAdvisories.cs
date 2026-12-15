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
        public static List<RelatedAdvisory> For(OsProfile profile, bool iisInstalled, IKbInstalledChecker kbChecker, bool isServer)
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

            // 2) CVE-2026-145705（IIS2Bleed）—— 随 12 月 Windows 月度更新修复，无独立 .NET KB
            list.Add(new RelatedAdvisory
            {
                CveId = "CVE-2026-145705",
                Title = L.Get("adv.145705.title"),
                OfficialPageUrl = MsrcRoot + "CVE-2026-145705",
                KbState = KbInstallState.NotChecked,
                Note = L.Get("adv.145705.note")
            });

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
                foreach (RelatedAdvisory a in list)
                {
                    if (string.IsNullOrEmpty(a.KbNumber)) continue;
                    try
                    {
                        KbCheckResult r = kbChecker.Check(a.KbNumber);
                        a.KbState = r == null ? KbInstallState.CheckFailed : r.State;
                    }
                    catch (Exception)
                    {
                        a.KbState = KbInstallState.CheckFailed;
                    }
                }
            }
            return list;
        }

        /// <summary>
        /// CVE-2026-105519 带外 LCU 的 KB 映射（按 OS 画像 + 客户端/服务器）。已停服/未知画像无公开补丁。
        /// 已对照微软官方支持页核实：KB5143584（Server 2022，OS Build 20348.6019）、
        /// KB5143580（Server 2025，OS Build 26100.34034）、KB5143579（Win11 26H2/25H2 全版本、
        /// 24H2 仅企业版/教育版）、KB5143578（Win11 26H1）。其余条目来自多家安全媒体的一致整理。
        /// </summary>
        private static string OobKbFor(OsProfile profile, bool isServer)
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
    }
}