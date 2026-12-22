using System;
using System.Collections.Generic;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 补丁矩阵：微软 2026-12-08 .NET Framework 累积更新（CVE-2026-142748）。
    /// 数据来源：learn.microsoft.com 12-08 December cumulative update + CNVD/CERT 公告。
    /// 关键：3.5 分支阈值随 OS 不同；4.8.1 在 26H2 阈值特殊（4.8.10011.0）。
    /// </summary>
    public static class PatchCatalog
    {
        /// <summary>4.x 共用服务分支阈值：4.6.2 / 4.7 / 4.7.1 / 4.7.2。</summary>
        public const string Threshold47 = "4.7.4152.0";
        public const string Threshold48 = "4.8.4813.0";
        public const string Threshold481 = "4.8.9366.0";
        /// <summary>仅 Windows 11 26H2 的 4.8.1。</summary>
        public const string Threshold481_26H2 = "4.8.10011.0";
        public const string Threshold35_Base = "2.0.50727.9192";
        public const string Threshold35_1809 = "2.0.50727.9077";
        public const string Threshold35_1607 = "2.0.50727.8990";

        private const string UpdateNotesRoot =
            "https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update";
        private const string CatalogSearchRoot =
            "https://www.catalog.update.microsoft.com/Search.aspx?q=";

        /// <summary>
        /// 根据 OS 画像返回 3.5 分支应达到的修复基线。
        /// </summary>
        public static string Threshold35(OsProfile profile)
        {
            switch (profile)
            {
                case OsProfile.Win10_1607_Server2016:
                    return Threshold35_1607;
                case OsProfile.Win10_1809_Server2019:
                    return Threshold35_1809;
                default:
                    return Threshold35_Base;
            }
        }

        /// <summary>
        /// 根据 OS 画像 + 分支返回修复基线版本。无法判定时返回 null。
        /// </summary>
        public static string GetRequiredVersion(OsProfile profile, FrameworkBranch branch)
        {
            switch (branch)
            {
                case FrameworkBranch.Net35:
                    return Threshold35(profile);
                case FrameworkBranch.Net462:
                case FrameworkBranch.Net47:
                case FrameworkBranch.Net471:
                case FrameworkBranch.Net472:
                    return Threshold47;
                case FrameworkBranch.Net48:
                    return Threshold48;
                case FrameworkBranch.Net481:
                    return profile == OsProfile.Win11_26H2 ? Threshold481_26H2 : Threshold481;
                default:
                    return null;
            }
        }

        /// <summary>
        /// 判断该 OS 画像是否在微软 2026-12-08 更新矩阵的覆盖范围内。
        /// 已与 learn.microsoft.com 官方 Summary tables（2026-12-08 December cumulative
        /// update）核对：矩阵仅覆盖 26H2 / 26H1 / 25H2 / 24H2 / Server 2025 / Server 2022 /
        /// Win10 22H2 / 21H2 / 1809 / 1607。Win11 21H2/22H2/23H2 与更早的
        /// LegacyUnsupported 均无对应更新（Win11 23H2 的第三方 KB 说法见 patch.note.win11_23h2）。
        /// </summary>
        public static bool IsOutOfSupport(OsProfile profile)
        {
            switch (profile)
            {
                case OsProfile.Win11_21H2:
                case OsProfile.Win11_22H2:
                case OsProfile.Win11_23H2:
                case OsProfile.LegacyUnsupported:
                case OsProfile.Unknown:
                    return true;
                default:
                    return false;
            }
        }

        /// <summary>
        /// 画像不确定时使用的保守基线：取同一分支在所有 OS 上最严格（最高）的阈值，
        /// 避免"实际受影响却被判安全"的漏报。当前仅 4.8.1 存在 26H2/其它 OS 的阈值差异。
        /// </summary>
        public static string GetConservativeRequiredVersion(FrameworkBranch branch)
        {
            switch (branch)
            {
                case FrameworkBranch.Net35: return Threshold35_Base;   // 9192 为三档中最高
                case FrameworkBranch.Net462:
                case FrameworkBranch.Net47:
                case FrameworkBranch.Net471:
                case FrameworkBranch.Net472: return Threshold47;
                case FrameworkBranch.Net48: return Threshold48;
                case FrameworkBranch.Net481: return Threshold481_26H2; // 10011 > 9366，取最严格
                default: return null;
            }
        }

        /// <summary>
        /// CVE-2026-105519（IIS 访问限制绕过，2026-12-10 带外更新，已在野利用）的修复方案。
        /// 与 .NET 分支方案相互独立：只要检测到 IIS 且画像有公开带外包就生成；
        /// "已装且 build 已达修复基线"（完全覆盖）时不生成（无动作可做）。
        /// 停服/未知画像无带外包 → null（关联提示节仍给缓解路线）。
        /// </summary>
        public static PatchPlan BuildIisOobPlan(OsInfo os, bool isServer, KbInstallState kbState, bool rebootPending)
        {
            if (os == null) return null;
            string kb = RelatedAdvisories.OobKbFor(os.Profile, isServer);
            if (string.IsNullOrEmpty(kb)) return null;

            // 已装 + 已达基线 = 完全覆盖，不生成方案（避免对着已覆盖的机器重复走安装）。
            if (kbState == KbInstallState.Installed &&
                RelatedAdvisories.EvaluateOobBaseline(os.Profile, isServer, os.CurrentBuild, os.Ubr)
                    == RelatedAdvisories.OobBaselineStatus.Covered)
                return null;

            var plan = new PatchPlan();
            plan.Branch = FrameworkBranch.IisOutOfBand;
            plan.DisplayName = VersionUtil.DisplayName(FrameworkBranch.IisOutOfBand);
            plan.RequiredVersion = RelatedAdvisories.IisOobBaseline(os.Profile, isServer, os.CurrentBuild);
            plan.CurrentVersion = os.CurrentBuild > 0 ? os.CurrentBuild + "." + os.Ubr : null;
            plan.OsProfileName = OsDetector.ProfileName(os.Profile);
            plan.OfficialPageUrl = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519";
            plan.KbNumber = kb;
            plan.CatalogSearchUrl = CatalogSearchRoot + Uri.EscapeDataString("KB" + kb);
            plan.SuggestedFileName = "KB" + kb + ".msu";
            plan.PackageKind = PackageKind.Ms;
            plan.RequiresRestart = true;
            plan.KbAlreadyInstalled = kbState == KbInstallState.Installed;
            plan.RebootPending = rebootPending;
            plan.Note = L.Get("patch.note.iisOob");
            return plan;
        }

        /// <summary>
        /// 根据 OS 画像 + 分支构造修复方案。这是工具"动态给下载包"的核心。
        /// </summary>
        public static PatchPlan BuildPlan(OsProfile profile, FrameworkBranch branch, string currentVersion)
        {
            string required = GetRequiredVersion(profile, branch);
            if (required == null) return null;

            var plan = new PatchPlan();
            plan.Branch = branch;
            plan.DisplayName = VersionUtil.DisplayName(branch);
            plan.RequiredVersion = required;
            plan.CurrentVersion = currentVersion;
            plan.OsProfileName = OsDetector.ProfileName(profile);
            plan.OfficialPageUrl = UpdateNotesRoot;
            plan.RequiresRestart = true;
            plan.Note = string.Empty;

            // 已停止支持的 OS：微软 2026-12-08 矩阵不提供对应更新。
            // 绝不能借用其它 OS 的 KB（会导致 WUA 搜不到、离线包装不上），明确提示升级，
            // 并按分支给出临时缓解措施（Issue #1：无补丁 ≠ 无路可走）。
            if (IsOutOfSupport(profile))
            {
                plan.KbNumber = null;
                plan.CatalogSearchUrl = null;
                plan.SuggestedFileName = null;
                plan.RequiresRestart = false;
                // 备注结构：升级提示 + 按分支临时缓解（Issue #1：无补丁 ≠ 无路可走）
                // + 口径差异注释（仅 23H2 / LegacyUnsupported）。
                plan.Note = L.Get("patch.note.unsupported") + "\r\n" +
                    (branch == FrameworkBranch.Net35
                        ? L.Get("patch.note.unsupported35")
                        : L.Get("patch.note.unsupported4x"));
                // 口径差异提示（经与微软官方 2026-12-08 更新矩阵核对）：
                //  - Win11 23H2：第三方分析提及 KB5137286（另有资料映射到 KB5137282），
                //    但官方矩阵未包含 23H2，且 KB5137286 的支持页并非指向本更新；
                //  - 更旧的 Windows（Server 2012/2012 R2 等）：官方受影响产品清单未包含，
                //    但第三方研究已确认可复现该漏洞——同样无补丁可用。
                if (profile == OsProfile.Win11_23H2)
                    plan.Note += "\r\n" + L.Get("patch.note.win11_23h2");
                else if (profile == OsProfile.LegacyUnsupported)
                    plan.Note += "\r\n" + L.Get("patch.note.legacyScope");
                return plan;
            }

            // KB 与包类型：来自微软汇总表（按 OS + .NET 版本）。
            // OS 层 KB 仅用于"提供更新"，真正安装的是 .NET 版本组件包，此处统一指向 .NET 组件 KB。
            string kb;
            switch (profile)
            {
                case OsProfile.Win10_1607_Server2016:
                    kb = (branch == FrameworkBranch.Net48) ? "5137295" : "5134786";
                    break;
                case OsProfile.Win10_1809_Server2019:
                    kb = (branch == FrameworkBranch.Net35 || branch == FrameworkBranch.Net472) ? "5137290" : "5137289";
                    break;
                case OsProfile.Win10_21H2:
                case OsProfile.Win10_22H2:
                    kb = (branch == FrameworkBranch.Net481) ? "5137285" : "5137288";
                    break;
                case OsProfile.Win11_24H2_25H2_Server2025:
                    kb = "5137282";
                    break;
                case OsProfile.Server2022:
                    kb = (branch == FrameworkBranch.Net481) ? "5137284" : "5137287";
                    break;
                case OsProfile.Win11_26H1:
                    kb = (branch == FrameworkBranch.Net35) ? "5138063" : "5137297";
                    if (branch == FrameworkBranch.Net35)
                        plan.Note = L.Get("patch.note.26h1");
                    break;
                case OsProfile.Win11_26H2:
                    kb = "5137299";
                    plan.Note = L.Get("patch.note.26h2");
                    break;
                default:
                    kb = null;
                    plan.Note = L.Get("patch.note.unknown");
                    break;
            }

            plan.KbNumber = kb;
            if (!string.IsNullOrEmpty(kb))
            {
                plan.OfficialPageUrl = "https://support.microsoft.com/help/" + kb;
                plan.CatalogSearchUrl = CatalogSearchRoot + Uri.EscapeDataString("KB" + kb);
                plan.SuggestedFileName = "KB" + kb + ".msu";
            }
            // 官方前置（KB5134786 页 Before you install this update 已核实，两条都必需）：
            //  ① 已装 2025-07-08 或之后发布的 Windows 更新（如 KB5062560）——Catalog/WSUS 离线安装同样适用，
            //     OS 基线过旧的机器安装会被判"不适用"；
            //  ② 最新服务栈更新 SSU（KB5134638，≥10.0.14393.9773）。
            // 另：KB5137295 的官方前置是"已装 .NET Framework 4.8"——无 4.8 的机器报不适用属正确行为。
            if (profile == OsProfile.Win10_1607_Server2016 && !string.IsNullOrEmpty(kb))
            {
                plan.Note = string.IsNullOrEmpty(plan.Note)
                    ? L.Get("patch.note.ssuPrereq2016") + " " + L.Get("patch.note.oslcuPrereq2016")
                    : plan.Note + " " + L.Get("patch.note.ssuPrereq2016") + " " + L.Get("patch.note.oslcuPrereq2016");
            }
            plan.PackageKind = PackageKind.Ms;
            return plan;
        }

        /// <summary>
        /// 完整性自检：确保每个 (OsProfile, 受影响分支) 都能生成含 KB 与基线的方案。
        /// 用于自测，防止数据表出现空洞。
        /// </summary>
        public static List<string> ValidateAll()
        {
            var errors = new List<string>();
            OsProfile[] profiles = (OsProfile[])Enum.GetValues(typeof(OsProfile));
            FrameworkBranch[] branches = (FrameworkBranch[])Enum.GetValues(typeof(FrameworkBranch));
            foreach (OsProfile p in profiles)
            {
                if (p == OsProfile.Unknown) continue;
                foreach (FrameworkBranch b in branches)
                {
                    // IisOutOfBand 是修复方案的伪分支（IIS 带外补丁，非 .NET 分支）：
                    // 其基线来自 RelatedAdvisories.IisOobBaseline，由 OOB 专项测试校验，
                    // 不属于 .NET 矩阵。
                    if (b == FrameworkBranch.IisOutOfBand) continue;
                    string required = GetRequiredVersion(p, b);
                    if (string.IsNullOrEmpty(required))
                    {
                        errors.Add(L.Format("patch.val.missingBaseline", p, b));
                        continue;
                    }
                    if (VersionUtil.Parse(required) == null)
                        errors.Add(L.Format("patch.val.malformed", p, b, required));

                    var plan = BuildPlan(p, b, "0.0.0.0");
                    if (plan == null)
                    {
                        errors.Add(L.Format("patch.val.noPlan", p, b));
                    }
                    else if (IsOutOfSupport(p))
                    {
                        // 已停服 OS：必须明确"无补丁"且不得携带任何 KB，防止错误更新被安装
                        if (!string.IsNullOrEmpty(plan.KbNumber))
                            errors.Add(L.Format("patch.val.unsupportedHasKb", p, b));
                        if (string.IsNullOrEmpty(plan.Note))
                            errors.Add(L.Format("patch.val.unsupportedNoNote", p, b));
                    }
                    else if (string.IsNullOrEmpty(plan.KbNumber))
                    {
                        errors.Add(L.Format("patch.val.noKb", p, b));
                    }
                }
            }
            // 关键特例显式断言
            if (GetRequiredVersion(OsProfile.Win11_26H2, FrameworkBranch.Net481) != Threshold481_26H2)
                errors.Add(L.Get("patch.val.26h2") + Threshold481_26H2);
            if (GetRequiredVersion(OsProfile.Win11_24H2_25H2_Server2025, FrameworkBranch.Net481) != Threshold481)
                errors.Add(L.Get("patch.val.24h2") + Threshold481);
            if (Threshold35(OsProfile.Win10_1607_Server2016) != Threshold35_1607)
                errors.Add(L.Get("patch.val.1607"));
            if (Threshold35(OsProfile.Win10_1809_Server2019) != Threshold35_1809)
                errors.Add(L.Get("patch.val.1809"));
            // 保守基线必须是各分支的最严格值（不得因误判 OS 而降低阈值）
            if (GetConservativeRequiredVersion(FrameworkBranch.Net481) != Threshold481_26H2)
                errors.Add(L.Get("patch.val.conservative481"));
            if (VersionUtil.Compare(GetConservativeRequiredVersion(FrameworkBranch.Net481),
                                    GetRequiredVersion(OsProfile.Win11_24H2_25H2_Server2025, FrameworkBranch.Net481)) <= 0)
                errors.Add(L.Get("patch.val.conservativeTooLow"));
            return errors;
        }
    }
}
