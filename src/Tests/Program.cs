using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using DotNet.NemesIIS.Hot.Fix.Core;
using static DotNet.NemesIIS.Hot.Fix.Tests.TestRunner;

namespace DotNet.NemesIIS.Hot.Fix.Tests
{
    internal static class Program
    {
        private const string Net4Full = @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full";
        private const string Net35 = @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5";
        private static string _win; // 假 windows 根目录

        private static void Main(string[] args)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;
            if (args != null)
            {
                foreach (string arg in args)
                {
                    if (arg == "--lang=en") L.Language = AppLanguage.English;
                    else if (arg == "--lang=zh") L.Language = AppLanguage.Chinese;
                }
            }
            if (args != null && args.Length > 0 && args[0] == "--smoke")
            {
                RealMachineSmokeTest();
                Environment.Exit(0);
            }

            Console.WriteLine("DotNet.NemesIIS.Hot.Fix 自测套件（零第三方依赖）");
            Console.WriteLine();

            VersionUtilTests();
            PatchCatalogTests();
            OsDetectorTests();
            FrameworkDetectorTests();
            IisDetectorTests();
            InstallerTests();
            ScanAndReportTests();
            RebootDetectorTests();
            KbCrossCheckTests();
            AspNetConfigTests();
            RelatedAdvisoriesTests();
            SignatureVerifierTests();
            LocalizationTests();

            int failures = Summary();
            Environment.Exit(failures == 0 ? 0 : 1);
        }

        private static void VersionUtilTests()
        {
            Console.WriteLine("[版本比较]");
            Run("解析四位版本", () => { var v = VersionUtil.Parse("4.8.4813.0"); NotNull(v); Equal(4, v[0]); Equal(4813, v[2]); });
            Run("解析带前缀 v 与空白", () => { var v = VersionUtil.Parse(" v2.0.50727.9192 "); NotNull(v); Equal(9192, v[3]); });
            Run("解析带 built by 后缀的真实FileVersion", () => { var v = VersionUtil.Parse("4.8.10011.0 built by: 2eb33cdcc000000"); NotNull(v); Equal(10011, v[2]); Equal(0, v[3]); });
            Run("built by 后缀版本比较正确", () => True(VersionUtil.IsLowerThan("4.8.4161.0 built by: NET48REL1", "4.8.4813.0")));
            Run("解析非法版本返回 null", () => IsNull(VersionUtil.Parse("4.8.x.1")));
            Run("低于基线判定-受影响", () => True(VersionUtil.IsLowerThan("4.8.4812.0", "4.8.4813.0")));
            Run("等于基线判定-安全", () => False(VersionUtil.IsLowerThan("4.8.4813.0", "4.8.4813.0")));
            Run("高于基线判定-安全", () => False(VersionUtil.IsLowerThan("4.8.9366.0", "4.8.4813.0")));
            Run("字典序陷阱-9366>4813 数值正确", () => True(VersionUtil.Compare("4.8.9366.0", "4.8.4813.0") > 0));
            Run("3.5 阈值边界 9076<9077", () => True(VersionUtil.IsLowerThan("2.0.50727.9076", "2.0.50727.9077")));
            Run("3.5 阈值边界 9192=9192", () => False(VersionUtil.IsLowerThan("2.0.50727.9192", "2.0.50727.9192")));
            Run("26H2 阈值 10011>9366", () => True(VersionUtil.Compare("4.8.10011.0", "4.8.9366.0") > 0));
            Run("Release→4.8.1", () => Equal(FrameworkBranch.Net481, VersionUtil.ResolveBranchFromRelease(533320).Value));
            Run("Release→4.8", () => Equal(FrameworkBranch.Net48, VersionUtil.ResolveBranchFromRelease(528040).Value));
            Run("Release→4.7.2", () => Equal(FrameworkBranch.Net472, VersionUtil.ResolveBranchFromRelease(461808).Value));
            Run("Release→4.6.2", () => Equal(FrameworkBranch.Net462, VersionUtil.ResolveBranchFromRelease(394802).Value));
            Run("Release 低于4.6.2返回null", () => IsNull(VersionUtil.ResolveBranchFromRelease(394254)));
            Run("Release 4.8.1 2025Update(533509)", () => Equal(FrameworkBranch.Net481, VersionUtil.ResolveBranchFromRelease(533509).Value));
            Run("非法版本比较抛异常", () => Throws<ArgumentException>(() => VersionUtil.IsLowerThan("bad", "4.8.0.0")));
        }

        private static void PatchCatalogTests()
        {
            Console.WriteLine("[补丁矩阵]");
            Run("全矩阵完整性校验无错误", () =>
            {
                var errors = PatchCatalog.ValidateAll();
                if (errors.Count > 0) throw new Exception(string.Join("; ", errors));
            });
            Run("26H2 的 4.8.1 阈值=10011", () => Equal(PatchCatalog.Threshold481_26H2, PatchCatalog.GetRequiredVersion(OsProfile.Win11_26H2, FrameworkBranch.Net481)));
            Run("24H2 的 4.8.1 阈值=9366", () => Equal(PatchCatalog.Threshold481, PatchCatalog.GetRequiredVersion(OsProfile.Win11_24H2_25H2_Server2025, FrameworkBranch.Net481)));
            Run("1607 的 3.5 阈值=8990", () => Equal("2.0.50727.8990", PatchCatalog.Threshold35(OsProfile.Win10_1607_Server2016)));
            Run("1809 的 3.5 阈值=9077", () => Equal("2.0.50727.9077", PatchCatalog.Threshold35(OsProfile.Win10_1809_Server2019)));
            Run("Server2025 的 3.5 阈值=9192", () => Equal("2.0.50727.9192", PatchCatalog.Threshold35(OsProfile.Win11_24H2_25H2_Server2025)));
            Run("4.7 各分支共用阈值", () =>
            {
                Equal(PatchCatalog.Threshold47, PatchCatalog.GetRequiredVersion(OsProfile.Win10_1809_Server2019, FrameworkBranch.Net472));
                Equal(PatchCatalog.Threshold47, PatchCatalog.GetRequiredVersion(OsProfile.Win10_1607_Server2016, FrameworkBranch.Net462));
            });
            Run("Server2022 4.8→KB5137287", () => Equal("5137287", PatchCatalog.BuildPlan(OsProfile.Server2022, FrameworkBranch.Net48, "4.8.4000.0").KbNumber));
            Run("Server2022 4.8.1→KB5137284", () => Equal("5137284", PatchCatalog.BuildPlan(OsProfile.Server2022, FrameworkBranch.Net481, "4.8.9000.0").KbNumber));
            Run("26H1 3.5→KB5138063 且有备注", () =>
            {
                var p = PatchCatalog.BuildPlan(OsProfile.Win11_26H1, FrameworkBranch.Net35, "2.0.50727.1");
                Equal("5138063", p.KbNumber);
                Equal(L.Get("patch.note.26h1"), p.Note);
            });
            Run("Win10 22H2 4.8.1→KB5137285", () => Equal("5137285", PatchCatalog.BuildPlan(OsProfile.Win10_22H2, FrameworkBranch.Net481, "4.8.9000.0").KbNumber));
            Run("官方页与目录搜索链接非空", () =>
            {
                var p = PatchCatalog.BuildPlan(OsProfile.Win11_24H2_25H2_Server2025, FrameworkBranch.Net481, "4.8.1.0");
                True(p.OfficialPageUrl.StartsWith("http"));
                True(p.CatalogSearchUrl.Contains("KB5137282"));
            });
            Run("【回归】Win11 22H2 已停服：无KB且有升级提示+4.x缓解", () =>
            {
                True(PatchCatalog.IsOutOfSupport(OsProfile.Win11_22H2));
                var p = PatchCatalog.BuildPlan(OsProfile.Win11_22H2, FrameworkBranch.Net481, "4.8.9000.0");
                IsNull(p.KbNumber);
                IsNull(p.CatalogSearchUrl);
                // 升级提示与分支缓解措施都要在（Issue #1）
                True(p.Note.Contains(L.Get("patch.note.unsupported")));
                True(p.Note.Contains(L.Get("patch.note.unsupported4x")));
            });
            Run("【Issue#1】已停服 3.5 方案带 3.5 专项缓解", () =>
            {
                var p = PatchCatalog.BuildPlan(OsProfile.LegacyUnsupported, FrameworkBranch.Net35, "2.0.50727.1");
                IsNull(p.KbNumber);
                True(p.Note.Contains(L.Get("patch.note.unsupported")));
                True(p.Note.Contains(L.Get("patch.note.unsupported35")));
                True(p.Note.Contains("urlLinePragmas"));
            });
            Run("【Issue#1】已停服 4.x 方案带 4.x 专项缓解", () =>
            {
                var p = PatchCatalog.BuildPlan(OsProfile.Win11_21H2, FrameworkBranch.Net48, "4.8.0.0");
                IsNull(p.KbNumber);
                True(p.Note.Contains(L.Get("patch.note.unsupported4x")));
                True(p.Note.Contains("targetFramework"));
            });
            Run("【Issue#1】缓解指南文案双语齐全", () =>
            {
                True(L.Peek("msg.mitigationAsk", AppLanguage.Chinese).Length > 0);
                True(L.Peek("msg.mitigationAsk", AppLanguage.English).Length > 0);
                True(L.Peek("msg.openMitigationLog", AppLanguage.Chinese).Length > 0);
                True(L.Peek("msg.openMitigationLog", AppLanguage.English).Length > 0);
            });
            Run("【回归】Win11 21H2/23H2 均为已停服", () =>
            {
                True(PatchCatalog.IsOutOfSupport(OsProfile.Win11_21H2));
                True(PatchCatalog.IsOutOfSupport(OsProfile.Win11_23H2));
                IsNull(PatchCatalog.BuildPlan(OsProfile.Win11_23H2, FrameworkBranch.Net48, "4.8.1.0").KbNumber);
            });
            Run("【回归】Win11 23H2 备注含官方口径差异提示（KB5137286 之说）", () =>
            {
                var p = PatchCatalog.BuildPlan(OsProfile.Win11_23H2, FrameworkBranch.Net481, "4.8.9000.0");
                IsNull(p.KbNumber);
                True(p.Note.StartsWith(L.Get("patch.note.unsupported"), StringComparison.Ordinal));
                True(p.Note.Contains(L.Get("patch.note.win11_23h2")));
            });
            Run("【回归】LegacyUnsupported 备注含影响范围口径（2012/2012R2 可复现但无补丁）", () =>
            {
                var p = PatchCatalog.BuildPlan(OsProfile.LegacyUnsupported, FrameworkBranch.Net35, "2.0.50727.1");
                True(p.Note.StartsWith(L.Get("patch.note.unsupported"), StringComparison.Ordinal));
                True(p.Note.Contains(L.Get("patch.note.legacyScope")));
            });
            Run("【回归】Win11 21H2/22H2 备注不附加 23H2 专属提示", () =>
            {
                // 停服方案备注 = 升级提示 + 分支临时缓解（Issue #1）+ 口径注释（仅 23H2/Legacy）。
                string note = PatchCatalog.BuildPlan(OsProfile.Win11_21H2, FrameworkBranch.Net481, "4.8.9000.0").Note;
                True(note.Contains(L.Get("patch.note.unsupported")));
                True(note.Contains(L.Get("patch.note.unsupported4x")));
                False(note.Contains(L.Get("patch.note.win11_23h2")));
            });
            Run("【回归】官方通告基线对齐：Win11 21H2/22H2/23H2 的 3.5=9192、4.8.1=9366", () =>
            {
                // 官方通告把 Win11 23H2 列入 3.5 基线 9192 分组、4.8.1（除 26H2）一律 9366；
                // 停服画像只影响"有无 KB"，不影响基线判定——低于基线仍要如实报"受影响"。
                Equal("2.0.50727.9192", PatchCatalog.Threshold35(OsProfile.Win11_21H2));
                Equal("2.0.50727.9192", PatchCatalog.Threshold35(OsProfile.Win11_22H2));
                Equal("2.0.50727.9192", PatchCatalog.Threshold35(OsProfile.Win11_23H2));
                Equal("4.8.9366.0", PatchCatalog.GetRequiredVersion(OsProfile.Win11_21H2, FrameworkBranch.Net481));
                Equal("4.8.9366.0", PatchCatalog.GetRequiredVersion(OsProfile.Win11_22H2, FrameworkBranch.Net481));
                Equal("4.8.9366.0", PatchCatalog.GetRequiredVersion(OsProfile.Win11_23H2, FrameworkBranch.Net481));
                // 受影响但无补丁：BuildPlan 必须无 KB 且带停服提示
                var p = PatchCatalog.BuildPlan(OsProfile.Win11_23H2, FrameworkBranch.Net35, "2.0.50727.1");
                IsNull(p.KbNumber);
                True(p.Note.Contains(L.Get("patch.note.unsupported")));
            });
            Run("【回归】LegacyUnsupported 已停服且无KB", () =>
            {
                True(PatchCatalog.IsOutOfSupport(OsProfile.LegacyUnsupported));
                IsNull(PatchCatalog.BuildPlan(OsProfile.LegacyUnsupported, FrameworkBranch.Net35, "2.0.50727.1").KbNumber);
            });
            Run("【回归】受支持画像均非已停服", () =>
            {
                False(PatchCatalog.IsOutOfSupport(OsProfile.Win11_26H2));
                False(PatchCatalog.IsOutOfSupport(OsProfile.Server2022));
                False(PatchCatalog.IsOutOfSupport(OsProfile.Win10_22H2));
            });
            Run("【回归】2016/1607 方案带 SSU+OS 基线双前置提示（官方 KB5134786 前置条件）", () =>
            {
                var p = PatchCatalog.BuildPlan(OsProfile.Win10_1607_Server2016, FrameworkBranch.Net472, "4.7.3062.0");
                Equal("5134786", p.KbNumber);
                True(p.Note.Contains(L.Get("patch.note.ssuPrereq2016")), p.Note);
                True(p.Note.Contains(L.Get("patch.note.oslcuPrereq2016")), p.Note);
                var p48 = PatchCatalog.BuildPlan(OsProfile.Win10_1607_Server2016, FrameworkBranch.Net48, "4.8.4000.0");
                Equal("5137295", p48.KbNumber);
                True(p48.Note.Contains(L.Get("patch.note.ssuPrereq2016")), p48.Note);
                True(p48.Note.Contains(L.Get("patch.note.oslcuPrereq2016")), p48.Note);
                // 其它画像不附加 2016 专属前置
                var p2 = PatchCatalog.BuildPlan(OsProfile.Win10_1809_Server2019, FrameworkBranch.Net472, "4.7.3062.0");
                False(p2.Note.Contains(L.Get("patch.note.ssuPrereq2016")));
                False(p2.Note.Contains(L.Get("patch.note.oslcuPrereq2016")));
            });
            Run("【回归】保守基线4.8.1=10011且为最严格", () =>
            {
                Equal("4.8.10011.0", PatchCatalog.GetConservativeRequiredVersion(FrameworkBranch.Net481));
                True(VersionUtil.Compare(
                    PatchCatalog.GetConservativeRequiredVersion(FrameworkBranch.Net481),
                    PatchCatalog.Threshold481) > 0);
            });
        }

        private static void OsDetectorTests()
        {
            Console.WriteLine("[操作系统识别]");
            Run("14393→2016", () => { string r; Equal(OsProfile.Win10_1607_Server2016, OsDetector.MapProfile(14393, "Microsoft Windows Server 2016 Standard", out r)); });
            Run("17763 Server→2019", () => { string r; Equal(OsProfile.Win10_1809_Server2019, OsDetector.MapProfile(17763, "Microsoft Windows Server 2019 Standard", out r)); });
            Run("19044→21H2", () => { string r; Equal(OsProfile.Win10_21H2, OsDetector.MapProfile(19044, "Windows 10 Pro", out r)); });
            Run("19045→22H2", () => { string r; Equal(OsProfile.Win10_22H2, OsDetector.MapProfile(19045, "Windows 10 Pro", out r)); });
            Run("20348 Server→Server2022", () => { string r; Equal(OsProfile.Server2022, OsDetector.MapProfile(20348, "Microsoft Windows Server 2022 Standard", out r)); });
            Run("22631→23H2", () => { string r; Equal(OsProfile.Win11_23H2, OsDetector.MapProfile(22631, "Windows 11 Pro", out r)); });
            Run("26100→24H2/2025", () => { string r; Equal(OsProfile.Win11_24H2_25H2_Server2025, OsDetector.MapProfile(26100, "Windows 11 Pro", out r)); });
            Run("未知构建号→Unknown", () => { string r; Equal(OsProfile.Unknown, OsDetector.MapProfile(1234, "Windows X", out r)); });
            Run("DisplayVersion 26H2 覆盖构建号", () =>
            {
                var reg = new FakeOsRegistry();
                reg.Values["ProductName"] = "Windows 11 Pro";
                reg.Values["DisplayVersion"] = "26H2";
                reg.Values["CurrentBuild"] = 28000;
                reg.Values["UBR"] = 1000;
                var info = new OsDetector(reg).Detect();
                Equal(OsProfile.Win11_26H2, info.Profile);
                False(info.IsProfileUncertain);
            });
            Run("【回归】26300 无版本标签按26H2保守判定且标记不确定", () =>
            {
                var a = OsDetector.Analyze(26300, "Windows 10 Home China", "");
                Equal(OsProfile.Win11_26H2, a.Profile);
                True(a.Uncertain); // 关键：必须标记不确定，触发保守阈值
            });
            Run("【回归】28000 无版本标签也按26H2保守判定", () =>
            {
                var a = OsDetector.Analyze(28000, "Windows 11 Pro", null);
                Equal(OsProfile.Win11_26H2, a.Profile);
                True(a.Uncertain);
            });
            Run("【回归】26300 有26H2标签则精确判定且不标记不确定", () =>
            {
                var a = OsDetector.Analyze(26300, "Windows 10 Home China", "26H2");
                Equal(OsProfile.Win11_26H2, a.Profile);
                False(a.Uncertain);
            });
            Run("【回归】26100 无标签判24H2/25H2（阈值9366，非保守）", () =>
            {
                var a = OsDetector.Analyze(26100, "Windows 11 Pro", "");
                Equal(OsProfile.Win11_24H2_25H2_Server2025, a.Profile);
                False(a.Uncertain);
            });
            Run("【回归】26H1 标签精确判定为26H1", () =>
            {
                var a = OsDetector.Analyze(28000, "Windows 11 Pro", "26H1");
                Equal(OsProfile.Win11_26H1, a.Profile);
                False(a.Uncertain);
            });
            Run("【回归】Server 2025 不被24H2标签覆盖", () =>
            {
                var reg = new FakeOsRegistry();
                reg.Values["ProductName"] = "Microsoft Windows Server 2025 Standard";
                reg.Values["DisplayVersion"] = "24H2";
                reg.Values["CurrentBuild"] = 26100;
                var info = new OsDetector(reg).Detect();
                Equal(OsProfile.Win11_24H2_25H2_Server2025, info.Profile);
                False(info.IsProfileUncertain);
            });
            Run("【回归】Win7 构建号7601→已停服", () =>
            {
                var a = OsDetector.Analyze(7601, "Windows 7 Professional", "");
                Equal(OsProfile.LegacyUnsupported, a.Profile);
            });
            Run("【回归】22H2 标签用构建号消歧 Win10/Win11", () =>
            {
                Equal(OsProfile.Win10_22H2, OsDetector.Analyze(19045, "Windows 10 Pro", "22H2").Profile);
                Equal(OsProfile.Win11_22H2, OsDetector.Analyze(22621, "Windows 11 Pro", "22H2").Profile);
            });

            // ---- 展示名与画像一致性（用户实测 bug：Win11 注册表仍写 Windows 10）----
            Run("【回归】Win11 22H2 注册表写Windows 10 Pro→展示为Windows 11 Pro", () =>
            {
                var reg = new FakeOsRegistry();
                reg.Values["ProductName"] = "Windows 10 Pro";       // Win11 真机注册表实际值
                reg.Values["DisplayVersion"] = "22H2";
                reg.Values["CurrentBuild"] = 22621;
                reg.Values["UBR"] = 1992;
                var info = new OsDetector(reg).Detect();
                Equal(OsProfile.Win11_22H2, info.Profile);
                Equal("Windows 11 Pro", info.DisplayName);
                True(info.ToString().StartsWith("Windows 11 Pro", StringComparison.Ordinal));
                False(info.ToString().StartsWith("Windows 10", StringComparison.Ordinal));
            });
            Run("展示名-Win10 各版本保持 Windows 10 + 后缀", () =>
            {
                Equal("Windows 10 Pro", new OsInfo { ProductName = "Windows 10 Pro", Profile = OsProfile.Win10_21H2 }.DisplayName);
                Equal("Windows 10 Home", new OsInfo { ProductName = "Windows 10 Home", Profile = OsProfile.Win10_22H2 }.DisplayName);
                Equal("Windows 10 Enterprise", new OsInfo { ProductName = "Windows 10 Enterprise", Profile = OsProfile.Win10_1809_Server2019 }.DisplayName);
            });
            Run("展示名-Win11 全系列画像均输出 Windows 11", () =>
            {
                OsProfile[] win11 = { OsProfile.Win11_21H2, OsProfile.Win11_22H2, OsProfile.Win11_23H2,
                    OsProfile.Win11_24H2_25H2_Server2025, OsProfile.Win11_26H1, OsProfile.Win11_26H2,
                    OsProfile.Win10_22H2 }; // 最后一项验证 24H2/25H2 共用画像的客户端展示
                for (int i = 0; i < win11.Length - 1; i++)
                    Equal("Windows 11 Pro", new OsInfo { ProductName = "Windows 10 Pro", Profile = win11[i] }.DisplayName);
                Equal("Windows 10 Pro", new OsInfo { ProductName = "Windows 10 Pro", Profile = win11[win11.Length - 1] }.DisplayName);
            });
            Run("展示名-Win11 Home China 保留中文版本后缀", () =>
            {
                Equal("Windows 11 Home China",
                    new OsInfo { ProductName = "Windows 10 Home China", Profile = OsProfile.Win11_26H2 }.DisplayName);
            });
            Run("展示名-Server 原样保留不被改成 Windows 11/10", () =>
            {
                Equal("Microsoft Windows Server 2025 Standard",
                    new OsInfo { ProductName = "Microsoft Windows Server 2025 Standard", Profile = OsProfile.Win11_24H2_25H2_Server2025 }.DisplayName);
                Equal("Microsoft Windows Server 2022 Standard",
                    new OsInfo { ProductName = "Microsoft Windows Server 2022 Standard", Profile = OsProfile.Server2022 }.DisplayName);
                Equal("Microsoft Windows Server 2019 Datacenter",
                    new OsInfo { ProductName = "Microsoft Windows Server 2019 Datacenter", Profile = OsProfile.Win10_1809_Server2019 }.DisplayName);
            });
            Run("展示名-旧版/未知系统原样保留", () =>
            {
                Equal("Windows 7 Professional",
                    new OsInfo { ProductName = "Windows 7 Professional", Profile = OsProfile.LegacyUnsupported }.DisplayName);
            });
            Run("展示名-所有画像均无 Windows 10/11 与 Profile 代次冲突", () =>
            {
                // 遍历全部画像 × 真实注册表 ProductName，断言展示名产品族与画像代次一致。
                var profiles = (OsProfile[])Enum.GetValues(typeof(OsProfile));
                foreach (var profile in profiles)
                {
                    var info = new OsInfo { ProductName = "Windows 10 Pro", Profile = profile };
                    string shown = info.DisplayName;
                    bool isWin11Profile = profile == OsProfile.Win11_21H2 || profile == OsProfile.Win11_22H2 ||
                        profile == OsProfile.Win11_23H2 || profile == OsProfile.Win11_24H2_25H2_Server2025 ||
                        profile == OsProfile.Win11_26H1 || profile == OsProfile.Win11_26H2;
                    if (isWin11Profile)
                        True(shown.StartsWith("Windows 11", StringComparison.Ordinal), profile + " 展示为 " + shown);
                    else
                        False(shown.StartsWith("Windows 11", StringComparison.Ordinal), profile + " 误展示为 Win11: " + shown);
                }
            });
        }

        private static void FrameworkDetectorTests()
        {
            Console.WriteLine("[Framework 检测]");
            _win = Path.Combine(Path.GetTempPath(), "nemesfstub");
            string fv40 = Path.Combine(_win, "Microsoft.NET", "Framework64", "v4.0.30319", "System.Web.dll");
            string fv20 = Path.Combine(_win, "Microsoft.NET", "Framework64", "v2.0.50727", "mscorwks.dll");

            Run("4.8 文件版本低于基线→Vulnerable", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 528040);
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Version", "4.8.04161");
                var files = new FakeFileInspector();
                files.AddFile(fv40, "4.8.4161.0");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_22H2);
                Equal(1, list.Count);
                Equal(FrameworkBranch.Net48, list[0].Branch);
                Equal(RiskLevel.Vulnerable, list[0].Risk);
                Equal("4.8.4161.0", list[0].FileVersion);
                Equal("4.8.4813.0", list[0].RequiredVersion);
            });
            Run("4.8 文件版本达基线→Safe", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 528040);
                var files = new FakeFileInspector();
                files.AddFile(fv40, "4.8.4813.0");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_22H2);
                Equal(RiskLevel.Safe, list[0].Risk);
            });
            Run("注册表Version骗人时以文件版本为准", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 533320);
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Version", "4.8.10008"); // 误导值
                var files = new FakeFileInspector();
                files.AddFile(fv40, "4.8.10011.0"); // 实际已修复
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win11_26H2);
                Equal(FrameworkBranch.Net481, list[0].Branch);
                Equal(RiskLevel.Safe, list[0].Risk); // 正确识别为已修复
            });
            Run("Release停留旧值但文件已升级→以文件版本纠正分支", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 394802); // 4.6.2
                var files = new FakeFileInspector();
                files.AddFile(fv40, "4.8.4813.0"); // 实际已就地升级到 4.8
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_22H2);
                Equal(FrameworkBranch.Net48, list[0].Branch);
                Equal(RiskLevel.Safe, list[0].Risk);
            });
            Run("32位视图注册表也能识别", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry32, "Release", 528040);
                var files = new FakeFileInspector();
                files.AddFile(fv40, "4.8.4813.0");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_22H2);
                Equal(1, list.Count);
            });
            Run("文件版本读取失败→Unknown 不误判为安全", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 528040);
                var files = new FakeFileInspector(); // 无文件
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_22H2);
                Equal(RiskLevel.Unknown, list[0].Risk);
            });
            Run("3.5 与 4.8 共存各出一结果", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net35, RegistryViewLite.Registry64, "Install", 1);
                reg.Set(Net35, RegistryViewLite.Registry64, "Version", "3.5.30729.9192");
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 528040);
                var files = new FakeFileInspector();
                files.AddFile(fv20, "2.0.50727.9192");
                files.AddFile(fv40, "4.8.4813.0");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_22H2);
                Equal(2, list.Count);
                Equal(FrameworkBranch.Net35, list[0].Branch);
                Equal(RiskLevel.Safe, list[0].Risk);
                Equal(RiskLevel.Safe, list[1].Risk);
            });
            Run("3.5 在1809用9077基线判脆弱", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net35, RegistryViewLite.Registry64, "Install", 1);
                var files = new FakeFileInspector();
                files.AddFile(fv20, "2.0.50727.8990");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_1809_Server2019);
                Equal("2.0.50727.9077", list[0].RequiredVersion);
                Equal(RiskLevel.Vulnerable, list[0].Risk);
            });
            Run("无 .NET 返回空列表", () =>
            {
                var reg = new FakeNetFxRegistry();
                var files = new FakeFileInspector();
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_22H2);
                Equal(0, list.Count);
            });
            Run("4.6.1 及以下不在影响范围", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 394254); // 4.6.1
                var files = new FakeFileInspector();
                files.AddFile(fv40, "4.6.1.0");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_22H2);
                Equal(0, list.Count);
            });
            Run("【回归】画像不确定时4.8.1用保守基线9366→10011", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 533320); // 4.8.1
                var files = new FakeFileInspector();
                files.AddFile(fv40, "4.8.9366.0"); // 24H2 已修复版本
                // 画像不确定时按 26H2 基线 4.8.10011.0：9366 < 10011 → 判受影响（保守，不漏报）
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win11_24H2_25H2_Server2025, true);
                Equal("4.8.10011.0", list[0].RequiredVersion);
                Equal(RiskLevel.Vulnerable, list[0].Risk);
            });
            Run("【回归】画像确定时4.8.1仍用9366不误报", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 533320);
                var files = new FakeFileInspector();
                files.AddFile(fv40, "4.8.9366.0");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win11_24H2_25H2_Server2025, false);
                Equal("4.8.9366.0", list[0].RequiredVersion);
                Equal(RiskLevel.Safe, list[0].Risk);
            });

            // ---- 双路径/双文件交叉核对（依据现场核查脚本口径：x64+x86 都读、3.5 兼看 System.Web.dll）----
            Run("4.x 双路径：x64 达标但 x86 未达标→判受影响", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 528040);
                var files = new FakeFileInspector();
                files.AddFile(fv40, "4.8.4813.0");
                string sw32 = Path.Combine(_win, "Microsoft.NET", "Framework", "v4.0.30319", "System.Web.dll");
                files.AddFile(sw32, "4.8.4161.0");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_22H2);
                Equal(RiskLevel.Vulnerable, list[0].Risk);
                True(list[0].SecondaryFileReadOk);
                Equal("4.8.4161.0", list[0].VerdictFileVersion);
            });
            Run("4.x 双路径：两侧均达标→Safe 且记录交叉路径", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 528040);
                var files = new FakeFileInspector();
                files.AddFile(fv40, "4.8.4813.0");
                string sw32 = Path.Combine(_win, "Microsoft.NET", "Framework", "v4.0.30319", "System.Web.dll");
                files.AddFile(sw32, "4.8.4813.0");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_22H2);
                Equal(RiskLevel.Safe, list[0].Risk);
                True(list[0].SecondaryFileReadOk);
                Equal(sw32, list[0].SecondaryFilePath);
            });
            Run("3.5 交叉核对：mscorwks 达标但 System.Web.dll 未达标→判受影响", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net35, RegistryViewLite.Registry64, "Install", 1);
                var files = new FakeFileInspector();
                string dir = Path.Combine(_win, "Microsoft.NET", "Framework64", "v2.0.50727");
                files.AddFile(Path.Combine(dir, "mscorwks.dll"), "2.0.50727.9192");
                files.AddFile(Path.Combine(dir, "System.Web.dll"), "2.0.50727.8990");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win11_24H2_25H2_Server2025);
                Equal(RiskLevel.Vulnerable, list[0].Risk);
                True(list[0].SecondaryFileReadOk);
                Equal("2.0.50727.8990", list[0].VerdictFileVersion);
            });
            Run("【回归】3.5 真机案例：System.Web 达基线、mscorwks 滞后→Safe+服务不一致提示", () =>
            {
                // 2016 真机：KB5134786 装后 System.Web=8990（基线）、mscorwks=8987 滞后。
                // CVE 攻击面在 System.Web → 判 Safe；mscorwks 滞后只作提示，不得误报需修复。
                var reg = new FakeNetFxRegistry();
                reg.Set(Net35, RegistryViewLite.Registry64, "Install", 1);
                var files = new FakeFileInspector();
                string dir = Path.Combine(_win, "Microsoft.NET", "Framework64", "v2.0.50727");
                files.AddFile(Path.Combine(dir, "System.Web.dll"), "2.0.50727.8990");
                files.AddFile(Path.Combine(dir, "mscorwks.dll"), "2.0.50727.8987");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_1607_Server2016);
                Equal(RiskLevel.Safe, list[0].Risk);
                // 提示文本含 {0}/{1} 占位符，须按格式化后的串断言（模板串不会出现在 RiskReason 里）。
                True(list[0].RiskReason.Contains(
                        L.Format("fw.mscorwksLag", "2.0.50727.8987", "2.0.50727.8990")),
                    list[0].RiskReason);
            });
            Run("3.5 判定以 System.Web 为准：System.Web 滞后→脆弱（mscorwks 达标不救）", () =>
            {
                var reg = new FakeNetFxRegistry();
                reg.Set(Net35, RegistryViewLite.Registry64, "Install", 1);
                var files = new FakeFileInspector();
                string dir = Path.Combine(_win, "Microsoft.NET", "Framework64", "v2.0.50727");
                files.AddFile(Path.Combine(dir, "System.Web.dll"), "2.0.50727.8987");
                files.AddFile(Path.Combine(dir, "mscorwks.dll"), "2.0.50727.8990");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win10_1607_Server2016);
                Equal(RiskLevel.Vulnerable, list[0].Risk);
                Equal("2.0.50727.8987", list[0].VerdictFileVersion);
            });
            Run("3.5 主判文件缺失：回退交叉路径值保守判定", () =>
            {
                // 新口径：主判=System.Web.dll、交叉=mscorwks.dll。主判缺失时回退到
                // 交叉路径的值（保守），而不是判 Unknown。
                var reg = new FakeNetFxRegistry();
                reg.Set(Net35, RegistryViewLite.Registry64, "Install", 1);
                var files = new FakeFileInspector();
                string dir = Path.Combine(_win, "Microsoft.NET", "Framework64", "v2.0.50727");
                files.AddFile(Path.Combine(dir, "mscorwks.dll"), "2.0.50727.9192");
                var list = new FrameworkDetector(reg, files, _win).Detect(OsProfile.Win11_24H2_25H2_Server2025);
                Equal(RiskLevel.Safe, list[0].Risk);
                True(list[0].SecondaryFileReadOk);
                Equal("2.0.50727.9192", list[0].VerdictFileVersion);
            });
        }

        private static void IisDetectorTests()
        {
            Console.WriteLine("[IIS 检测]");
            Run("IIS+ASP.NET 已注册→有暴露面提示", () =>
            {
                var iis = new FakeIisInspector { Installed = true, AspNetRegistered = true };
                var info = new IisDetector(iis).Detect();
                True(info.IisInstalled); True(info.AspNetRegistered);
                Equal(L.Get("iis.detail.exposed"), info.Detail);
            });
            Run("IIS 未安装→无暴露面", () =>
            {
                var iis = new FakeIisInspector { Installed = false, AspNetRegistered = false };
                var info = new IisDetector(iis).Detect();
                Equal(L.Get("iis.detail.none"), info.Detail);
            });
            Run("N7: DownloadProgressInfo 百分比计算与未知总量", () =>
            {
                var p1 = new DownloadProgressInfo { BytesReceived = 50, TotalBytes = 200 };
                Equal(25, p1.Percent.Value);
                var p2 = new DownloadProgressInfo { BytesReceived = 250, TotalBytes = 200 };
                Equal(100, p2.Percent.Value); // 超出钳制到 100
                var p3 = new DownloadProgressInfo { BytesReceived = 999, TotalBytes = 0 };
                False(p3.Percent.HasValue);
            });
            Run("N5: 已取消的令牌→Acquire 返回专属取消提示", () =>
            {
                var cts = new CancellationTokenSource();
                cts.Cancel();
                var svc = new FixService(new FakeDownloader { CancelOnDownload = true }, new FakeProcessRunner());
                var r = svc.Acquire("https://example.com/pkg.msu", Path.Combine(Path.GetTempPath(), "nemes_cancel.msu"), null, cts.Token);
                False(r.Success);
                Equal(L.Get("fix.cancelled"), r.Message);
            });
            Run("B6: applicationHost.config 含 ASP.NET 处理映射→已挂载", () =>
            {
                string p = Path.Combine(Path.GetTempPath(), "ahc_aspnet.config");
                File.WriteAllText(p,
                    "<configuration><location path=\"Default Web Site\"><system.webServer><handlers>" +
                    "<add name=\"PageHandlerFactory-Integrated-4.0\" path=\"*.aspx\" verb=\"GET,HEAD,POST\" " +
                    "type=\"System.Web.UI.PageHandlerFactory\" preCondition=\"integratedMode,runtimeVersionv4.0\" />" +
                    "</handlers></system.webServer></location></configuration>");
                True(WindowsIisInspector.IsAspNetMappedInConfigFile(p) == true);
                File.Delete(p);
            });
            Run("B6: 配置无 ASP.NET 映射（仅 StaticFile）→未挂载", () =>
            {
                string p = Path.Combine(Path.GetTempPath(), "ahc_nopaspnet.config");
                File.WriteAllText(p,
                    "<configuration><system.webServer><handlers>" +
                    "<add name=\"StaticFile\" path=\"*\" verb=\"GET\" type=\"StaticFileHandler\" />" +
                    "</handlers></system.webServer></configuration>");
                True(WindowsIisInspector.IsAspNetMappedInConfigFile(p) == false);
                File.Delete(p);
            });
            Run("B6: 配置文件缺失→null（无法判定，调用方退回注册表口径）", () =>
            {
                True(WindowsIisInspector.IsAspNetMappedInConfigFile(
                    Path.Combine(Path.GetTempPath(), "ahc_missing_not_exist.config")) == null);
            });
        }

        private static void InstallerTests()
        {
            Console.WriteLine("[安装器]");
            Run("msu 使用 wusa.exe /quiet /norestart", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = 0 };
                string msu = Path.Combine(Path.GetTempPath(), "test_kb.msu");
                File.WriteAllText(msu, "x");
                var r = new Installer(runner).Install(msu, PackageKind.Ms, true);
                True(r.Success);
                True(runner.LastFileName.EndsWith("wusa.exe"));
                True(runner.LastArguments.Contains("/quiet /norestart"));
                True(runner.LastVerbRunAs);
                File.Delete(msu);
            });
            Run("exe 运行时用 /q /norestart", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = 0 };
                string exe = Path.Combine(Path.GetTempPath(), "test_ndp.exe");
                File.WriteAllText(exe, "x");
                var r = new Installer(runner).Install(exe, PackageKind.Runtime, false);
                True(r.Success);
                Equal("/q /norestart", runner.LastArguments);
                False(runner.LastVerbRunAs);
                File.Delete(exe);
            });
            Run("退出码3010→成功需重启", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = 3010 };
                string exe = Path.Combine(Path.GetTempPath(), "t.exe"); File.WriteAllText(exe, "x");
                var r = new Installer(runner).Install(exe, PackageKind.Runtime, false);
                True(r.Success); True(r.RestartRequired);
                File.Delete(exe);
            });
            Run("退出码1641→成功需重启", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = 1641 };
                string exe = Path.Combine(Path.GetTempPath(), "t.exe"); File.WriteAllText(exe, "x");
                var r = new Installer(runner).Install(exe, PackageKind.Runtime, false);
                True(r.Success); True(r.RestartRequired);
                File.Delete(exe);
            });
            Run("退出码1223→用户取消UAC", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = 1223, StartedToReturn = true };
                string exe = Path.Combine(Path.GetTempPath(), "t.exe"); File.WriteAllText(exe, "x");
                var r = new Installer(runner).Install(exe, PackageKind.Runtime, true);
                False(r.Success); Equal(L.Get("install.uacCancel"), r.Message);
                File.Delete(exe);
            });
            Run("退出码1223且进程未启动→仍报用户取消UAC（回归：Started=false 时不得误报启动失败）", () =>
            {
                // 真实 UAC 取消场景：Win32Exception 在 Start 阶段抛出，Started=false、ExitCode=1223
                var runner = new FakeProcessRunner { ExitCodeToReturn = 1223, StartedToReturn = false };
                string exe = Path.Combine(Path.GetTempPath(), "t.exe"); File.WriteAllText(exe, "x");
                var r = new Installer(runner).Install(exe, PackageKind.Runtime, true);
                False(r.Success); Equal(L.Get("install.uacCancel"), r.Message);
                File.Delete(exe);
            });
            Run("退出码2359302→已安装视为成功（回归：离线重复导入不得误报失败）", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = 2359302 };
                string exe = Path.Combine(Path.GetTempPath(), "t.exe"); File.WriteAllText(exe, "x");
                var r = new Installer(runner).Install(exe, PackageKind.Runtime, false);
                // 合并冲突解决后的统一语义：已安装=成功，但提示重启复验（文件可能待重启换入）。
                True(r.Success); True(r.RestartRequired); Equal(L.Get("install.alreadyInstalled"), r.Message);
                File.Delete(exe);
            });
            Run("退出码5→失败", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = 5 };
                string exe = Path.Combine(Path.GetTempPath(), "t.exe"); File.WriteAllText(exe, "x");
                var r = new Installer(runner).Install(exe, PackageKind.Runtime, false);
                False(r.Success);
                File.Delete(exe);
            });
            Run("文件不存在→失败", () =>
            {
                var runner = new FakeProcessRunner();
                var r = new Installer(runner).Install(Path.Combine(Path.GetTempPath(), "nonexistent.msu"), PackageKind.Ms, true);
                False(r.Success);
            });
            Run("FixService 本地文件识别", () =>
            {
                string f = Path.Combine(Path.GetTempPath(), "recognize_test.msu");
                File.WriteAllText(f, "x");
                True(FixService.IsLocalFile(f));
                File.Delete(f);
            });
            Run("FixService URL 识别为远程", () => False(FixService.IsLocalFile("https://example.com/a.msu")));
            Run("FixService 本地导入不复制、目标目录不存在也不报错", () =>
            {
                string src = Path.Combine(Path.GetTempPath(), "nemes_local_src.msu");
                File.WriteAllText(src, "x");
                string dest = Path.Combine(Path.GetTempPath(), "nemes_no_such_dir_" + Guid.NewGuid().ToString("N"), "KB1_Net35.msu");
                var r = new FixService(new FakeDownloader(), new FakeProcessRunner()).Acquire(src, dest, null);
                True(r.Success);
                Equal(Path.GetFullPath(src), r.LocalPath);
                False(File.Exists(dest)); // 不再复制进临时目录
                File.Delete(src);
            });
            Run("退出码 0x80240017→不适用并给原因清单", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = unchecked((int)0x80240017) };
                string msu = Path.Combine(Path.GetTempPath(), "t_na.msu"); File.WriteAllText(msu, "x");
                var r = new Installer(runner).Install(msu, PackageKind.Ms, true);
                False(r.Success);
                Equal(L.Get("install.notApplicable"), r.Message);
                File.Delete(msu);
            });
            Run("退出码 0x240006（2359302）→已安装并提示重启复验", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = 2359302 };
                string msu = Path.Combine(Path.GetTempPath(), "t_ai.msu"); File.WriteAllText(msu, "x");
                var r = new Installer(runner).Install(msu, PackageKind.Ms, true);
                True(r.Success);
                True(r.RestartRequired);
                Equal(L.Get("install.alreadyInstalled"), r.Message);
                File.Delete(msu);
            });
            Run("退出码 0x800F0823→SSU 过旧提示", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = unchecked((int)0x800F0823) };
                string msu = Path.Combine(Path.GetTempPath(), "t_ssu.msu"); File.WriteAllText(msu, "x");
                var r = new Installer(runner).Install(msu, PackageKind.Ms, true);
                False(r.Success);
                Equal(L.Get("install.ssuTooOld"), r.Message);
                File.Delete(msu);
            });
            Run("退出码 0x8007000D→包数据无效排查清单", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = unchecked((int)0x8007000D) };
                string msu = Path.Combine(Path.GetTempPath(), "t_dv.msu"); File.WriteAllText(msu, "x");
                var r = new Installer(runner).Install(msu, PackageKind.Ms, true);
                False(r.Success);
                Equal(L.Get("install.dataInvalid"), r.Message);
                True(r.Message.Contains("0x8007000D"));
                File.Delete(msu);
            });
            Run("退出码 0x80070032→组件存储状态异常处置", () =>
            {
                var runner = new FakeProcessRunner { ExitCodeToReturn = unchecked((int)0x80070032) };
                string msu = Path.Combine(Path.GetTempPath(), "t_ss.msu"); File.WriteAllText(msu, "x");
                var r = new Installer(runner).Install(msu, PackageKind.Ms, true);
                False(r.Success);
                Equal(L.Get("install.storeStateBad"), r.Message);
                True(r.Message.Contains("restorehealth"));
                File.Delete(msu);
            });
            Run("DescribeFailure 解包 TargetInvocationException 露出真因", () =>
            {
                // 后期绑定把 COM 异常包进 TargetInvocationException，外层 Message 无信息量；
                // 解包后必须露出 InnerException 的真因（COMException 时还会带 HRESULT）。
                var inner = new InvalidOperationException("real cause");
                var tie = new System.Reflection.TargetInvocationException(
                    "The invoked target threw an exception.", inner);
                string text = WuaInstaller.DescribeFailure(tie);
                True(text.Contains("real cause"), text);
                False(text.Contains("invoked target"), text);
            });
        }

        private static void ScanAndReportTests()
        {
            Console.WriteLine("[扫描与报告 + 方案生成]");
            var reg = new FakeOsRegistry();
            reg.Values["ProductName"] = "Windows 10 Pro";
            reg.Values["DisplayVersion"] = "22H2";
            reg.Values["CurrentBuild"] = 19045;
            reg.Values["UBR"] = 4000;

            var netfx = new FakeNetFxRegistry();
            netfx.Set(Net4Full, RegistryViewLite.Registry64, "Release", 528040);
            string fv40 = Path.Combine(_win, "Microsoft.NET", "Framework64", "v4.0.30319", "System.Web.dll");
            var files = new FakeFileInspector();
            files.AddFile(fv40, "4.8.4161.0"); // 脆弱

            var service = new ScanService(reg, netfx, files, new FakeIisInspector(), _win);
            ScanSnapshot snap = null;
            Run("端到端扫描成功", () => { snap = service.Scan(); NotNull(snap); });
            Run("扫描识别出漏洞", () => True(snap.HasVulnerability));
            Run("方案生成含正确KB", () =>
            {
                var plans = FixPlanBuilder.Build(snap);
                Equal(2, plans.Count); // .NET 4.8 方案 + IIS 带外方案（列表末尾）
                Equal("5137288", plans[0].KbNumber); // Win10 22H2 4.8
                Equal("4.8.4813.0", plans[0].RequiredVersion);
                Equal(FrameworkBranch.IisOutOfBand, plans[1].Branch);
                Equal("5143583", plans[1].KbNumber); // Win10 22H2 带外
            });
            Run("报告包含关键结论", () =>
            {
                string report = ReportGenerator.Generate(snap);
                True(report.Contains("CVE-2026-142748"));
                True(report.Contains(L.Get("risk.vulnerable")));
                True(report.Contains("System.Web.dll"));
            });
            Run("全 Unknown 快照不得输出安全结论（回归：无法判定 ≠ 安全）", () =>
            {
                var unknownSnap = new ScanSnapshot();
                unknownSnap.Os = new OsInfo();
                unknownSnap.Iis = new IisInfo();
                unknownSnap.Frameworks.Add(new FrameworkInfo
                {
                    Branch = FrameworkBranch.Net48,
                    DisplayName = VersionUtil.DisplayName(FrameworkBranch.Net48),
                    Risk = RiskLevel.Unknown,
                    RiskReason = L.Get("fw.fileReadFail")
                });
                string report2 = ReportGenerator.Generate(unknownSnap);
                False(report2.Contains(L.Get("report.safe")));
                True(report2.Contains(L.Get("report.unknownBranches")));
            });
            Run("安全快照不生成 .NET 方案，但 IIS 带外方案仍提供（build 低于带外基线）", () =>
            {
                var files2 = new FakeFileInspector();
                files2.AddFile(fv40, "4.8.4813.0");
                var snap2 = new ScanService(reg, netfx, files2, new FakeIisInspector(), _win).Scan();
                var plans2 = FixPlanBuilder.Build(snap2);
                Equal(1, plans2.Count);
                Equal(FrameworkBranch.IisOutOfBand, plans2[0].Branch);
                Equal("5143583", plans2[0].KbNumber);
            });
            Run("报告含交叉核对路径行与 KB 核对行", () =>
            {
                string fv40b = Path.Combine(_win, "Microsoft.NET", "Framework64", "v4.0.30319", "System.Web.dll");
                string sw32 = Path.Combine(_win, "Microsoft.NET", "Framework", "v4.0.30319", "System.Web.dll");
                var files3 = new FakeFileInspector();
                files3.AddFile(fv40b, "4.8.4813.0");
                files3.AddFile(sw32, "4.8.4813.0");
                var checker = new FakeKbChecker();
                checker.Installed.Add("5137288");
                var snap3 = new ScanService(Win10_22H2Reg(), NetFx48Reg(), files3,
                    new FakeIisInspector(), _win, null, checker, null).Scan();
                string report = ReportGenerator.Generate(snap3);
                True(report.Contains(L.Get("report.fileVersion2")));
                True(report.Contains(L.Get("report.kbCheck")));
                True(report.Contains("5137288"));
            });
        }

        // ---- 新测试组的公共假数据 ----
        private const string CbsRebootKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
        private const string WuRebootKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
        private const string SessionManagerKey = @"SYSTEM\CurrentControlSet\Control\Session Manager";

        private static FakeOsRegistry Win10_22H2Reg()
        {
            var reg = new FakeOsRegistry();
            reg.Values["ProductName"] = "Windows 10 Pro";
            reg.Values["DisplayVersion"] = "22H2";
            reg.Values["CurrentBuild"] = 19045;
            reg.Values["UBR"] = 4000;
            return reg;
        }

        private static FakeOsRegistry Server2022Reg()
        {
            var reg = new FakeOsRegistry();
            reg.Values["ProductName"] = "Microsoft Windows Server 2022 Standard";
            reg.Values["CurrentBuild"] = 20348;
            reg.Values["UBR"] = 6019;
            return reg;
        }

        private static FakeNetFxRegistry NetFx48Reg(int release = 528040)
        {
            var reg = new FakeNetFxRegistry();
            reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", release);
            return reg;
        }

        private static string Fv40Path()
        {
            return Path.Combine(_win, "Microsoft.NET", "Framework64", "v4.0.30319", "System.Web.dll");
        }

        private static FakeFileInspector Files48(string version)
        {
            var files = new FakeFileInspector();
            files.AddFile(Fv40Path(), version);
            return files;
        }

        private static void RebootDetectorTests()
        {
            Console.WriteLine("[重启检测]");
            Run("无信号→无待重启", () =>
            {
                var info = new RebootDetector(new FakeRebootSignalReader()).Detect();
                False(info.RebootPending);
                Equal(0, info.Signals.Count);
            });
            Run("CBS 信号命中→待重启且列出信号", () =>
            {
                var r = new FakeRebootSignalReader();
                r.Keys.Add(CbsRebootKey);
                var info = new RebootDetector(r).Detect();
                True(info.RebootPending);
                Equal(1, info.Signals.Count);
                Equal(L.Get("reboot.signal.cbs"), info.Signals[0]);
            });
            Run("三信号全命中→全部列出", () =>
            {
                var r = new FakeRebootSignalReader();
                r.Keys.Add(CbsRebootKey);
                r.Keys.Add(WuRebootKey);
                r.KeyValues.Add(SessionManagerKey + "|PendingFileRenameOperations");
                var info = new RebootDetector(r).Detect();
                True(info.RebootPending);
                Equal(3, info.Signals.Count);
            });
            Run("残留判定策略：早于开机-裕量→残留；裕量内/晚于开机→非残留", () =>
            {
                DateTime boot = new DateTime(2026, 12, 16, 7, 0, 0, DateTimeKind.Utc);
                True(RebootPendingPolicy.IsStaleRename(boot.AddDays(-1), boot));
                // 边界：写入 + 裕量 恰等于开机 → 不判残留（保守）
                False(RebootPendingPolicy.IsStaleRename(
                    boot.Subtract(RebootPendingPolicy.StaleMargin), boot));
                // 开机前 1 分钟写入（裕量 5 分钟内）→ 不判残留
                False(RebootPendingPolicy.IsStaleRename(boot.AddMinutes(-1), boot));
                // 本次会话内写入 → 非残留
                False(RebootPendingPolicy.IsStaleRename(boot.AddHours(1), boot));
            });
            Run("【现场】仅 PFR 且键写入早于本次开机→判残留，不降级结论", () =>
            {
                var r = new FakeRebootSignalReader();
                r.KeyValues.Add(SessionManagerKey + "|PendingFileRenameOperations");
                DateTime boot = new DateTime(2026, 12, 16, 7, 0, 0, DateTimeKind.Utc);
                r.KeyLastWrites[SessionManagerKey] = boot.AddDays(-1);
                var info = new RebootDetector(r, () => boot).Detect();
                False(info.RebootPending);
                True(info.PfrPresent);
                True(info.PfrStale);
                Equal("stale", info.PfrReason);
                Equal(0, info.Signals.Count);
            });
            Run("【现场】仅 PFR 且键写入不早于开机→仍计待重启", () =>
            {
                var r = new FakeRebootSignalReader();
                r.KeyValues.Add(SessionManagerKey + "|PendingFileRenameOperations");
                DateTime boot = new DateTime(2026, 12, 16, 7, 0, 0, DateTimeKind.Utc);
                r.KeyLastWrites[SessionManagerKey] = boot.AddHours(1);
                var info = new RebootDetector(r, () => boot).Detect();
                True(info.RebootPending);
                False(info.PfrStale);
                Equal("writtenAfterBoot", info.PfrReason);
            });
            Run("【保守】仅 PFR 但时间不可得（探针失败/无开机时间）→仍计待重启", () =>
            {
                var r = new FakeRebootSignalReader();
                r.KeyValues.Add(SessionManagerKey + "|PendingFileRenameOperations");
                var noBoot = new RebootDetector(r).Detect();
                True(noBoot.RebootPending);
                False(noBoot.PfrStale);
                Equal("probeUnavailable", noBoot.PfrReason);
                r.KeyLastWrites[SessionManagerKey] = DateTime.UtcNow.AddDays(-1);
                var noBootTime = new RebootDetector(r, () => null).Detect();
                True(noBootTime.RebootPending);
                False(noBootTime.PfrStale);
                Equal("probeUnavailable", noBootTime.PfrReason);
            });
            Run("【透明度】PFR 计入待重启时报告输出判定明细与条目样本", () =>
            {
                var r = new FakeRebootSignalReader();
                r.KeyValues.Add(SessionManagerKey + "|PendingFileRenameOperations");
                DateTime boot = new DateTime(2026, 12, 22, 7, 0, 0, DateTimeKind.Utc);
                r.KeyLastWrites[SessionManagerKey] = boot.AddHours(1);
                r.MultiStrings[SessionManagerKey + "|PendingFileRenameOperations"] = new[]
                {
                    @"C:\Windows\System32\someagent.dll",
                    @"C:\Windows\System32\someagent.exe",
                };
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, r, null, null, null, null, () => boot).Scan();
                True(snap.Reboot.RebootPending);
                Equal("writtenAfterBoot", snap.Reboot.PfrReason);
                Equal(2, snap.Reboot.PfrEntries.Count);
                string report = ReportGenerator.Generate(snap);
                // 报告行是 L.Format 成品：按同参数重建期望（含 {0} 的模板不能直接 Contains）
                string expectDetail = L.Format("report.reboot.pfrDetail",
                    L.Get("reboot.reason.writtenAfterBoot"), "2026-12-22 08:00Z", "2026-12-22 07:00Z");
                True(report.Contains(expectDetail));
                True(report.Contains("someagent.dll"));
            });
            Run("【PFR 关联性】条目全为 .NET 无关路径→报告输出直接证据提示", () =>
            {
                // 现场案例：spooler V4 驱动目录条目（WIN-BC4AB07NBOV，与 .NET 无关）
                var r = new FakeRebootSignalReader();
                r.KeyValues.Add(SessionManagerKey + "|PendingFileRenameOperations");
                DateTime boot = new DateTime(2026, 12, 11, 7, 30, 0, DateTimeKind.Utc);
                r.KeyLastWrites[SessionManagerKey] = boot.AddDays(4);
                r.MultiStrings[SessionManagerKey + "|PendingFileRenameOperations"] = new[]
                {
                    @"\??\C:\Windows\system32\spool\V4Dirs\1CAB2277\69b8a4a.BUD",
                    @"\??\C:\Windows\system32\spool\V4Dirs\1CAB2277\pdc.xml",
                };
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, r, null, null, null, null, () => boot).Scan();
                Equal(false, snap.Reboot.PfrTouchesNet);
                string report = ReportGenerator.Generate(snap);
                True(report.Contains(L.Get("reboot.pfrNonNetNote")));

                // 对照：条目涉及 .NET 路径 → 不输出该提示
                var r2 = new FakeRebootSignalReader();
                r2.KeyValues.Add(SessionManagerKey + "|PendingFileRenameOperations");
                r2.KeyLastWrites[SessionManagerKey] = boot.AddDays(4);
                r2.MultiStrings[SessionManagerKey + "|PendingFileRenameOperations"] = new[]
                {
                    @"\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
                };
                var snap2 = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, r2, null, null, null, null, () => boot).Scan();
                Equal(true, snap2.Reboot.PfrTouchesNet);
                False(ReportGenerator.Generate(snap2).Contains(L.Get("reboot.pfrNonNetNote")));
            });
            Run("【权威优先】CBS 命中 + PFR 残留→仍判待重启", () =>
            {
                var r = new FakeRebootSignalReader();
                r.Keys.Add(CbsRebootKey);
                r.KeyValues.Add(SessionManagerKey + "|PendingFileRenameOperations");
                DateTime boot = new DateTime(2026, 12, 16, 7, 0, 0, DateTimeKind.Utc);
                r.KeyLastWrites[SessionManagerKey] = boot.AddDays(-1);
                var info = new RebootDetector(r, () => boot).Detect();
                True(info.RebootPending);
                True(info.PfrStale);
                Equal(1, info.Signals.Count); // 仅 CBS；残留 PFR 不列出
            });
            Run("【回归】版本达标+待重启→AwaitingReboot，报告不宣告已修复", () =>
            {
                var r = new FakeRebootSignalReader();
                r.Keys.Add(CbsRebootKey);
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, r, null, null).Scan();
                False(snap.HasVulnerability);
                True(snap.AwaitingReboot);
                string report = ReportGenerator.Generate(snap);
                True(report.Contains(L.Get("report.section.reboot")));
                True(report.Contains(L.Get("report.reboot.pending")));
                True(report.Contains(L.Get("report.conclusion.rebootPending")));
            });
            Run("【回归】版本达标+无待重启→AwaitingReboot 为假", () =>
            {
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, new FakeRebootSignalReader(), null, null).Scan();
                False(snap.AwaitingReboot);
                True(ReportGenerator.Generate(snap).Contains(L.Get("report.reboot.none")));
            });
            Run("未注入重启读取器→快照 Reboot 为 null 且报告省略该节", () =>
            {
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win).Scan();
                IsNull(snap.Reboot);
                False(ReportGenerator.Generate(snap).Contains(L.Get("report.section.reboot")));
            });
        }

        private static void KbCrossCheckTests()
        {
            Console.WriteLine("[KB 交叉核对]");
            Run("受影响分支：KB 显示已安装但版本未达标→异常提示", () =>
            {
                var checker = new FakeKbChecker();
                checker.Installed.Add("5137288");
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4161.0"),
                    new FakeIisInspector(), _win, null, checker, null).Scan();
                var f = snap.Frameworks[0];
                Equal("5137288", f.KbNumber);
                Equal(KbInstallState.Installed, f.KbState);
                Equal(L.Get("kb.note.installedButVulnerable"), f.KbNote);
            });
            Run("已修复分支：版本达标但查无 KB→替代解释提示", () =>
            {
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, null, new FakeKbChecker(), null).Scan();
                var f = snap.Frameworks[0];
                Equal(KbInstallState.NotFound, f.KbState);
                Equal(L.Get("kb.note.safeButNotFound"), f.KbNote);
            });
            Run("KB 已安装且版本达标→无提示", () =>
            {
                var checker = new FakeKbChecker();
                checker.Installed.Add("5137288");
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, null, checker, null).Scan();
                Equal(KbInstallState.Installed, snap.Frameworks[0].KbState);
                IsNull(snap.Frameworks[0].KbNote);
            });
            Run("未注入核对器→NotChecked 且不产生备注", () =>
            {
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4161.0"),
                    new FakeIisInspector(), _win).Scan();
                Equal(KbInstallState.NotChecked, snap.Frameworks[0].KbState);
                IsNull(snap.Frameworks[0].KbNote);
            });
            Run("WUA 不可用→CheckFailed，绝不误判为未安装", () =>
            {
                var checker = new FakeKbChecker { FailAll = true };
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, null, checker, null).Scan();
                Equal(KbInstallState.CheckFailed, snap.Frameworks[0].KbState);
                Equal(L.Get("kb.note.checkFailed"), snap.Frameworks[0].KbNote);
                Equal(RiskLevel.Safe, snap.Frameworks[0].Risk); // 判定不受 KB 核对影响
            });
            Run("安装时间进入报告", () =>
            {
                var checker = new FakeKbChecker();
                checker.Installed.Add("5137288");
                checker.Dates["5137288"] = new DateTime(2026, 12, 11, 0, 0, 0, DateTimeKind.Utc);
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, null, checker, null).Scan();
                string report = ReportGenerator.Generate(snap);
                True(report.Contains("2026-12-11"));
                True(report.Contains(L.Get("kb.state.installed")));
            });
        }

        private static void AspNetConfigTests()
        {
            Console.WriteLine("[ASP.NET 配置姿态]");
            string webConfig = Path.Combine(_win, "Microsoft.NET", "Framework64", "v4.0.30319", "Config", "web.config");
            string appHost = Path.Combine(_win, "System32", "inetsrv", "config", "applicationHost.config");

            Run("解析机器级 web.config：开关与 cookieless", () =>
            {
                var reader = new FakeFileTextReader();
                reader.Files[webConfig] =
                    "<configuration><system.web><sessionState cookieless=\"true\" /></system.web>" +
                    "<runtime><AppContextSwitchOverrides value=\"Switch.System.IO.UseLegacyPathHandling=false\" /></runtime></configuration>";
                var info = new AspNetConfigInspector(reader, _win).Inspect();
                True(info.Checked);
                Equal(LegacyPathHandlingState.Disabled, info.LegacyPathHandling);
                Equal(CookielessState.Enabled, info.Cookieless);
                True(info.Lines.Count > 0);
            });
            Run("无开关声明→NotSet / Disabled（默认口径）", () =>
            {
                var reader = new FakeFileTextReader();
                reader.Files[webConfig] = "<configuration></configuration>";
                var info = new AspNetConfigInspector(reader, _win).Inspect();
                True(info.Checked);
                Equal(LegacyPathHandlingState.NotSet, info.LegacyPathHandling);
                Equal(CookielessState.Disabled, info.Cookieless);
            });
            Run("全部不可读→Checked=false 且给出口径说明", () =>
            {
                var info = new AspNetConfigInspector(new FakeFileTextReader(), _win).Inspect();
                False(info.Checked);
                False(info.AppHostChecked);
                Equal(1, info.Lines.Count);
                Equal(L.Get("config.unreadable"), info.Lines[0]);
            });
            Run("applicationHost.config 可读→应用池统计", () =>
            {
                var reader = new FakeFileTextReader();
                reader.Files[webConfig] = "<configuration></configuration>";
                reader.Files[appHost] =
                    "<configuration><system.applicationHost><applicationPools>" +
                    "<add name=\"DefaultAppPool\" managedRuntimeVersion=\"v4.0\" />" +
                    "<add name=\"DocRpt\" managedRuntimeVersion=\"\" />" +
                    "</applicationPools></system.applicationHost></configuration>";
                var info = new AspNetConfigInspector(reader, _win).Inspect();
                True(info.AppHostChecked);
                Equal(2, info.AppPoolCount);
                Equal(1, info.NoManagedCodePoolCount);
            });
            Run("【105519 前提】.js 托管处理器 + 站点静态 machineKey + 旧算法 + Forms 全检出", () =>
            {
                var reader = new FakeFileTextReader();
                reader.Files[webConfig] =
                    "<configuration><system.web><authentication mode=\"Forms\" loginUrl=\"login.aspx\" />" +
                    "<compilation compatibilityMode=\"Framework20SP1\" /></system.web></configuration>";
                reader.Files[appHost] =
                    "<configuration><system.applicationHost><applicationPools><add name=\"P\" managedRuntimeVersion=\"v4.0\" /></applicationPools>" +
                    "<location path=\"Default Web Site\" overrideModeInherited=\"true\"><system.webServer><handlers>" +
                    "<add name=\"JavaScript\" path=\"*.js\" verb=\"*\" type=\"System.Web.StaticFileHandler\" />" +
                    "</handlers></system.webServer></location></system.applicationHost>" +
                    "<sites><site name=\"Default Web Site\" id=\"1\"><application path=\"/\" applicationPool=\"P\">" +
                    "<virtualDirectory path=\"/\" physicalPath=\"D:\\sites\\app1\" /></application></site></sites></configuration>";
                string siteConfig = Path.Combine("D:\\sites\\app1", "web.config"); // 与生产代码同一构造，跨平台分隔符一致
                reader.Files[siteConfig] =
                    "<configuration><system.web><machineKey validationKey=\"4F2A1C...\" decryptionKey=\"9E7B3D...\" validation=\"SHA1\" />" +
                    "</system.web></configuration>";
                var info = new AspNetConfigInspector(reader, _win).Inspect();
                True(info.FormsAuthDetected);
                Equal("Framework20SP1", info.CompatibilityMode);
                Equal(1, info.ManagedStaticHandlers.Count);
                True(info.ManagedStaticHandlers[0].StartsWith("*.js -> System.Web."));
                True(info.StaticMachineKeyDetected);
                Equal(1, info.StaticMachineKeyLocations.Count);
                string joined = string.Join("|", info.Lines.ToArray());
                // 注意：报告行是 L.Format 后的成品，断言需按同参数重建（不能拿含 {0} 的模板去 Contains）
                True(joined.Contains(L.Format("config.105519.handlersFound",
                    string.Join(", ", info.ManagedStaticHandlers.ToArray()))));
                True(joined.Contains(L.Format("config.105519.machineKeyFound",
                    string.Join(", ", info.StaticMachineKeyLocations.ToArray()))));
                True(joined.Contains(L.Format("config.105519.compat", "Framework20SP1")));
                // 安全口径：报告行里绝不出现密钥值本体
                False(joined.Contains("4F2A1C"));
            });
            Run("【105519 前提】AutoGenerate machineKey 不算静态密钥；无落点时给否定行", () =>
            {
                var reader = new FakeFileTextReader();
                reader.Files[webConfig] = "<configuration></configuration>";
                reader.Files[appHost] =
                    "<configuration><system.applicationHost><handlers>" +
                    "<add name=\"StaticFile\" path=\"*.static\" verb=\"*\" type=\"System.Web.RightClick.InsertableHandler\" />" +
                    "</handlers><applicationPools><add name=\"P\" managedRuntimeVersion=\"v4.0\" /></applicationPools></system.applicationHost></configuration>";
                string machineKeyWeb = Path.Combine(_win, "Microsoft.NET", "Framework64", "v4.0.30319", "Config", "web.config");
                reader.Files[machineKeyWeb] =
                    "<configuration><system.web><machineKey validationKey=\"AutoGenerate,IsolateApps\" decryptionKey=\"AutoGenerate,IsolateApps\" />" +
                    "</system.web></configuration>";
                var info = new AspNetConfigInspector(reader, _win).Inspect();
                False(info.StaticMachineKeyDetected);
                Equal(1, info.ManagedStaticHandlers.Count); // *.static 也是托管处理器映射
                string joined = string.Join("|", info.Lines.ToArray());
                True(joined.Contains(L.Get("config.105519.machineKeyNone")));
            });
            Run("IisDetector 仅在 ASP.NET 已注册时做姿态检查", () =>
            {
                var iisFake = new FakeIisInspector { Installed = true, AspNetRegistered = false };
                var inspector = new AspNetConfigInspector(new FakeFileTextReader(), _win);
                var info = new IisDetector(iisFake, inspector).Detect();
                IsNull(info.Config);
                var info2 = new IisDetector(new FakeIisInspector(), inspector).Detect();
                NotNull(info2.Config);
            });
            Run("【WAF】未部署→notInstalled 行", () =>
            {
                var info = new NemesiisWafInspector(new FakeFileTextReader(), _win, "C:\\PF", "C:\\PD").Inspect();
                False(info.Installed);
                IsNull(info.Enabled);
                Equal(1, info.Lines.Count);
                Equal(L.Get("waf.notInstalled"), info.Lines[0]);
            });
            Run("【WAF】已部署启用 strict + 注册齐全", () =>
            {
                var reader = new FakeFileTextReader();
                string dir = Path.Combine("C:\\PF", "nemesiis-waf");
                reader.ExistsOnly.Add(Path.Combine(dir, "nemesiis_waf_x64.dll"));
                reader.Files[Path.Combine(dir, "nemesiis_waf.ini")] = "[nemesiis_waf]\nenabled=1\nnemesiis_mode=strict\n";
                reader.Files[Path.Combine(_win, "System32", "inetsrv", "config", "applicationHost.config")] =
                    "<configuration><system.applicationHost><globalModules>" +
                    "<add name=\"NemesIISWaf64\" image=\"C:\\Program Files\\nemesiis-waf\\nemesiis_waf_x64.dll\" />" +
                    "</globalModules></system.applicationHost>" +
                    "<location path=\"\" overrideMode=\"Allow\"><system.webServer><modules>" +
                    "<add name=\"NemesIISWaf64\" />" +
                    "</modules></system.webServer></location></configuration>";
                var info = new NemesiisWafInspector(reader, _win, "C:\\PF", "C:\\PD").Inspect();
                True(info.Installed);
                Equal(true, info.Enabled);
                Equal("strict", info.Mode);
                True(info.Registered == true);
                Equal(1, info.Lines.Count);
                True(info.Lines[0].Contains(L.Format("waf.installedEnabled", "strict", L.Get("text.yes"))));
            });
            Run("【WAF】enabled=0 紧急旁路 + 未注册", () =>
            {
                var reader = new FakeFileTextReader();
                string dir = Path.Combine("C:\\PF", "nemesiis-waf");
                reader.ExistsOnly.Add(Path.Combine(dir, "nemesiis_waf_x86.dll"));
                reader.Files[Path.Combine(dir, "nemesiis_waf.ini")] = "enabled=0\nnemesiis_mode=observe_quotes\n";
                var info = new NemesiisWafInspector(reader, _win, "C:\\PF", "C:\\PD").Inspect();
                True(info.Installed);
                Equal(false, info.Enabled);
                False(info.Registered == true);
                Equal(L.Get("waf.bypassed"), info.Lines[0]);
            });
            Run("【WAF】已部署但未注册→无防护警示；配置不可读→注册状态标未知", () =>
            {
                // 现场案例（WIN-E58SGBDQ5DB）：DLL/ini 就位但 appcmd 注册未落地
                var reader = new FakeFileTextReader();
                string dir = Path.Combine("C:\\PF", "nemesiis-waf");
                reader.ExistsOnly.Add(Path.Combine(dir, "nemesiis_waf_x64.dll"));
                reader.Files[Path.Combine(dir, "nemesiis_waf.ini")] = "enabled=1\nnemesiis_mode=strict\n";
                // applicationHost.config 可读但不含 WAF 注册
                reader.Files[Path.Combine(_win, "System32", "inetsrv", "config", "applicationHost.config")] =
                    "<configuration><system.applicationHost><applicationPools><add name=\"P\" /></applicationPools></system.applicationHost></configuration>";
                var info = new NemesiisWafInspector(reader, _win, "C:\\PF", "C:\\PD").Inspect();
                True(info.Installed);
                False(info.Registered == true);
                string joined = string.Join("|", info.Lines.ToArray());
                True(joined.Contains(L.Get("waf.notRegistered")));

                // applicationHost.config 不可读 → 注册状态"未知"，不得误报"否"
                var reader2 = new FakeFileTextReader();
                reader2.ExistsOnly.Add(Path.Combine(dir, "nemesiis_waf_x64.dll"));
                reader2.Files[Path.Combine(dir, "nemesiis_waf.ini")] = "enabled=1\n";
                var info2 = new NemesiisWafInspector(reader2, _win, "C:\\PF", "C:\\PD").Inspect();
                IsNull(info2.Registered);
                True(string.Join("|", info2.Lines.ToArray()).Contains(L.Get("waf.regUnknown")));
                False(string.Join("|", info2.Lines.ToArray()).Contains(L.Get("waf.notRegistered")));
            });
            Run("【WAF】审计日志计数与最近拦截时间", () =>
            {
                var reader = new FakeFileTextReader();
                string dir = Path.Combine("C:\\PF", "nemesiis-waf");
                reader.ExistsOnly.Add(Path.Combine(dir, "nemesiis_waf_x64.dll"));
                reader.Files[Path.Combine(dir, "nemesiis_waf.ini")] = "enabled=1\nnemesiis_mode=strict\n";
                reader.Files[Path.Combine("C:\\PD", "nemesiis-waf", "audit.jsonl")] =
                    "{\"@timestamp\":\"2026-12-19T01:00:00.000Z\",\"action\":\"BLOCK\",\"rule_id\":\"nemesiis-2-dot-traversal\"}\n" +
                    "{\"@timestamp\":\"2026-12-19T02:00:00.000Z\",\"action\":\"DETECT\",\"rule_id\":\"nemesiis-3-observe\"}\n" +
                    "{\"@timestamp\":\"2026-12-20T03:30:00.000Z\",\"action\":\"BLOCK\",\"rule_id\":\"nemesiis-0-codegen-breakout\"}\n";
                var info = new NemesiisWafInspector(reader, _win, "C:\\PF", "C:\\PD").Inspect();
                Equal(2, info.BlockCount);
                Equal(1, info.DetectCount);
                Equal("2026-12-20T03:30:00.000Z", info.LastBlockAt);
                True(info.Lines[1].Contains(L.Format("waf.audit", 2, 1, "2026-12-20T03:30:00.000Z")));
            });
            Run("【WAF】安装根多候选：注入根命中即判已部署（32 位进程/非常规安装兜底）", () =>
            {
                var reader = new FakeFileTextReader();
                // 键用 Path.Combine 构造，与检查器内部一致（跨平台分隔符）
                string wafDir = Path.Combine("C:\\pf86", "nemesiis-waf");
                reader.ExistsOnly.Add(Path.Combine(wafDir, "nemesiis_waf_x86.dll"));
                reader.Files[Path.Combine(wafDir, "nemesiis_waf.ini")] = "enabled=1\nnemesiis_mode=strict\n";
                // 主候选（C:\PF）为空，额外候选命中 → 仍判已部署
                var info = new NemesiisWafInspector(reader, _win, "C:\\PF", "C:\\PD",
                    new[] { @"C:\pf86" }).Inspect();
                True(info.Installed);
                Equal(true, info.Enabled);
                Equal("strict", info.Mode);
                // 全候选落空 → 未部署
                var none = new NemesiisWafInspector(new FakeFileTextReader(), _win, "C:\\PF", "C:\\PD",
                    new[] { @"C:\pf-other" }).Inspect();
                False(none.Installed);
            });
            Run("【停服结论】受影响 + 停服画像→缓解/升级措辞，不要求安装更新", () =>
            {
                // 现场案例（2008 R2/2012 R2）：分支备注"无官方补丁"而总体结论却要求"安装更新"——矛盾指令
                var reg = new FakeOsRegistry();
                reg.Values["ProductName"] = "Windows Server 2012 R2 Datacenter";
                reg.Values["CurrentBuild"] = 9600;
                var snap = new ScanService(reg, NetFx48Reg(), Files48("4.7.3062.0"),
                    new FakeIisInspector(), _win, null, null, null).Scan();
                True(snap.HasVulnerability);
                Equal(OsProfile.LegacyUnsupported, snap.Os.Profile);
                string report = ReportGenerator.Generate(snap);
                True(report.Contains(L.Get("report.vulnerableEol")));
                False(report.Contains(L.Get("report.vulnerable")));
                // 对照组：受支持画像的受影响分支仍用原措辞（要求安装更新）
                var snap2 = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.7.3062.0"),
                    new FakeIisInspector(), _win, null, null, null).Scan();
                True(snap2.HasVulnerability);
                string report2 = ReportGenerator.Generate(snap2);
                True(report2.Contains(L.Get("report.vulnerable")));
                False(report2.Contains(L.Get("report.vulnerableEol")));
            });
            Run("【WAF】端到端：缓解层状态进入报告", () =>
            {
                var reader = new FakeFileTextReader();
                reader.Files[webConfig] = "<configuration></configuration>";
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, null, null, reader).Scan();
                NotNull(snap.Waf);
                string report = ReportGenerator.Generate(snap);
                True(report.Contains(L.Get("report.section.waf")));
                True(report.Contains(L.Get("waf.notInstalled")));
            });
            Run("【WAF 导出】合成清单 happy path：全量落盘 + 出处记录", () =>
            {
                byte[] a = System.Text.Encoding.UTF8.GetBytes("hello waf");
                byte[] b = System.Text.Encoding.UTF8.GetBytes("second file");
                var manifest = new[]
                {
                    new WafManifestEntry { RelativePath = @"bin\a.dll", Sha256 = WafPackageExporter.ComputeSha256(a), Size = a.Length },
                    new WafManifestEntry { RelativePath = @"scripts\b.bat", Sha256 = WafPackageExporter.ComputeSha256(b), Size = b.Length },
                };
                var resources = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase)
                {
                    { "bin/a.dll", a }, { "scripts/b.bat", b },
                };
                string target = Path.Combine(Path.GetTempPath(), "waf-export-ok-" + Guid.NewGuid().ToString("N"));
                var r = WafPackageExporter.Export(resources, target, false, manifest);
                True(r.Success);
                True(File.Exists(Path.Combine(target, @"bin\a.dll")));
                True(File.Exists(Path.Combine(target, @"scripts\b.bat")));
                string prov = File.ReadAllText(Path.Combine(target, "PROVENANCE.txt"));
                True(prov.Contains(WafManifest.Version));
                True(prov.Contains(manifest[0].Sha256));
                Directory.Delete(target, true);
            });
            Run("【WAF 导出】篡改一字节→两阶段拒绝且不留半套包", () =>
            {
                byte[] a = System.Text.Encoding.UTF8.GetBytes("hello waf");
                byte[] tampered = System.Text.Encoding.UTF8.GetBytes("hello waf!"); // hash 不同
                var manifest = new[]
                {
                    new WafManifestEntry { RelativePath = @"bin\a.dll", Sha256 = WafPackageExporter.ComputeSha256(a), Size = a.Length },
                    new WafManifestEntry { RelativePath = @"bin\b.dll", Sha256 = WafPackageExporter.ComputeSha256(a), Size = a.Length },
                };
                var resources = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase)
                {
                    { "bin/a.dll", a }, { "bin/b.dll", tampered },
                };
                string target = Path.Combine(Path.GetTempPath(), "waf-export-bad-" + Guid.NewGuid().ToString("N"));
                var r = WafPackageExporter.Export(resources, target, false, manifest);
                False(r.Success);
                True(string.Join("|", r.Lines.ToArray()).Contains("b.dll"));
                // 两阶段：校验失败发生在落盘前 → 目标目录不应被创建（第一条合法文件也不写）
                False(Directory.Exists(target));
            });
            Run("【WAF 导出】.bat 的 LF/CRLF 两种形均通过校验，导出统一 CRLF", () =>
            {
                // 清单以 LF 规范形记录（仓库 blob 形）
                string lf = "echo hello\r\necho world\r\n".Replace("\r\n", "\n");
                byte[] lfBytes = System.Text.Encoding.UTF8.GetBytes(lf);
                byte[] crlfBytes = System.Text.Encoding.UTF8.GetBytes(lf.Replace("\n", "\r\n"));
                var manifest = new[]
                {
                    new WafManifestEntry { RelativePath = @"scripts\x.bat", Sha256 = WafPackageExporter.ComputeSha256(lfBytes), Size = lfBytes.Length },
                };

                // CRLF 形资源（构建机 checkout 转换后的形态）→ 通过校验
                var resCrlf = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase) { { "scripts/x.bat", crlfBytes } };
                string t1 = Path.Combine(Path.GetTempPath(), "waf-crlf-" + Guid.NewGuid().ToString("N"));
                var r1 = WafPackageExporter.Export(resCrlf, t1, false, manifest);
                True(r1.Success);
                // 导出物统一 CRLF（老 cmd.exe 兼容，尤其 2008 R2）
                byte[] out1 = File.ReadAllBytes(Path.Combine(t1, @"scripts\x.bat"));
                True(out1.Length == crlfBytes.Length);
                for (int i = 0; i < out1.Length; i++) True(out1[i] == crlfBytes[i]);
                Directory.Delete(t1, true);

                // LF 形资源（仓库 blob 形）→ 同样通过
                var resLf = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase) { { "scripts/x.bat", lfBytes } };
                string t2 = Path.Combine(Path.GetTempPath(), "waf-lf-" + Guid.NewGuid().ToString("N"));
                var r2 = WafPackageExporter.Export(resLf, t2, false, manifest);
                True(r2.Success);
                byte[] out2 = File.ReadAllBytes(Path.Combine(t2, @"scripts\x.bat"));
                True(out2.Length == crlfBytes.Length); // 仍写出 CRLF
                Directory.Delete(t2, true);

                // 内容篡改（非行尾差异）仍然拦截
                byte[] tampered = System.Text.Encoding.UTF8.GetBytes(lf.Replace("hello", "haxxo"));
                var resBad = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase) { { "scripts/x.bat", tampered } };
                string t3 = Path.Combine(Path.GetTempPath(), "waf-bad-" + Guid.NewGuid().ToString("N"));
                False(WafPackageExporter.Export(resBad, t3, false, manifest).Success);
                False(Directory.Exists(t3));
            });
            Run("【WAF 导出】资源缺失 / 目录已存在 / 路径穿越条目均拒绝", () =>
            {
                byte[] a = System.Text.Encoding.UTF8.GetBytes("x");
                var ok = new[] { new WafManifestEntry { RelativePath = @"a.dll", Sha256 = WafPackageExporter.ComputeSha256(a), Size = a.Length } };
                var resources = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase) { { "a.dll", a } };

                // 资源缺失
                string t1 = Path.Combine(Path.GetTempPath(), "waf-miss-" + Guid.NewGuid().ToString("N"));
                var missManifest = new[] { new WafManifestEntry { RelativePath = @"zz.dll", Sha256 = "00", Size = 1 } };
                False(WafPackageExporter.Export(resources, t1, false, missManifest).Success);
                False(Directory.Exists(t1));

                // 目录已存在且不覆盖
                string t2 = Path.Combine(Path.GetTempPath(), "waf-exists-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(t2);
                False(WafPackageExporter.Export(resources, t2, false, ok).Success);
                // overwrite=true 时成功
                True(WafPackageExporter.Export(resources, t2, true, ok).Success);
                Directory.Delete(t2, true);

                // 路径穿越条目（防御性：清单是常量，导出器仍拒绝）
                var evil = new[] { new WafManifestEntry { RelativePath = @"..\evil.dll", Sha256 = "00", Size = 1 } };
                False(WafPackageExporter.Export(resources, Path.Combine(Path.GetTempPath(), "waf-evil"), false, evil).Success);
            });
            Run("端到端：配置姿态进入报告（IIS 节）", () =>
            {
                var reader = new FakeFileTextReader();
                reader.Files[webConfig] = "<configuration></configuration>";
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, null, null, reader).Scan();
                NotNull(snap.Iis.Config);
                string report = ReportGenerator.Generate(snap);
                True(report.Contains(L.Get("report.aspnetConfig")));
                True(report.Contains(L.Get("config.scopeNote")));
            });
        }

        private static void RelatedAdvisoriesTests()
        {
            Console.WriteLine("[关联漏洞提示]");
            Run("未安装 IIS→不生成提示", () =>
            {
                Equal(0, RelatedAdvisories.For(OsProfile.Server2022, false, null, true).Count);
            });
            Run("全画像带外 KB 映射（含已核实条目；共用画像按客户端/服务器拆分）", () =>
            {
                Equal("5143581", OobKbOf(OsProfile.Win10_1607_Server2016, false));
                Equal("5143582", OobKbOf(OsProfile.Win10_1809_Server2019, false));
                Equal("5143583", OobKbOf(OsProfile.Win10_21H2, false));
                Equal("5143583", OobKbOf(OsProfile.Win10_22H2, false));
                Equal("5143584", OobKbOf(OsProfile.Server2022, true));
                // 关键拆分：同一 26100 段画像，Server 2025 → KB5143580；Win11 24H2/25H2 客户端 → KB5143579
                Equal("5143580", OobKbOf(OsProfile.Win11_24H2_25H2_Server2025, true));
                Equal("5143579", OobKbOf(OsProfile.Win11_24H2_25H2_Server2025, false));
                Equal("5143578", OobKbOf(OsProfile.Win11_26H1, false));
                Equal("5143579", OobKbOf(OsProfile.Win11_26H2, false));
                IsNull(OobKbOf(OsProfile.Win11_21H2, false));
                IsNull(OobKbOf(OsProfile.Win11_22H2, false));
                IsNull(OobKbOf(OsProfile.Win11_23H2, false));
                IsNull(OobKbOf(OsProfile.LegacyUnsupported, false));
                IsNull(OobKbOf(OsProfile.Unknown, false));
            });
            Run("三条提示齐全且 105519 排第一", () =>
            {
                var list = RelatedAdvisories.For(OsProfile.Server2022, true, null, true);
                Equal(3, list.Count);
                Equal("CVE-2026-105519", list[0].CveId);
                Equal("CVE-2026-145705", list[1].CveId);
                Equal("CVE-2026-118158", list[2].CveId);
                True(list[0].CatalogSearchUrl.Contains("KB5143584"));
                True(list[0].OfficialPageUrl.Contains("CVE-2026-105519"));
            });
            Run("【145705 基线】build 对照：低于→Below、达标→Covered、早期 OS→NotAffected", () =>
            {
                // 现场真实案例：Server 2019 build 17763.7314 < 基线 17763.9623
                Equal(RelatedAdvisories.Iis2BleedStatus.BelowBaseline,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.Win10_1809_Server2019, true, 17763, 7314));
                Equal(RelatedAdvisories.Iis2BleedStatus.Covered,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.Win10_1809_Server2019, true, 17763, 9700));
                Equal(RelatedAdvisories.Iis2BleedStatus.Covered,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.Win10_1809_Server2019, true, 17764, 0));
                // 共用画像按 build 前缀拆 24H2/25H2：26200 段 → 26200.10248
                Equal(RelatedAdvisories.Iis2BleedStatus.BelowBaseline,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.Win11_24H2_25H2_Server2025, false, 26200, 10000));
                Equal(RelatedAdvisories.Iis2BleedStatus.Covered,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.Win11_24H2_25H2_Server2025, false, 26200, 10248));
                // Server 2025（同 26100 段）→ 26100.34029
                Equal(RelatedAdvisories.Iis2BleedStatus.Covered,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.Win11_24H2_25H2_Server2025, true, 26100, 34034));
                // Server 2016 不在受影响清单；停服 Win11/旧版同样不在清单（无 HTTP/2/3 载体或未被列入）；
                // 真正画像未知（Unknown）才不下结论
                Equal(RelatedAdvisories.Iis2BleedStatus.NotAffected,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.Win10_1607_Server2016, true, 14393, 9782));
                Equal(RelatedAdvisories.Iis2BleedStatus.NotAffected,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.Win11_23H2, false, 22631, 4000));
                Equal(RelatedAdvisories.Iis2BleedStatus.NotAffected,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.LegacyUnsupported, false, 9200, 0));
                Equal(RelatedAdvisories.Iis2BleedStatus.Unknown,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.Unknown, false, 0, 0));
                Equal(RelatedAdvisories.Iis2BleedStatus.Unknown,
                    RelatedAdvisories.EvaluateIis2Bleed(OsProfile.Win10_1809_Server2019, true, 0, 0));
            });
            Run("【145705 基线】备注并入判定；H2/H3 启用且低于基线→附过渡缓解", () =>
            {
                var below = RelatedAdvisories.For(OsProfile.Win10_1809_Server2019, true, null, true,
                    null, 17763, 7314, true);
                True(below[1].Note.Contains(L.Format("adv.145705.belowBaseline", 17763, 7314, "17763.9623")));
                True(below[1].Note.Contains(L.Get("adv.145705.h2Mitigation")));
                var belowNoH2 = RelatedAdvisories.For(OsProfile.Win10_1809_Server2019, true, null, true,
                    null, 17763, 7314, false);
                False(belowNoH2[1].Note.Contains(L.Get("adv.145705.h2Mitigation")));
                var covered = RelatedAdvisories.For(OsProfile.Win10_1809_Server2019, true, null, true,
                    null, 17763, 9700, null);
                True(covered[1].Note.Contains(L.Format("adv.145705.covered", 17763, 9700, "17763.9623")));
                // 旧签名调用（无 build 信息）保持通用提示，行为向后兼容
                var legacy = RelatedAdvisories.For(OsProfile.Win10_1809_Server2019, true, null, true);
                Equal(L.Get("adv.145705.note"), legacy[1].Note);
            });
            Run("【105519 基线】带外 LCU 修复基线判定矩阵", () =>
            {
                // 现场真实案例：2016 build 14393.9782 < 基线 14393.9784（差 2 个 UBR，确需装）
                Equal(RelatedAdvisories.OobBaselineStatus.BelowBaseline,
                    RelatedAdvisories.EvaluateOobBaseline(OsProfile.Win10_1607_Server2016, true, 14393, 9782));
                Equal(RelatedAdvisories.OobBaselineStatus.Covered,
                    RelatedAdvisories.EvaluateOobBaseline(OsProfile.Win10_1607_Server2016, true, 14393, 9784));
                Equal(RelatedAdvisories.OobBaselineStatus.BelowBaseline,
                    RelatedAdvisories.EvaluateOobBaseline(OsProfile.Win10_1809_Server2019, true, 17763, 7314));
                Equal(RelatedAdvisories.OobBaselineStatus.Covered,
                    RelatedAdvisories.EvaluateOobBaseline(OsProfile.Win10_1809_Server2019, true, 17763, 9625));
                Equal(RelatedAdvisories.OobBaselineStatus.Covered,
                    RelatedAdvisories.EvaluateOobBaseline(OsProfile.Win11_24H2_25H2_Server2025, true, 26100, 34034));
                Equal(RelatedAdvisories.OobBaselineStatus.Covered,
                    RelatedAdvisories.EvaluateOobBaseline(OsProfile.Win11_24H2_25H2_Server2025, false, 26200, 10251));
                Equal(RelatedAdvisories.OobBaselineStatus.Unknown,
                    RelatedAdvisories.EvaluateOobBaseline(OsProfile.Win11_23H2, false, 22631, 4000));
            });
            Run("【105519 分诊】已装/已覆盖/确需安装三分支的诊断行", () =>
            {
                // 已装 → 重复安装口径
                var checker = new FakeKbChecker();
                checker.Installed.Add("5143581");
                var inst = RelatedAdvisories.For(OsProfile.Win10_1607_Server2016, true, checker, true,
                    null, 14393, 9782);
                Equal(1, inst[0].DiagnosisLines.Count);
                True(inst[0].DiagnosisLines[0].Contains(L.Format("adv.oob.diagInstalled", "5143581")));
                // 低于基线 → 需装 + 4 条前置排查（共 5 行：语言/SSU/dism/服务栈状态）
                var below = RelatedAdvisories.For(OsProfile.Win10_1607_Server2016, true, null, true,
                    null, 14393, 9782);
                Equal(5, below[0].DiagnosisLines.Count);
                True(below[0].DiagnosisLines[0].Contains(L.Format("adv.oob.diagNeeded", 14393, 9782, "5143581", "14393.9784")));
                True(below[0].DiagnosisLines[1].Contains("dism /online /get-intl"));
                True(below[0].DiagnosisLines[2].Contains("KB5134638"));
                True(below[0].DiagnosisLines[4].Contains("0x80070032"));
                // 已达基线 → 已被覆盖口径
                var cov = RelatedAdvisories.For(OsProfile.Win10_1607_Server2016, true, null, true,
                    null, 14393, 9800);
                Equal(1, cov[0].DiagnosisLines.Count);
                True(cov[0].DiagnosisLines[0].Contains(L.Format("adv.oob.diagCovered", 14393, 9800, "5143581", "14393.9784")));
                // 停服画像（无带外包）→ 无诊断行
                var eol = RelatedAdvisories.For(OsProfile.Win11_23H2, true, null, false);
                Equal(0, eol[0].DiagnosisLines.Count);
            });
            Run("停服画像：无带外 KB 且备注含升级提示", () =>
            {
                var list = RelatedAdvisories.For(OsProfile.Win11_23H2, true, null, false);
                IsNull(list[0].KbNumber);
                IsNull(list[0].CatalogSearchUrl);
                True(list[0].Note.Contains(L.Get("adv.105519.noKb")));
            });
            Run("ScanService 端到端核对带外 KB 状态", () =>
            {
                var checker = new FakeKbChecker();
                var snap = new ScanService(Server2022Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, null, checker, null).Scan();
                Equal(3, snap.RelatedAdvisories.Count);
                Equal("5143584", snap.RelatedAdvisories[0].KbNumber);
                Equal(KbInstallState.NotFound, snap.RelatedAdvisories[0].KbState);
                Equal(KbInstallState.NotChecked, snap.RelatedAdvisories[1].KbState); // 145705 无 KB

                checker.Installed.Add("5143584");
                var snap2 = new ScanService(Server2022Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, null, checker, null).Scan();
                Equal(KbInstallState.Installed, snap2.RelatedAdvisories[0].KbState);
                string report = ReportGenerator.Generate(snap2);
                True(report.Contains(L.Get("report.section.related")));
                True(report.Contains("CVE-2026-105519"));
                True(report.Contains(L.Get("report.related.bothNeeded")));
            });
            Run("CBS 探针：命中 Installed 态包键→Installed", () =>
            {
                var r = CbsKbProbe.Evaluate("5134786",
                    () => new[] {
                        "Package_for_KB4049085~31bf3856ad364e35~amd64~~10.0.14393.1",
                        "Package_for_KB5134786~31bf3856ad364e35~amd64~~10.0.14393.9782" },
                    n => (int?)0x70);
                Equal(KbInstallState.Installed, r.State);
            });
            Run("CBS 探针：命中但状态非 Installed→保守 NotFound（不误报已装）", () =>
            {
                var r = CbsKbProbe.Evaluate("5134786",
                    () => new[] { "Package_for_KB5134786~31bf3856ad364e35~amd64~~10.0.14393.9782" },
                    n => (int?)0x80); // Superseded 等其它状态
                Equal(KbInstallState.NotFound, r.State);
            });
            Run("CBS 探针：无匹配包→NotFound；枚举抛异常→CheckFailed", () =>
            {
                var r1 = CbsKbProbe.Evaluate("5134786",
                    () => new[] { "Package_for_KB4049085~31bf3856ad364e35~amd64~~10.0.14393.1" },
                    n => (int?)0x70);
                Equal(KbInstallState.NotFound, r1.State);
                var r2 = CbsKbProbe.Evaluate("5134786",
                    () => { throw new InvalidOperationException(); },
                    n => (int?)0x70);
                Equal(KbInstallState.CheckFailed, r2.State);
                var r3 = CbsKbProbe.Evaluate("5134786", () => null, n => (int?)0x70);
                Equal(KbInstallState.CheckFailed, r3.State);
            });
            Run("KB 核对超时保护：挂死组件降级 CheckFailed 且不拖垮扫描", () =>
            {
                // 2019 真机教训：WUA/WMI 组件损坏时探针无限期阻塞，曾把同步调用线程卡死。
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4161.0"),
                    new FakeIisInspector(), _win, null, new BlockingKbChecker(), null, 300).Scan();
                Equal(KbInstallState.CheckFailed, snap.Frameworks[0].KbState);
                True(snap.Frameworks[0].KbNote.Contains(L.Get("kb.note.checkTimeout")), snap.Frameworks[0].KbNote);
                Equal(KbInstallState.CheckFailed, snap.RelatedAdvisories[0].KbState); // 带外 KB 核对同样受保护
            });
            Run("方案携带已安装/待重启状态并在备注提示", () =>
            {
                var checker = new FakeKbChecker();
                checker.Installed.Add("5137288");
                var reboot = new FakeRebootSignalReader();
                reboot.Keys.Add(CbsRebootKey);
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4161.0"),
                    new FakeIisInspector(), _win, reboot, checker, null).Scan();
                var plans = FixPlanBuilder.Build(snap);
                Equal(2, plans.Count); // .NET 方案 + IIS 带外方案
                True(plans[0].KbAlreadyInstalled);
                True(plans[0].RebootPending);
                True(plans[0].Note.Contains(L.Get("patch.note.kbInstalledPending")), plans[0].Note);
            });
            Run("方案备注分流：已装+无待重启→部分更新处置提示", () =>
            {
                var checker = new FakeKbChecker();
                checker.Installed.Add("5137288");
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4161.0"),
                    new FakeIisInspector(), _win, null, checker, null).Scan();
                var plans = FixPlanBuilder.Build(snap);
                True(plans[0].KbAlreadyInstalled);
                False(plans[0].RebootPending);
                True(plans[0].Note.Contains(L.Get("patch.note.kbInstalledStillLow")), plans[0].Note);
            });
            Run("【OOB】带外方案矩阵：有包→生成；停服→null；已装且已达基线→null；已装未达基线→带保护", () =>
            {
                var srv = new OsInfo { ProductName = "Microsoft Windows Server 2022 Standard",
                    CurrentBuild = 20348, Ubr = 6000, Profile = OsProfile.Server2022 };
                var p = PatchCatalog.BuildIisOobPlan(srv, true, KbInstallState.NotFound, false);
                NotNull(p);
                Equal(FrameworkBranch.IisOutOfBand, p.Branch);
                Equal("5143584", p.KbNumber);
                Equal("20348.6019", p.RequiredVersion);
                True(p.RequiresRestart);
                True(p.CatalogSearchUrl.Contains("KB5143584"));
                True(p.Note.Contains(L.Get("patch.note.iisOob")));

                var eol = new OsInfo { ProductName = "Windows Server 2012 R2 Datacenter",
                    CurrentBuild = 9600, Profile = OsProfile.LegacyUnsupported };
                IsNull(PatchCatalog.BuildIisOobPlan(eol, true, KbInstallState.NotFound, false));

                var covered = new OsInfo { ProductName = "Microsoft Windows Server 2022 Standard",
                    CurrentBuild = 20348, Ubr = 6019, Profile = OsProfile.Server2022 };
                IsNull(PatchCatalog.BuildIisOobPlan(covered, true, KbInstallState.Installed, false));

                var below = new OsInfo { ProductName = "Microsoft Windows Server 2022 Standard",
                    CurrentBuild = 20348, Ubr = 6000, Profile = OsProfile.Server2022 };
                var p2 = PatchCatalog.BuildIisOobPlan(below, true, KbInstallState.Installed, true);
                NotNull(p2);
                True(p2.KbAlreadyInstalled);
                True(p2.RebootPending);
                // 备注分流（kbInstalledPending/StillLow 拼接）是 FixPlanBuilder.ApplyInstalledNote
                // 的职责，由端到端测试覆盖；此处只验基础备注。
                True(p2.Note.Contains(L.Get("patch.note.iisOob")));
            });
            Run("【OOB】.NET 安全 + IIS 已装 → 方案列表只有 IIS 带外方案", () =>
            {
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4813.0"),
                    new FakeIisInspector(), _win, null, null, null).Scan();
                False(snap.HasVulnerability);
                var plans = FixPlanBuilder.Build(snap);
                Equal(1, plans.Count);
                Equal(FrameworkBranch.IisOutOfBand, plans[0].Branch);
                Equal("5143583", plans[0].KbNumber); // Win10 22H2 客户端带外
            });
            Run("报告结论：受影响+KB已装+待重启→提示重启复验", () =>
            {
                var checker = new FakeKbChecker();
                checker.Installed.Add("5137288");
                var reboot = new FakeRebootSignalReader();
                reboot.Keys.Add(CbsRebootKey);
                var snap = new ScanService(Win10_22H2Reg(), NetFx48Reg(), Files48("4.8.4161.0"),
                    new FakeIisInspector(), _win, reboot, checker, null).Scan();
                True(snap.HasVulnerability);
                string report = ReportGenerator.Generate(snap);
                True(report.Contains(L.Get("report.conclusion.installedPendingReboot")));
            });
            Run("ScanService 客户端画像：Win11 24H2 客户端用 KB5143579 而非 Server 包", () =>
            {
                var reg = new FakeOsRegistry();
                reg.Values["ProductName"] = "Windows 10 Pro"; // Win11 真机注册表实际值
                reg.Values["DisplayVersion"] = "24H2";
                reg.Values["CurrentBuild"] = 26100;
                var snap = new ScanService(reg, NetFx48Reg(533320), Files48("4.8.9366.0"),
                    new FakeIisInspector(), _win, null, new FakeKbChecker(), null).Scan();
                Equal(OsProfile.Win11_24H2_25H2_Server2025, snap.Os.Profile);
                Equal("5143579", snap.RelatedAdvisories[0].KbNumber);
            });
        }

        private static string OobKbOf(OsProfile profile, bool isServer)
        {
            var list = RelatedAdvisories.For(profile, true, null, isServer);
            return list.Count > 0 ? list[0].KbNumber : null;
        }

        private static bool HasHan(string text)
        {
            if (text == null) return false;
            foreach (char c in text)
            {
                if (c >= '\u4e00' && c <= '\u9fff') return true;
            }
            return false;
        }

        private static void LocalizationTests()
        {
            Console.WriteLine("[本地化]");
            Run("中英键集合完全一致", () =>
            {
                int count = 0;
                foreach (string key in L.AllKeys)
                {
                    count++;
                    NotNull(L.Peek(key, AppLanguage.Chinese));
                    NotNull(L.Peek(key, AppLanguage.English));
                }
                True(count > 150);
            });
            Run("两种语言均无漏译占位符", () =>
            {
                AppLanguage old = L.Language;
                foreach (string key in L.AllKeys)
                {
                    L.Language = AppLanguage.Chinese;
                    False(L.Get(key).StartsWith("!!", StringComparison.Ordinal));
                    L.Language = AppLanguage.English;
                    False(L.Get(key).StartsWith("!!", StringComparison.Ordinal));
                }
                L.Language = old;
            });
            Run("英文词条不含中文字符", () =>
            {
                foreach (string key in L.AllKeys)
                    False(HasHan(L.Peek(key, AppLanguage.English)));
            });
            Run("历史上被误删过的关键键均存在且可解析", () =>
            {
                // 中英一致性测试只能覆盖"已定义"的键，防不住"代码在用但表里缺失"的回归
                // （os.conservative26H2 曾因此漏网，运行时输出 !!key!!）。这里钉住易被
                // 本地化表编辑波及的关键键，任何缺失/损坏都会以 !! 前缀暴露。
                string[] criticalKeys =
                {
                    "os.conservative26H2", "os.dv24H2", "os.dv23H2", "os.dv26H1", "os.dv26H2",
                    "os.server.ge26100", "os.server.unknown", "os.modernFallback",
                    "report.unknownBranches", "report.vulnerable", "report.safe",
                    "install.alreadyInstalled", "install.uacCancel", "install.fail",
                    "fw.vulnerable", "fw.safe", "fw.fileReadFail",
                    "progress.wuaSearch", "wua.found", "wua.foundTail"
                };
                AppLanguage old = L.Language;
                foreach (string key in criticalKeys)
                {
                    L.Language = AppLanguage.Chinese;
                    string zh = L.Get(key);
                    False(zh.StartsWith("!!", StringComparison.Ordinal), key);
                    L.Language = AppLanguage.English;
                    string en = L.Get(key);
                    False(en.StartsWith("!!", StringComparison.Ordinal), key);
                }
                L.Language = old;
            });
            Run("英文模式下核心判定输出不含中文", () =>
            {
                AppLanguage old = L.Language;
                L.Language = AppLanguage.English;
                try
                {
                    False(HasHan(ReportGenerator.RiskText(RiskLevel.Vulnerable)));
                    False(HasHan(ReportGenerator.RiskText(RiskLevel.Safe)));
                    False(HasHan(ReportGenerator.RiskText(RiskLevel.Unknown)));
                    False(HasHan(new IisDetector(new FakeIisInspector { Installed = true, AspNetRegistered = true }).Detect().Detail));
                    False(HasHan(new IisDetector(new FakeIisInspector { Installed = false }).Detect().Detail));
                    False(HasHan(new SignatureVerifier().Verify(Path.Combine(Path.GetTempPath(), "no_such_nemes.msu")).Message));
                    False(HasHan(new FixService(new FakeDownloader(), new FakeProcessRunner())
                        .Acquire("not-a-source", Path.Combine(Path.GetTempPath(), "nemes_x.msu"), null).Message));
                    string msg = null;
                    try { VersionUtil.IsLowerThan("bad", "4.8.0.0"); }
                    catch (ArgumentException ex) { msg = ex.Message; }
                    NotNull(msg); False(HasHan(msg));
                    var reg = new FakeNetFxRegistry();
                    reg.Set(Net4Full, RegistryViewLite.Registry64, "Release", 528040);
                    var fw = new FrameworkDetector(reg, new FakeFileInspector(), _win).Detect(OsProfile.Win10_22H2);
                    Equal(1, fw.Count); False(HasHan(fw[0].RiskReason));
                }
                finally { L.Language = old; }
            });
            Run("中英切换影响风险文本", () =>
            {
                L.Language = AppLanguage.Chinese;
                Equal("受影响", ReportGenerator.RiskText(RiskLevel.Vulnerable));
                L.Language = AppLanguage.English;
                Equal("Vulnerable", ReportGenerator.RiskText(RiskLevel.Vulnerable));
                L.Language = AppLanguage.Chinese;
            });
            Run("按系统区域选择默认语言", () =>
            {
                string name = System.Globalization.CultureInfo.CurrentUICulture.Name ?? string.Empty;
                AppLanguage expected = name.StartsWith("zh", StringComparison.OrdinalIgnoreCase)
                    ? AppLanguage.Chinese : AppLanguage.English;
                L.InitializeFromSystem();
                Equal(expected, L.Language);
                L.Language = AppLanguage.Chinese;
            });
        }

        /// <summary>
        /// 真机冒烟测试：用真实注册表/文件读取器扫描本机，验证适配器在生产环境可用。
        /// 只读不改，不做任何修复动作。
        /// </summary>
        private static void RealMachineSmokeTest()
        {
            Console.WriteLine("=== 真机只读冒烟测试（真实适配器）===");
            try
            {
                var service = new ScanService(
                    new WindowsOsRegistryReader(),
                    new WindowsNetFxRegistryReader(),
                    new WindowsFileInspector(),
                    new WindowsIisInspector(),
                    null,
                    new WindowsRebootSignalReader(),
                    new WuaKbInstalledChecker(),
                    new WindowsFileTextReader());
                var snap = service.Scan();
                Console.WriteLine("本机检测成功:");
                Console.WriteLine(ReportGenerator.Generate(snap));
                Console.WriteLine("扫描快照完整性: OS=" + (snap.Os != null) +
                    " IIS=" + (snap.Iis != null) +
                    " FrameworkCount=" + (snap.Frameworks != null ? snap.Frameworks.Count : -1));
            }
            catch (Exception ex)
            {
                Console.WriteLine("真机冒烟测试失败: " + ex);
                Environment.Exit(1);
            }
        }

        private static void SignatureVerifierTests()
        {
            Console.WriteLine("[数字签名]");
            Run("未签名文件签名校验失败且拒绝", () =>
            {
                string txt = Path.Combine(Path.GetTempPath(), "nosig_nemes.txt");
                File.WriteAllText(txt, "not signed");
                var result = new SignatureVerifier().Verify(txt);
                False(result.Valid);
                File.Delete(txt);
            });
            Run("不存在文件签名校验失败", () =>
            {
                var result = new SignatureVerifier().Verify(Path.Combine(Path.GetTempPath(), "does_not_exist_xyz.msu"));
                False(result.Valid);
            });
            // 注：对真实微软签名包的校验需要真机下载 .msu 后验证，见 README 真机验证清单。
        }
    }
}
