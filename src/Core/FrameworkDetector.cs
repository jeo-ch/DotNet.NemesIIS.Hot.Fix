using System;
using System.Collections.Generic;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// .NET Framework 分支识别与补丁级别检测。
    ///
    /// 关键口径（经 CVE-2026-142748 多家权威分析交叉验证）：
    ///  - 注册表 Release DWORD 只用来判定"大版本分支"（4.6.2 / 4.7 / 4.7.2 / 4.8 / 4.8.1）；
    ///  - 是否已打补丁必须看 System.Web.dll (v4.0.30319) 的文件版本 FileVersion，
    ///    或 3.5 分支的 mscorwks.dll (v2.0.50727) 文件版本；
    ///  - 注册表 Version 字符串是运行时版本，会误判，仅作展示，不参与判定。
    /// </summary>
    public sealed class FrameworkDetector
    {
        private const string Net4FullKey = @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full";
        private const string Net35Key = @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5";

        private readonly INetFxRegistryReader _registry;
        private readonly IFileInspector _files;
        private readonly string _windowsDir;

        public FrameworkDetector(INetFxRegistryReader registry, IFileInspector files, string windowsDir)
        {
            if (registry == null) throw new ArgumentNullException("registry");
            if (files == null) throw new ArgumentNullException("files");
            _registry = registry;
            _files = files;
            _windowsDir = string.IsNullOrEmpty(windowsDir) ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : windowsDir;
        }

        /// <summary>
        /// 检测所有已安装且受影响范围内的 .NET 分支。
        /// </summary>
        public List<FrameworkInfo> Detect(OsProfile profile)
        {
            return Detect(profile, false);
        }

        /// <summary>
        /// 检测所有已安装且受影响范围内的 .NET 分支。
        /// uncertainProfile=true 时采用最严格基线，避免 OS 画像不确定导致漏报。
        /// </summary>
        public List<FrameworkInfo> Detect(OsProfile profile, bool uncertainProfile)
        {
            var result = new List<FrameworkInfo>();

            // ---- 3.5 分支 ----
            bool net35Installed = false;
            foreach (RegistryViewLite view in BothViews())
            {
                if (_registry.KeyExists(Net35Key, view) && _registry.GetDword(Net35Key, "Install", view) == 1)
                {
                    net35Installed = true;
                    break;
                }
            }
            if (net35Installed)
            {
                var info = new FrameworkInfo();
                info.Branch = FrameworkBranch.Net35;
                info.DisplayName = VersionUtil.DisplayName(FrameworkBranch.Net35);
                info.Release = 0;
                string regVer = null;
                foreach (RegistryViewLite view in BothViews())
                {
                    regVer = _registry.GetString(Net35Key, "Version", view);
                    if (!string.IsNullOrEmpty(regVer)) break;
                }
                info.RegistryVersion = regVer;
                // 3.5 主判文件 = System.Web.dll（v2.0.50727）：本 CVE 的攻击面（ASP.NET 运行时
                // 编译管线 / #ExternalSource 注入）在 System.Web 里；mscorwks.dll 是 CLR2 运行时、
                // 并非漏洞组件，只作交叉核对警示项。真机案例：KB5134786 装后 System.Web=8990 达基线、
                // mscorwks=8987 滞后——若按 mscorwks 或两者取低判定会误报"需修复"。
                // 4.x 不受此影响：两条管线的 System.Web.dll 都是漏洞组件，仍取低者。
                string sw64 = System.IO.Path.Combine(_windowsDir, "Microsoft.NET", "Framework64", "v2.0.50727", "System.Web.dll");
                string sw32 = System.IO.Path.Combine(_windowsDir, "Microsoft.NET", "Framework", "v2.0.50727", "System.Web.dll");
                info.FilePath = _files.FileExists(sw64) ? sw64 : sw32;
                // 交叉警示项 mscorwks.dll：两个目录里谁存在读谁（与主判文件独立解析，
                // 主判缺失时也能从存在的一侧拿到保守回退值）。
                string msc64 = System.IO.Path.Combine(_windowsDir, "Microsoft.NET", "Framework64", "v2.0.50727", "mscorwks.dll");
                string msc32 = System.IO.Path.Combine(_windowsDir, "Microsoft.NET", "Framework", "v2.0.50727", "mscorwks.dll");
                info.SecondaryFilePath = _files.FileExists(msc64) ? msc64 : msc32;
                ReadFileVersion(info);
                ReadSecondaryFileVersion(info);
                info.SecondaryIsCrossCheckOnly = true;
                Evaluate(info, profile, uncertainProfile);
                result.Add(info);
            }

            // ---- 4.x 分支 ----
            int release = 0;
            foreach (RegistryViewLite view in BothViews())
            {
                int? r = _registry.GetDword(Net4FullKey, "Release", view);
                if (r.HasValue && r.Value > release) release = r.Value;
            }
            if (release > 0)
            {
                FrameworkBranch? branchOpt = VersionUtil.ResolveBranchFromRelease(release);
                if (branchOpt.HasValue)
                {
                    var info = new FrameworkInfo();
                    info.Branch = branchOpt.Value;
                    info.DisplayName = VersionUtil.DisplayName(branchOpt.Value);
                    info.Release = release;
                    foreach (RegistryViewLite view in BothViews())
                    {
                        info.RegistryVersion = _registry.GetString(Net4FullKey, "Version", view);
                        if (!string.IsNullOrEmpty(info.RegistryVersion)) break;
                    }
                    // 4.x 的补丁判定看 System.Web.dll（v4.0.30319）文件版本。
                    // 交叉核对：64 位系统同时存在 Framework64 与 Framework 两条管线，
                    // 两处都读、取低者为准（现场核查脚本即双路径核对），防止单侧残留旧文件漏报。
                    string sw64 = System.IO.Path.Combine(_windowsDir, "Microsoft.NET", "Framework64", "v4.0.30319", "System.Web.dll");
                    string sw32 = System.IO.Path.Combine(_windowsDir, "Microsoft.NET", "Framework", "v4.0.30319", "System.Web.dll");
                    bool has64 = _files.FileExists(sw64);
                    info.FilePath = has64 ? sw64 : sw32;
                    if (has64 && _files.FileExists(sw32))
                        info.SecondaryFilePath = sw32;
                    ReadFileVersion(info);
                    ReadSecondaryFileVersion(info);
                    // 若 Release 判定为 4.6.2~4.7.2，但文件版本呈现 4.8.x，说明实际已就地升级，
                    // 以文件版本主段为准修正分支（就地更新会覆盖 4.x 管线）。
                    CorrectBranchByFileVersion(info);
                    Evaluate(info, profile, uncertainProfile);
                    result.Add(info);
                }
            }

            return result;
        }

        /// <summary>读取文件版本（判定依据）与最后写入时间。</summary>
        private void ReadFileVersion(FrameworkInfo info)
        {
            string fv = _files.GetFileVersion(info.FilePath);
            if (!string.IsNullOrEmpty(fv))
            {
                info.FileVersion = fv;
                info.FileVersionReadOk = true;
            }
            else
            {
                info.FileVersion = null;
                info.FileVersionReadOk = false;
            }
            info.FileLastWriteUtc = _files.GetLastWriteTimeUtc(info.FilePath);
        }

        /// <summary>读取交叉核对路径的文件版本；不存在或读取失败时保持未核对状态，不影响主判定。</summary>
        private void ReadSecondaryFileVersion(FrameworkInfo info)
        {
            if (string.IsNullOrEmpty(info.SecondaryFilePath)) return;
            string fv = _files.GetFileVersion(info.SecondaryFilePath);
            if (!string.IsNullOrEmpty(fv))
            {
                info.SecondaryFileVersion = fv;
                info.SecondaryFileReadOk = true;
            }
        }

        /// <summary>
        /// 就地升级场景：Release 可能停留在旧值但 System.Web.dll 已是新版本线。
        /// 当文件版本主次段明显高于 Release 推断分支时，以文件版本为准。
        /// 例：Release=394802(4.6.2) 但 FileVersion=4.8.4813.0 => 实际为 4.8。
        /// </summary>
        private static void CorrectBranchByFileVersion(FrameworkInfo info)
        {
            int[] fv = VersionUtil.Parse(info.FileVersion);
            if (fv == null) return;
            int major = fv[0], minor = fv[1];
            FrameworkBranch inferred = info.Branch;

            if (major >= 4 && minor >= 8)
            {
                // 4.8.x 系列。区分 4.8 与 4.8.1 需看文件版本第 3 段：
                // 4.8 修复线 4813；4.8.1 修复线 9366 / 10011。
                // 用 Release>=533320 优先，否则依据第 3 段阈值近似判断。
                if (info.Release >= 533320)
                    info.Branch = FrameworkBranch.Net481;
                else if (fv[2] >= 9000)
                    info.Branch = FrameworkBranch.Net481;
                else
                    info.Branch = FrameworkBranch.Net48;
            }
            else if (major == 4 && minor == 7)
            {
                // 4.7 服务分支，保留 Release 推断结果（4.7/4.7.1/4.7.2 共用阈值）。
            }
            info.DisplayName = VersionUtil.DisplayName(info.Branch);
        }

        /// <summary>计算单分支风险判定。</summary>
        private static void Evaluate(FrameworkInfo info, OsProfile profile, bool uncertainProfile)
        {
            string required = PatchCatalog.GetRequiredVersion(profile, info.Branch);
            // 画像不确定时取最严格基线：宁可误报"受影响"也不漏报"安全"。
            if (uncertainProfile)
            {
                string conservative = PatchCatalog.GetConservativeRequiredVersion(info.Branch);
                if (conservative != null &&
                    (required == null || VersionUtil.Compare(conservative, required) > 0))
                {
                    required = conservative;
                }
            }
            info.RequiredVersion = required;

            if (required == null)
            {
                info.Risk = RiskLevel.Unknown;
                info.RiskReason = L.Get("fw.noBaseline");
                return;
            }
            // 判定版本 = 主路径与交叉核对路径中较低的可读版本（保守取低，任一未达标即受影响）。
            string verdict = info.VerdictFileVersion;
            if (string.IsNullOrEmpty(verdict))
            {
                info.Risk = RiskLevel.Unknown;
                info.RiskReason = L.Format("fw.fileReadFail", info.FilePath);
                return;
            }
            try
            {
                if (VersionUtil.IsLowerThan(verdict, required))
                {
                    info.Risk = RiskLevel.Vulnerable;
                    info.RiskReason = L.Format("fw.vulnerable", verdict, required);
                }
                else
                {
                    info.Risk = RiskLevel.Safe;
                    info.RiskReason = L.Format("fw.safe", verdict, required);
                }
            }
            catch (ArgumentException ex)
            {
                info.Risk = RiskLevel.Unknown;
                info.RiskReason = L.Get("fw.badVersion") + ex.Message;
            }

            // 3.5 交叉核对警示：System.Web 已达基线但 mscorwks 滞后 → 提示服务状态不一致
            // （CVE 攻击面在 System.Web，判定不变；mscorwks 滞后建议 restorehealth / 修复功能）。
            if (info.Risk == RiskLevel.Safe && info.SecondaryIsCrossCheckOnly && info.SecondaryFileReadOk)
            {
                try
                {
                    if (VersionUtil.IsLowerThan(info.SecondaryFileVersion, required))
                        info.RiskReason += " " + L.Format("fw.mscorwksLag", info.SecondaryFileVersion, required);
                }
                catch (ArgumentException) { }
            }
        }

        private static RegistryViewLite[] BothViews()
        {
            return new[] { RegistryViewLite.Registry64, RegistryViewLite.Registry32 };
        }
    }
}
