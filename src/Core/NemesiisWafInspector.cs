using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// nemesiis-waf 缓解层状态（只读检测，jeo-ch/nemesiis-waf 原生 IIS 全局模块）。
    ///
    /// 定位：与补丁修复互补的运行时缓解——在 HTTP.sys 请求进入 IIS 管道前按原始字节
    /// 拦截 NemesIIS（CVE-2026-142748）利用请求。对无官方补丁的停服 OS 是 server 级
    /// 缓解选项（配合 web.config 缓解指南）；对已修复机器是纵深防御 + 攻击可见性。
    /// 本检查完全只读：查安装文件、ini 配置、applicationHost.config 注册与审计日志，
    /// 无权限/缺失时优雅降级，不改变风险判定。
    /// </summary>
    public sealed class NemesiisWafInfo
    {
        /// <summary>安装目录是否存在任一 DLL（x64/x86）。</summary>
        public bool Installed { get; set; }
        /// <summary>applicationHost.config 可读时的全局模块+站点注册状态；
        /// 配置不可读（无权限等）为 null——"未知"不等于"未注册"，报告分别措辞。</summary>
        public bool? Registered { get; set; }
        /// <summary>ini 可读时的 enabled 值；不可读为 null。</summary>
        public bool? Enabled { get; set; }
        /// <summary>ini 的 nemesiis_mode（strict / observe_quotes / off）；不可读为 null。</summary>
        public string Mode { get; set; }
        /// <summary>审计日志可读时的累计 BLOCK / DETECT 计数。</summary>
        public long BlockCount { get; set; }
        public long DetectCount { get; set; }
        /// <summary>最近一次 BLOCK 的 @timestamp（原文，ISO-8601）。</summary>
        public string LastBlockAt { get; set; }
        /// <summary>本地化描述行。</summary>
        public List<string> Lines { get; set; }

        public NemesiisWafInfo()
        {
            Lines = new List<string>();
        }
    }

    /// <summary>
    /// nemesiis-waf 安装/启用/拦截状态检查器（纯读取抽象，可注入假实现单测）。
    /// 路径约定（与其安装器一致）：
    ///  - 安装目录：%ProgramFiles%\nemesiis-waf\（nemesiis_waf_x64.dll / x86 / .ini）
    ///  - 审计日志：%ProgramData%\nemesiis-waf\audit.jsonl（20MiB 轮转）
    ///  - 注册：applicationHost.config 的 globalModules（带 image=）+ location modules（无 image）
    /// </summary>
    public sealed class NemesiisWafInspector
    {
        private const string InstallDirName = "nemesiis-waf";

        private static readonly Regex EnabledRegex = new Regex(
            @"(?im)^\s*enabled\s*=\s*(\d+)\s*$", RegexOptions.Compiled);
        private static readonly Regex ModeRegex = new Regex(
            @"(?im)^\s*nemesiis_mode\s*=\s*([A-Za-z_]+)\s*$", RegexOptions.Compiled);
        // globalModules 项带 image= 指向 DLL；站点/服务器级 <modules> 注册项只有 name=。
        private static readonly Regex GlobalModuleRegex = new Regex(
            @"<add\s[^>]*name\s*=\s*""NemesIISWaf(?:64|32)""[^>]*image\s*=",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex ModuleRegRegex = new Regex(
            @"<add\s[^>]*name\s*=\s*""NemesIISWaf(?:64|32)""\s*/>",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        // 审计行内提取 "@timestamp":"..."（BLOCK 行已用 IndexOf 判定，此处只取时间戳）。
        private static readonly Regex TimestampRegex = new Regex(
            @"""@timestamp""\s*:\s*""([^""]+)""",
            RegexOptions.Compiled);

        private readonly IFileTextReader _reader;
        private readonly string _windowsDir;
        private readonly string _programFilesDir;
        private readonly string _programDataDir;
        /// <summary>额外的安装根候选（测试注入用；生产为 null）。</summary>
        private readonly string[] _extraCandidateRoots;

        public NemesiisWafInspector(IFileTextReader reader, string windowsDir,
            string programFilesDir = null, string programDataDir = null,
            string[] extraCandidateRoots = null)
        {
            if (reader == null) throw new ArgumentNullException("reader");
            _reader = reader;
            _windowsDir = string.IsNullOrEmpty(windowsDir)
                ? Environment.GetFolderPath(Environment.SpecialFolder.Windows)
                : windowsDir;
            _programFilesDir = string.IsNullOrEmpty(programFilesDir)
                ? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)
                : programFilesDir;
            _programDataDir = string.IsNullOrEmpty(programDataDir)
                ? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
                : programDataDir;
            _extraCandidateRoots = extraCandidateRoots;
        }

        /// <summary>
        /// 安装根候选（按序取第一个含 WAF 的）：注入值 → 真实 Program Files（ProgramW6432，
        /// 32 位进程在 64 位系统上 GetFolderPath(ProgramFiles) 会错指到 x86 目录，此环境变量
        /// 始终指向真实 Program Files）→ Program Files (x86)（32 位系统/自定义安装兜底）。
        /// </summary>
        private IEnumerable<string> CandidateInstallRoots()
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] candidates = new string[]
            {
                _programFilesDir,
                Environment.GetEnvironmentVariable("ProgramW6432"),
                Environment.GetEnvironmentVariable("ProgramFiles(x86)"),
            };
            if (_extraCandidateRoots != null)
                foreach (string extra in _extraCandidateRoots)
                    candidates = Concat(candidates, extra);
            foreach (string root in candidates)
            {
                if (string.IsNullOrEmpty(root) || !seen.Add(root)) continue;
                yield return root;
            }
        }

        private static string[] Concat(string[] a, string b)
        {
            var r = new string[a.Length + 1];
            Array.Copy(a, r, a.Length);
            r[a.Length] = b;
            return r;
        }

        public NemesiisWafInfo Inspect()
        {
            var info = new NemesiisWafInfo();
            // 多候选根探测：任一候选下存在任一 DLL 即视为已部署（安装器固定装到
            // C:\Program Files\nemesiis-waf，候选机制只为兜住进程位宽/非常规安装）。
            string dir = null;
            foreach (string root in CandidateInstallRoots())
            {
                string candidate = Path.Combine(root, InstallDirName);
                if (_reader.FileExists(Path.Combine(candidate, "nemesiis_waf_x64.dll")) ||
                    _reader.FileExists(Path.Combine(candidate, "nemesiis_waf_x86.dll")))
                {
                    dir = candidate;
                    break;
                }
            }
            info.Installed = dir != null;

            string ini = dir != null ? _reader.ReadAllText(Path.Combine(dir, "nemesiis_waf.ini")) : null;
            if (ini != null)
            {
                Match en = EnabledRegex.Match(ini);
                if (en.Success) info.Enabled = en.Groups[1].Value == "1";
                Match md = ModeRegex.Match(ini);
                if (md.Success) info.Mode = md.Groups[1].Value;
            }

            string appHost = _reader.ReadAllText(Path.Combine(
                _windowsDir, "System32", "inetsrv", "config", "applicationHost.config"));
            if (appHost != null)
                info.Registered = GlobalModuleRegex.IsMatch(appHost) && ModuleRegRegex.IsMatch(appHost);

            string audit = _reader.ReadAllText(Path.Combine(
                _programDataDir ?? string.Empty, InstallDirName, "audit.jsonl"));
            if (audit != null) ParseAudit(audit, info);

            BuildLines(info);
            return info;
        }

        /// <summary>审计日志计数（JSONL，一行一事件；只取 BLOCK/DETECT 与最近时间戳）。</summary>
        private static void ParseAudit(string audit, NemesiisWafInfo info)
        {
            string[] lines = audit.Split('\n');
            foreach (string raw in lines)
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;
                bool block = line.IndexOf("\"action\":\"BLOCK\"", StringComparison.Ordinal) >= 0;
                bool detect = line.IndexOf("\"action\":\"DETECT\"", StringComparison.Ordinal) >= 0;
                if (block)
                {
                    info.BlockCount++;
                    Match ts = TimestampRegex.Match(line);
                    if (ts.Success && ts.Groups[1].Value.Length > 0)
                        info.LastBlockAt = ts.Groups[1].Value; // 顺序遍历，最后命中即最近
                }
                else if (detect)
                {
                    info.DetectCount++;
                }
            }
        }

        private static void BuildLines(NemesiisWafInfo info)
        {
            if (!info.Installed)
            {
                info.Lines.Add(L.Get("waf.notInstalled"));
                return;
            }
            if (info.Enabled == false)
            {
                info.Lines.Add(L.Get("waf.bypassed"));
            }
            else
            {
                string mode = info.Mode ?? L.Get("waf.modeUnknown");
                string regText = info.Registered == true ? L.Get("text.yes")
                    : info.Registered == false ? L.Get("text.no")
                    : L.Get("waf.regUnknown");
                info.Lines.Add(L.Format("waf.installedEnabled", mode, regText));
                // 已部署但未注册 = 模块未加载进 w3wp = 当前无防护（现场真实案例：
                // 旧版 LF 行尾安装脚本在 2008 R2 上执行不完整，DLL 就位而注册段未跑）。
                if (info.Registered == false)
                    info.Lines.Add(L.Get("waf.notRegistered"));
            }
            if (info.BlockCount > 0 || info.DetectCount > 0 || info.LastBlockAt != null)
            {
                if (info.BlockCount > 0)
                    info.Lines.Add(L.Format("waf.audit", info.BlockCount, info.DetectCount,
                        info.LastBlockAt ?? "-"));
                else
                    info.Lines.Add(L.Format("waf.auditNoBlock", info.DetectCount));
            }
        }
    }
}