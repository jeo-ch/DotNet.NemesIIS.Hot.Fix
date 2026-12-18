using System;
using System.IO;
using System.Text.RegularExpressions;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// ASP.NET 利用前提的配置姿态检查（只读，免提权；无权限时优雅降级）。
    ///
    /// CVE-2026-142748 的利用链依赖若干前提（旧式路径处理生效、cookieless 会话、
    /// 运行时编译等）。公开分析指出：显式关闭旧式路径处理
    /// （Switch.System.IO.UseLegacyPathHandling=false）与禁用 cookieless 会话
    /// 可作为打补丁前的临时缓解。本检查读取：
    ///  1. 机器级 web.config（Framework64\v4.0.30319\Config\web.config）；
    ///  2. applicationHost.config（需要管理员权限，失败时跳过并说明）。
    ///
    /// 口径限制（必须如实告知用户）：仅反映机器级配置；站点级 targetFramework /
    /// web.config 开关可能不同，逐站点深度核查不在本工具范围内。
    /// 本检查不改变风险判定——默认配置即可被利用，"没看到开关"不等于安全。
    /// </summary>
    public sealed class AspNetConfigInspector
    {
        private static readonly Regex LegacySwitchRegex = new Regex(
            @"Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*(true|false)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex CookielessRegex = new Regex(
            @"cookieless\s*=\s*""([^""]+)""",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        // 真实 applicationHost.config 的结构：<applicationPools><add name="..." managedRuntimeVersion="..." />…</applicationPools>
        // 必须先截取 applicationPools 节再计数，否则会把其它节的 <add> 一并计入（或一个都数不到）。
        private static readonly Regex AppPoolSectionRegex = new Regex(
            @"<applicationPools[^>]*>(.*?)</applicationPools>",
            RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);

        private static readonly Regex AppPoolAddRegex = new Regex(
            @"<add\s",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex NoManagedCodeRegex = new Regex(
            @"managedRuntimeVersion\s*=\s*""\s*""",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        // ---- CVE-2026-105519 利用前提（公开分析：路径与查询解同步）----
        // 前提 1：静态扩展名（*.js 等）映射到托管处理器 → ASP.NET 管道介入，绕过才有落点。
        private static readonly Regex HandlersSectionRegex = new Regex(
            @"<handlers[^>]*>(.*?)</handlers>",
            RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);
        private static readonly Regex HandlerAddRegex = new Regex(
            @"<add\s[^>]*?/?>",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex HandlerPathRegex = new Regex(
            @"path\s*=\s*""(\*\.[a-z0-9]+)""",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex HandlerTypeRegex = new Regex(
            @"type\s*=\s*""(System\.Web\.[^""\s>]+)""",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        // 前提 2：web.config 泄露 → 静态 machineKey 可被用于 ViewState 伪造与访问维持。
        private static readonly Regex MachineKeyTagRegex = new Regex(
            @"<machineKey\b[^>]*>",
            RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);
        private static readonly Regex ValidationKeyRegex = new Regex(
            @"validationKey\s*=\s*""([^""]*)""",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        // 前提 3：旧算法兼容模式（HMAC-SHA1 结构复现条件）。
        private static readonly Regex CompatibilityModeRegex = new Regex(
            @"compatibilityMode\s*=\s*""([^""]+)""",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        // 前提 0（访问限制形态）：Forms 认证 / URL 授权守卫的路径才是绕过目标。
        private static readonly Regex FormsAuthRegex = new Regex(
            @"<authentication\b[^>]*mode\s*=\s*""Forms""",
            RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);
        // 站点物理路径（applicationHost.config 的 virtualDirectory），用于定位站点级 web.config。
        private static readonly Regex PhysicalPathRegex = new Regex(
            @"physicalPath\s*=\s*""([^""]+)""",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        /// <summary>站点级 web.config 扫描上限（防超大机器上遍历过久）。</summary>
        private const int MaxSiteWebConfigScan = 8;

        private readonly IFileTextReader _reader;
        private readonly string _windowsDir;

        public AspNetConfigInspector(IFileTextReader reader, string windowsDir)
        {
            if (reader == null) throw new ArgumentNullException("reader");
            _reader = reader;
            _windowsDir = string.IsNullOrEmpty(windowsDir)
                ? Environment.GetFolderPath(Environment.SpecialFolder.Windows)
                : windowsDir;
        }

        public AspNetConfigInfo Inspect()
        {
            var info = new AspNetConfigInfo
            {
                LegacyPathHandling = LegacyPathHandlingState.Unknown,
                Cookieless = CookielessState.Unknown
            };

            string webConfig = ReadFirstExisting(new[]
            {
                Path.Combine(_windowsDir, "Microsoft.NET", "Framework64", "v4.0.30319", "Config", "web.config"),
                Path.Combine(_windowsDir, "Microsoft.NET", "Framework", "v4.0.30319", "Config", "web.config")
            });
            string machineWebConfigPath = Path.Combine(
                _windowsDir, "Microsoft.NET", "Framework64", "v4.0.30319", "Config", "web.config");
            if (webConfig != null)
            {
                info.Checked = true;
                info.LegacyPathHandling = ParseLegacyPathHandling(webConfig);
                info.Cookieless = ParseCookieless(webConfig);
                // 105519 前提（机器级）：静态 machineKey / 旧算法兼容模式 / Forms 认证。
                ScanWebConfigFor105519(info, webConfig, machineWebConfigPath);
            }

            string appHost = _reader.ReadAllText(Path.Combine(
                _windowsDir, "System32", "inetsrv", "config", "applicationHost.config"));
            if (appHost != null)
            {
                info.AppHostChecked = true;
                Match section = AppPoolSectionRegex.Match(appHost);
                string poolsXml = section.Success ? section.Groups[1].Value : string.Empty;
                info.AppPoolCount = CountMatches(AppPoolAddRegex, poolsXml);
                info.NoManagedCodePoolCount = CountMatches(NoManagedCodeRegex, poolsXml);
                if (info.Cookieless == CookielessState.Unknown)
                    info.Cookieless = ParseCookieless(appHost);
                // 105519 前提 1：静态扩展名 → 托管处理器映射（ASP.NET 管道介入面）。
                ScanManagedStaticHandlers(info, appHost);
                // 105519 前提（站点级，可读才查）：各站点根 web.config 的 machineKey 等。
                ScanSiteWebConfigs(info, appHost);
            }

            BuildLines(info);
            return info;
        }

        private void BuildLines(AspNetConfigInfo info)
        {
            if (!info.Checked && !info.AppHostChecked)
            {
                info.Lines.Add(L.Get("config.unreadable"));
                return;
            }
            if (info.Checked)
            {
                switch (info.LegacyPathHandling)
                {
                    case LegacyPathHandlingState.Disabled:
                        info.Lines.Add(L.Get("config.legacy.disabled")); break;
                    case LegacyPathHandlingState.Enabled:
                        info.Lines.Add(L.Get("config.legacy.enabled")); break;
                    default:
                        info.Lines.Add(L.Get("config.legacy.notSet")); break;
                }
                info.Lines.Add(info.Cookieless == CookielessState.Enabled
                    ? L.Get("config.cookieless.enabled")
                    : L.Get("config.cookieless.disabled"));
            }
            if (info.AppHostChecked)
            {
                info.Lines.Add(L.Format("config.pools", info.AppPoolCount, info.NoManagedCodePoolCount));
            }
            else
            {
                info.Lines.Add(L.Get("config.appHostNoAccess"));
            }
            Append105519Lines(info);
            info.Lines.Add(L.Get("config.scopeNote"));
        }

        /// <summary>CVE-2026-105519 利用前提的姿态行（仅当至少一处配置可读时输出）。</summary>
        private static void Append105519Lines(AspNetConfigInfo info)
        {
            if (!info.Checked && !info.AppHostChecked) return;

            if (info.ManagedStaticHandlers.Count > 0)
            {
                string shown = string.Join(", ", info.ManagedStaticHandlers.GetRange(
                    0, Math.Min(4, info.ManagedStaticHandlers.Count)).ToArray());
                if (info.ManagedStaticHandlers.Count > 4) shown += " …";
                info.Lines.Add(L.Format("config.105519.handlersFound", shown));
            }
            else
            {
                info.Lines.Add(L.Get("config.105519.handlersNone"));
            }

            if (info.StaticMachineKeyDetected)
            {
                info.Lines.Add(L.Format("config.105519.machineKeyFound",
                    string.Join(", ", info.StaticMachineKeyLocations.ToArray())));
            }
            else
            {
                info.Lines.Add(L.Get("config.105519.machineKeyNone"));
            }

            if (info.CompatibilityMode != null)
                info.Lines.Add(L.Format("config.105519.compat", info.CompatibilityMode));
            if (info.FormsAuthDetected)
                info.Lines.Add(L.Get("config.105519.forms"));
            info.Lines.Add(L.Get("config.105519.scope"));
        }

        /// <summary>扫描一段 web.config 文本的 105519 前提；命中静态 machineKey 时记录文件位置。
        /// 安全口径：只判存在性，密钥值不读取、不存储、不输出。</summary>
        private void ScanWebConfigFor105519(AspNetConfigInfo info, string content, string locationForReport)
        {
            foreach (Match tag in MachineKeyTagRegex.Matches(content ?? string.Empty))
            {
                Match vk = ValidationKeyRegex.Match(tag.Value);
                if (!vk.Success) continue;
                string key = (vk.Groups[1].Value ?? string.Empty).Trim();
                if (key.Length == 0) continue;
                if (key.IndexOf("AutoGenerate", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                info.StaticMachineKeyDetected = true;
                if (!info.StaticMachineKeyLocations.Contains(locationForReport))
                    info.StaticMachineKeyLocations.Add(locationForReport);
            }
            Match compat = CompatibilityModeRegex.Match(content ?? string.Empty);
            if (compat.Success && info.CompatibilityMode == null)
                info.CompatibilityMode = compat.Groups[1].Value;
            if (FormsAuthRegex.IsMatch(content ?? string.Empty))
                info.FormsAuthDetected = true;
        }

        /// <summary>applicationHost.config 的 handlers 节：静态扩展名 → 托管处理器。</summary>
        private static void ScanManagedStaticHandlers(AspNetConfigInfo info, string appHost)
        {
            foreach (Match section in HandlersSectionRegex.Matches(appHost ?? string.Empty))
            {
                foreach (Match add in HandlerAddRegex.Matches(section.Groups[1].Value))
                {
                    Match path = HandlerPathRegex.Match(add.Value);
                    Match type = HandlerTypeRegex.Match(add.Value);
                    if (!path.Success || !type.Success) continue;
                    string entry = path.Groups[1].Value + " -> " + type.Groups[1].Value;
                    if (!info.ManagedStaticHandlers.Contains(entry))
                        info.ManagedStaticHandlers.Add(entry);
                }
            }
        }

        /// <summary>按 applicationHost.config 的站点物理路径逐个读取站点根 web.config（上限保护，
        /// 无权限/不存在时静默跳过——姿态参考，缺检不等于安全）。</summary>
        private void ScanSiteWebConfigs(AspNetConfigInfo info, string appHost)
        {
            var seen = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int scanned = 0;
            foreach (Match m in PhysicalPathRegex.Matches(appHost ?? string.Empty))
            {
                if (scanned >= MaxSiteWebConfigScan) break;
                string root = (m.Groups[1].Value ?? string.Empty).Trim();
                if (root.Length == 0 || !seen.Add(root)) continue;
                scanned++;
                string text = _reader.ReadAllText(Path.Combine(root, "web.config"));
                if (text != null)
                    ScanWebConfigFor105519(info, text, Path.Combine(root, "web.config"));
            }
        }

        private static LegacyPathHandlingState ParseLegacyPathHandling(string content)
        {
            Match m = LegacySwitchRegex.Match(content ?? string.Empty);
            if (!m.Success) return LegacyPathHandlingState.NotSet;
            return string.Equals(m.Groups[1].Value, "false", StringComparison.OrdinalIgnoreCase)
                ? LegacyPathHandlingState.Disabled
                : LegacyPathHandlingState.Enabled;
        }

        private static CookielessState ParseCookieless(string content)
        {
            Match m = CookielessRegex.Match(content ?? string.Empty);
            if (!m.Success) return CookielessState.Disabled; // 默认 cookieless="false"
            string v = (m.Groups[1].Value ?? string.Empty).Trim();
            bool enabled = string.Equals(v, "true", StringComparison.OrdinalIgnoreCase)
                || string.Equals(v, "UseDeviceProfile", StringComparison.OrdinalIgnoreCase)
                || string.Equals(v, "AutoPostBack", StringComparison.OrdinalIgnoreCase);
            return enabled ? CookielessState.Enabled : CookielessState.Disabled;
        }

        private static int CountMatches(Regex regex, string content)
        {
            int count = 0;
            foreach (Match m in regex.Matches(content ?? string.Empty)) count++;
            return count;
        }

        private string ReadFirstExisting(string[] candidates)
        {
            foreach (string p in candidates)
            {
                string text = _reader.ReadAllText(p);
                if (text != null) return text;
            }
            return null;
        }
    }
}