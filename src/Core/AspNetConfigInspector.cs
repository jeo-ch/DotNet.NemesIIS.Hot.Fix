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
            if (webConfig != null)
            {
                info.Checked = true;
                info.LegacyPathHandling = ParseLegacyPathHandling(webConfig);
                info.Cookieless = ParseCookieless(webConfig);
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
            info.Lines.Add(L.Get("config.scopeNote"));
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