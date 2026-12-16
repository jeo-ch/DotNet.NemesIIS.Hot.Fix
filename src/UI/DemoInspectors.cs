using System;
using DotNet.NemesIIS.Hot.Fix.Core;

namespace DotNet.NemesIIS.Hot.Fix.UI
{
    /// <summary>
    /// --demo 演示模式数据源：模拟一台"Windows Server 2022 21H2、IIS + ASP.NET 已注册、
    /// .NET 4.8 与 3.5 两个分支均低于修复基线"的典型易受攻击主机。
    /// 仅用于 README 截图与文档演示：不读写任何真实系统状态，修复动作在演示模式下被禁用。
    /// 所有数值均为虚构的示例数据，与真实主机无关。
    /// </summary>
    internal static class DemoData
    {
        public const string MachineName = "WEB-SRV-01";
        public const string OsProductName = "Windows Server 2022 Standard";
        public const string OsDisplayVersion = "21H2";
        public const int OsBuild = 20348;
        public const int OsUbr = 2892;

        // 4.8 分支：Release=528449 → 4.8；System.Web.dll 4.8.4494.0 < 基线 4.8.4813.0 → 受影响
        public const int Net4Release = 528449;
        public const string Net4RegistryVersion = "4.8.03761";
        public const string SystemWebVersion = "4.8.4494.0";

        // 3.5 分支：mscorwks.dll 2.0.50727.9161 < 基线 2.0.50727.9192 → 受影响
        public const string Net35RegistryVersion = "2.0.50727.9161";
        public const string MscorwksVersion = "2.0.50727.9161 (WinRelRS6.050727-9100)";
    }

    /// <summary>演示用 OS 注册表读取器：固定返回 DemoData 中的 Server 2022 数据。</summary>
    internal sealed class DemoOsRegistryReader : IOsRegistryReader
    {
        public string GetString(string keyPath, string valueName)
        {
            if (keyPath == null || keyPath.IndexOf("CurrentVersion", StringComparison.OrdinalIgnoreCase) < 0) return null;
            switch (valueName)
            {
                case "ProductName": return DemoData.OsProductName;
                case "DisplayVersion": return DemoData.OsDisplayVersion;
                default: return null;
            }
        }

        public int GetInt(string keyPath, string valueName)
        {
            if (keyPath == null || keyPath.IndexOf("CurrentVersion", StringComparison.OrdinalIgnoreCase) < 0) return 0;
            if (valueName == "CurrentBuild") return DemoData.OsBuild;
            if (valueName == "UBR") return DemoData.OsUbr;
            return 0;
        }
    }

    /// <summary>演示用 .NET 注册表读取器：固定返回 4.8 + 3.5 双分支安装数据。</summary>
    internal sealed class DemoNetFxRegistryReader : INetFxRegistryReader
    {
        private const string Net4FullKey = @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full";
        private const string Net35Key = @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5";

        public int? GetDword(string keyPath, string valueName, RegistryViewLite view)
        {
            if (IsKey(keyPath, Net4FullKey) && valueName == "Release") return DemoData.Net4Release;
            if (IsKey(keyPath, Net35Key) && valueName == "Install") return 1;
            return null;
        }

        public string GetString(string keyPath, string valueName, RegistryViewLite view)
        {
            if (IsKey(keyPath, Net4FullKey) && valueName == "Version") return DemoData.Net4RegistryVersion;
            if (IsKey(keyPath, Net35Key) && valueName == "Version") return DemoData.Net35RegistryVersion;
            return null;
        }

        public bool KeyExists(string keyPath, RegistryViewLite view)
        {
            return IsKey(keyPath, Net4FullKey) || IsKey(keyPath, Net35Key);
        }

        private static bool IsKey(string keyPath, string expected)
        {
            return keyPath != null && keyPath.EndsWith(expected, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>演示用文件读取器：仅为 2.0.50727 / 4.0.30319 两个管线返回固定版本。</summary>
    internal sealed class DemoFileInspector : IFileInspector
    {
        public bool FileExists(string path)
        {
            return path != null &&
                (path.IndexOf("v2.0.50727", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 path.IndexOf("v4.0.30319", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        public string GetFileVersion(string path)
        {
            if (path == null) return null;
            if (path.IndexOf("v2.0.50727", StringComparison.OrdinalIgnoreCase) >= 0) return DemoData.MscorwksVersion;
            if (path.IndexOf("v4.0.30319", StringComparison.OrdinalIgnoreCase) >= 0) return DemoData.SystemWebVersion;
            return null;
        }

        public DateTime? GetLastWriteTimeUtc(string path)
        {
            return FileExists(path) ? new DateTime(2026, 12, 9, 3, 0, 0, DateTimeKind.Utc) : (DateTime?)null;
        }
    }

    /// <summary>演示用 IIS 读取器：IIS 已安装、ASP.NET 已注册、W3SVC 运行中。</summary>
    internal sealed class DemoIisInspector : IIisInspector
    {
        public bool IsIisInstalled() { return true; }
        public bool IsAspNetRegistered() { return true; }
        public string GetW3SvcStatus() { return "Running"; }
        public string GetAspNetFeatureState() { return L.Get("service.enabled"); }
    }
}
