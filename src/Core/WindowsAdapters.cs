using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Security;
using System.ServiceProcess;
using Microsoft.Win32;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>基于真实注册表的 OS 读取器。</summary>
    public sealed class WindowsOsRegistryReader : IOsRegistryReader
    {
        private const string CurrentVersion = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

        public string GetString(string keyPath, string valueName)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(NormalizePath(keyPath)))
                {
                    if (key == null) return null;
                    object v = key.GetValue(valueName);
                    return v == null ? null : Convert.ToString(v);
                }
            }
            catch (SecurityException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        public int GetInt(string keyPath, string valueName)
        {
            string raw = GetString(keyPath, valueName);
            int result;
            if (int.TryParse(raw, out result)) return result;
            return 0;
        }

        /// <summary>去掉 HKEY_LOCAL_MACHINE\ 前缀，OpenSubKey 只接受子键路径。</summary>
        internal static string NormalizePath(string keyPath)
        {
            if (string.IsNullOrEmpty(keyPath)) return keyPath;
            string p = keyPath.TrimStart('\\');
            string[] prefixes = { @"HKEY_LOCAL_MACHINE\", @"HKLM\", @"HKEY_LOCAL_MACHINE/", @"HKLM/" };
            foreach (string prefix in prefixes)
            {
                if (p.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return p.Substring(prefix.Length);
            }
            return p;
        }
    }

    /// <summary>基于真实注册表的 .NET Framework 读取器，显式区分 32/64 位视图。</summary>
    public sealed class WindowsNetFxRegistryReader : INetFxRegistryReader
    {
        private static RegistryView ToView(RegistryViewLite view)
        {
            switch (view)
            {
                case RegistryViewLite.Registry32: return RegistryView.Registry32;
                case RegistryViewLite.Registry64: return RegistryView.Registry64;
                default: return RegistryView.Default;
            }
        }

        public int? GetDword(string keyPath, string valueName, RegistryViewLite view)
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, ToView(view)))
                using (var key = baseKey.OpenSubKey(keyPath))
                {
                    if (key == null) return null;
                    object v = key.GetValue(valueName, null);
                    if (v == null) return null;
                    if (v is int) return (int)v;
                    int parsed;
                    if (int.TryParse(v.ToString(), out parsed)) return parsed;
                    return null;
                }
            }
            catch (Exception) { return null; }
        }

        public string GetString(string keyPath, string valueName, RegistryViewLite view)
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, ToView(view)))
                using (var sub = baseKey.OpenSubKey(keyPath))
                {
                    if (sub == null) return null;
                    object v = sub.GetValue(valueName, null);
                    return v == null ? null : v.ToString();
                }
            }
            catch (Exception) { return null; }
        }

        public bool KeyExists(string keyPath, RegistryViewLite view)
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, ToView(view)))
                using (var key = baseKey.OpenSubKey(keyPath))
                {
                    return key != null;
                }
            }
            catch (Exception) { return false; }
        }
    }

    /// <summary>基于真实文件系统的文件版本读取器。</summary>
    public sealed class WindowsFileInspector : IFileInspector
    {
        public bool FileExists(string path)
        {
            try { return File.Exists(path); }
            catch (Exception) { return false; }
        }

        public string GetFileVersion(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(path);
                return fvi.FileVersion;
            }
            catch (Exception) { return null; }
        }

        public DateTime? GetLastWriteTimeUtc(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
                return File.GetLastWriteTimeUtc(path);
            }
            catch (Exception) { return null; }
        }
    }

    /// <summary>基于真实系统的 IIS / ASP.NET 状态读取器。</summary>
    public sealed class WindowsIisInspector : IIisInspector
    {
        public bool IsIisInstalled()
        {
            try
            {
                using (var sc = new ServiceController("W3SVC"))
                {
                    // W3SVC 服务存在即视为安装了 IIS（无论是否运行）；
                    // 服务不存在时访问 Status 会抛异常 → 走注册表 InetSrv 兜底判断。
                    // （discard 写法仅为触发服务存在性检查，避免 CS0219 未用变量警告。）
                    _ = sc.Status;
                    return true;
                }
            }
            catch (Exception)
            {
                // 服务不存在时通过注册表 InetSrv 兜底判断
                try
                {
                    using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\InetSrv"))
                        return key != null;
                }
                catch (Exception) { return false; }
            }
        }

        /// <summary>
        /// ASP.NET 是否注册进 IIS（B6 双口径）：
        ///  1) 注册表 ASP.NET 键存在 → 机器上装过 ASP.NET（必要条件）；
        ///  2) applicationHost.config 中存在 ASP.NET 处理程序映射 → 真正挂载进 IIS（充分条件）。
        /// 原实现只查注册表键，把"装过 ASP.NET"误报为"已注册"，暴露面判定偏激进。
        /// 配置读取失败时退回注册表口径（fail-open，避免环境异常导致误报"未注册"）。
        /// </summary>
        public bool IsAspNetRegistered()
        {
            if (!AspNetRegistryKeyExists()) return false;
            bool? mapped = IsAspNetMappedInConfigFile(HostConfigPath());
            return mapped ?? true;
        }

        private static string HostConfigPath()
        {
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            return Path.Combine(winDir, "system32", "inetsrv", "config", "applicationHost.config");
        }

        private static bool AspNetRegistryKeyExists()
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\ASP.NET"))
                {
                    if (key != null) return true;
                }
                using (var key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\WOW6432Node\Microsoft\ASP.NET"))
                {
                    return key != null;
                }
            }
            catch (Exception) { return false; }
        }

        /// <summary>
        /// 检查 IIS applicationHost.config 是否包含 ASP.NET 处理程序映射。
        /// 返回 true=已挂载；false=配置可读但无映射；null=配置缺失/读取失败（无法判定）。
        /// 判定逻辑在 <see cref="AspNetHandlerMap"/>（纯逻辑、可独立测试），本方法只做文件读取。
        /// </summary>
        internal static bool? IsAspNetMappedInConfigFile(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return null;
            try
            {
                return AspNetHandlerMap.Check(File.ReadAllText(path));
            }
            catch (Exception) { return null; }
        }

        public string GetW3SvcStatus()
        {
            try
            {
                using (var sc = new ServiceController("W3SVC"))
                    return sc.Status.ToString();
            }
            catch (Exception) { return L.Get("service.notFound"); }
        }

        public string GetAspNetFeatureState()
        {
            // IIS-ASPNET45 可选功能状态：通过 DISM 查询开销较大，这里以文件存在性近似。
            try
            {
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                string aspnetFilter = Path.Combine(winDir, "system32", "aspnet_filter.dll");
                return File.Exists(aspnetFilter) ? L.Get("service.enabled") : L.Get("service.disabled");
            }
            catch (Exception) { return L.Get("service.unknown"); }
        }
    }

    /// <summary>基于真实注册表的待重启信号读取器（只读，免提权）。</summary>
    public sealed class WindowsRebootSignalReader : IRebootSignalReader
    {
        public bool KeyExists(string keyPath)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(WindowsOsRegistryReader.NormalizePath(keyPath)))
                    return key != null;
            }
            catch (SecurityException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        public bool ValueExists(string keyPath, string valueName)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(WindowsOsRegistryReader.NormalizePath(keyPath)))
                {
                    if (key == null) return false;
                    return key.GetValue(valueName) != null;
                }
            }
            catch (SecurityException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        public DateTime? KeyLastWriteTimeUtc(string keyPath)
        {
            // .NET 的 RegistryKey 不暴露 LastWriteTime，走 NtQueryKey(KeyBasicInformation)：
            // KEY_BASIC_INFORMATION 头 8 字节即 LastWriteTime（FILETIME，100ns，1601 起）。
            // 任何失败（平台不支持/无权限/键不存在）返回 null，调用方走保守路径。
            IntPtr handle;
            int rc = RegOpenKeyEx(HKEY_LOCAL_MACHINE, WindowsOsRegistryReader.NormalizePath(keyPath),
                0, KEY_READ, out handle);
            if (rc != 0) return null;
            try
            {
                IntPtr buf = System.Runtime.InteropServices.Marshal.AllocHGlobal(64);
                try
                {
                    int returnLength;
                    rc = NtQueryKey(handle, KEY_BASIC_INFORMATION, buf, 64, out returnLength);
                    if (rc != 0) return null;
                    long fileTime = System.Runtime.InteropServices.Marshal.ReadInt64(buf);
                    if (fileTime == 0) return null;
                    return DateTime.FromFileTimeUtc(fileTime);
                }
                finally
                {
                    System.Runtime.InteropServices.Marshal.FreeHGlobal(buf);
                }
            }
            catch (Exception) { return null; }
            finally
            {
                RegCloseKey(handle);
            }
        }

        private static readonly IntPtr HKEY_LOCAL_MACHINE = new IntPtr(unchecked((int)0x80000002));
        private const int KEY_READ = 0x20019;
        private const int KEY_BASIC_INFORMATION = 0;

        public string[] ReadValueStrings(string keyPath, string valueName)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(WindowsOsRegistryReader.NormalizePath(keyPath)))
                {
                    if (key == null) return null;
                    return key.GetValue(valueName) as string[];
                }
            }
            catch (SecurityException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (Exception) { return null; }
        }

        [System.Runtime.InteropServices.DllImport("advapi32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern int RegOpenKeyEx(IntPtr hKey, string subKey, int options, int samDesired, out IntPtr phkResult);
        [System.Runtime.InteropServices.DllImport("advapi32.dll")]
        private static extern int RegCloseKey(IntPtr hKey);
        [System.Runtime.InteropServices.DllImport("ntdll.dll")]
        private static extern int NtQueryKey(IntPtr keyHandle, int keyInformationClass,
            IntPtr keyInformation, int keyInformationLength, out int returnLength);
    }

    /// <summary>系统开机时间估计（kernel32 GetTickCount64，Win7+，免提权）。
    /// 注意：GetTickCount64 不计入睡眠/休眠时长，混合睡眠场景下估计值可能偏晚；
    /// 消费方必须配合 RebootPendingPolicy.StaleMargin 的保守裕量使用。</summary>
    public static class BootClock
    {
        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

        public static DateTime? EstimateBootTimeUtc()
        {
            try
            {
                return DateTime.UtcNow - TimeSpan.FromMilliseconds(GetTickCount64());
            }
            catch (Exception) { return null; }
        }
    }

    /// <summary>基于真实文件系统的配置文件文本读取器（读取失败/无权限返回 null，调用方优雅降级）。</summary>
    public sealed class WindowsFileTextReader : IFileTextReader
    {
        public string ReadAllText(string path)
        {
            try
            {
                return File.Exists(path) ? File.ReadAllText(path) : null;
            }
            catch (Exception) { return null; }
        }

        public bool FileExists(string path)
        {
            try { return File.Exists(path); }
            catch (Exception) { return false; }
        }
    }

    /// <summary>
    /// QFE 回退探针：WUA COM 不可用时（企业服务器禁用/损坏 Windows Update 服务后，
    /// 后期绑定调用常抛 TargetInvocationException）改用 WMI Win32_QuickFixEngineering
    /// 读取已装 KB 列表——与现场核查脚本的 V3 同源口径。
    /// 读不到时返回 CheckFailed，调用方据此降级，绝不把"查不了"当成"未安装"。
    /// </summary>
    internal static class QfeKbProbe
    {
        internal static KbCheckResult Check(string kbNumber)
        {
            var result = new KbCheckResult { State = KbInstallState.CheckFailed };
            if (string.IsNullOrEmpty(kbNumber)) return result;
            try
            {
                string needle = "KB" + kbNumber;
                using (var searcher = new ManagementObjectSearcher(
                    "SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"))
                using (ManagementObjectCollection set = searcher.Get())
                {
                    foreach (ManagementBaseObject o in set)
                    {
                        string id = Convert.ToString(o["HotFixID"]);
                        if (id == null || id.IndexOf(needle, StringComparison.OrdinalIgnoreCase) < 0)
                            continue;
                        result.State = KbInstallState.Installed;
                        object on = o["InstalledOn"];
                        DateTime dt;
                        if (on is DateTime && ((DateTime)on).Year > 2000)
                        {
                            dt = (DateTime)on;
                        }
                        else if (DateTime.TryParse(Convert.ToString(on), CultureInfo.InvariantCulture,
                                 DateTimeStyles.None, out dt) && dt.Year > 2000)
                        {
                            // InstalledOn 个别环境以字符串返回
                        }
                        else
                        {
                            dt = DateTime.MinValue;
                        }
                        if (dt != DateTime.MinValue)
                            result.InstalledDateUtc = dt.ToUniversalTime();
                        break;
                    }
                }
            }
            catch (Exception)
            {
                return new KbCheckResult { State = KbInstallState.CheckFailed };
            }
            return result;
        }
    }

    /// <summary>
    /// CBS 组件存储注册表探针（第三 KB 核对通道）：WUA 与 WMI 双坏的真机上仍能看见
    /// "已登记安装"。判定逻辑在 CbsKbProbe.Evaluate（保守：仅 CurrentState=0x70 报已装）。
    /// </summary>
    internal static class CbsRegistryKbProbe
    {
        private const string PackagesKey =
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";

        internal static KbCheckResult Check(string kbNumber)
        {
            using (var baseKey = Registry.LocalMachine.OpenSubKey(PackagesKey))
            {
                if (baseKey == null) return new KbCheckResult { State = KbInstallState.CheckFailed };
                return CbsKbProbe.Evaluate(kbNumber,
                    () => baseKey.GetSubKeyNames(),
                    name =>
                    {
                        using (var pkg = baseKey.OpenSubKey(name))
                        {
                            object st = pkg == null ? null : pkg.GetValue("CurrentState");
                            return st is int ? (int)st : (int?)null;
                        }
                    });
            }
        }
    }

    /// <summary>Windows Update 服务（wuauserv）状态探针：非 Running 时给出本地化提示后缀。</summary>
    internal static class WuaServiceProbe
    {
        internal static string StateSuffix()
        {
            try
            {
                using (var sc = new ServiceController("wuauserv"))
                {
                    ServiceControllerStatus st = sc.Status;
                    if (st == ServiceControllerStatus.Running) return null;
                    if (st == ServiceControllerStatus.Stopped || st == ServiceControllerStatus.StartPending)
                        return L.Get("wua.svc.stopped");
                    return L.Get("wua.svc.other");
                }
            }
            catch (Exception) { return null; }
        }
    }
}
