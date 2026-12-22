using System;
using System.Collections.Generic;
using System.Threading;
using DotNet.NemesIIS.Hot.Fix.Core;

namespace DotNet.NemesIIS.Hot.Fix.Tests
{
    // ---- 假注册表（OS） ----
    public sealed class FakeOsRegistry : IOsRegistryReader
    {
        public Dictionary<string, object> Values = new Dictionary<string, object>();
        public string GetString(string key, string name)
        {
            object v;
            return Values.TryGetValue(name, out v) ? Convert.ToString(v) : null;
        }
        public int GetInt(string key, string name)
        {
            object v;
            return Values.TryGetValue(name, out v) ? Convert.ToInt32(v) : 0;
        }
    }

    // ---- 假注册表（.NET Framework，区分视图） ----
    public sealed class FakeNetFxRegistry : INetFxRegistryReader
    {
        // key -> (view -> (name -> value))
        public Dictionary<string, Dictionary<RegistryViewLite, Dictionary<string, object>>> Data =
            new Dictionary<string, Dictionary<RegistryViewLite, Dictionary<string, object>>>();

        public void Set(string key, RegistryViewLite view, string name, object value)
        {
            if (!Data.ContainsKey(key)) Data[key] = new Dictionary<RegistryViewLite, Dictionary<string, object>>();
            if (!Data[key].ContainsKey(view)) Data[key][view] = new Dictionary<string, object>();
            Data[key][view][name] = value;
        }

        public int? GetDword(string key, string name, RegistryViewLite view)
        {
            Dictionary<RegistryViewLite, Dictionary<string, object>> views;
            if (!Data.TryGetValue(key, out views)) return null;
            Dictionary<string, object> vals;
            if (!views.TryGetValue(view, out vals)) return null;
            object v;
            if (!vals.TryGetValue(name, out v)) return null;
            return Convert.ToInt32(v);
        }

        public string GetString(string key, string name, RegistryViewLite view)
        {
            Dictionary<RegistryViewLite, Dictionary<string, object>> views;
            if (!Data.TryGetValue(key, out views)) return null;
            Dictionary<string, object> vals;
            if (!views.TryGetValue(view, out vals)) return null;
            object v;
            if (!vals.TryGetValue(name, out v)) return null;
            return Convert.ToString(v);
        }

        public bool KeyExists(string key, RegistryViewLite view)
        {
            Dictionary<RegistryViewLite, Dictionary<string, object>> views;
            return Data.TryGetValue(key, out views) && views.ContainsKey(view);
        }
    }

    // ---- 假文件检查器 ----
    public sealed class FakeFileInspector : IFileInspector
    {
        public Dictionary<string, string> Versions = new Dictionary<string, string>();
        public Dictionary<string, DateTime> LastWrites = new Dictionary<string, DateTime>();
        public HashSet<string> Existing = new HashSet<string>();

        public void AddFile(string path, string version)
        {
            Existing.Add(path);
            Versions[path] = version;
        }
        public bool FileExists(string path) { return Existing.Contains(path); }
        public string GetFileVersion(string path)
        {
            string v;
            return Versions.TryGetValue(path, out v) ? v : null;
        }
        public DateTime? GetLastWriteTimeUtc(string path)
        {
            DateTime d;
            return LastWrites.TryGetValue(path, out d) ? (DateTime?)d : null;
        }
    }

    // ---- 假 IIS 检查器 ----
    public sealed class FakeIisInspector : IIisInspector
    {
        public bool Installed = true;
        public bool AspNetRegistered = true;
        public string W3Svc = "Running";
        public string Feature = "Enabled";
        public bool IsIisInstalled() { return Installed; }
        public bool IsAspNetRegistered() { return AspNetRegistered; }
        public string GetW3SvcStatus() { return W3Svc; }
        public string GetAspNetFeatureState() { return Feature; }
    }

    // ---- 假下载器 ----
    public sealed class FakeDownloader : IDownloader
    {
        public bool ThrowOnDownload;
        public bool CancelOnDownload;
        public string Content = "fakepackage";
        public void DownloadFile(string url, string destinationPath, IProgress<DownloadProgressInfo> progress, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (ThrowOnDownload) throw new Exception("模拟下载失败");
            if (CancelOnDownload) throw new OperationCanceledException(token);
            System.IO.File.WriteAllText(destinationPath, Content);
            if (progress != null)
                progress.Report(new DownloadProgressInfo { BytesReceived = Content.Length, TotalBytes = Content.Length });
        }
    }

    // ---- 假进程执行器 ----
    public sealed class FakeProcessRunner : IProcessRunner
    {
        public int ExitCodeToReturn = 0;
        public bool StartedToReturn = true;
        public string LastFileName;
        public string LastArguments;
        public bool LastVerbRunAs;
        public ProcessRunResult Run(string fileName, string arguments, bool verbRunAs)
        {
            LastFileName = fileName;
            LastArguments = arguments;
            LastVerbRunAs = verbRunAs;
            return new ProcessRunResult
            {
                Started = StartedToReturn,
                ExitCode = ExitCodeToReturn,
                StandardOutput = "",
                StandardError = ""
            };
        }
    }

    // ---- 假待重启信号读取器 ----
    public sealed class FakeRebootSignalReader : IRebootSignalReader
    {
        public HashSet<string> Keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // 元素格式："keyPath|valueName"
        public HashSet<string> KeyValues = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // 键最后写入时间（UTC）；未登记的键返回 null（模拟探针不可得）。
        public Dictionary<string, DateTime> KeyLastWrites = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        // MULTI_SZ 值（"keyPath|valueName" → 条目数组）。
        public Dictionary<string, string[]> MultiStrings = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);

        public bool KeyExists(string key) { return Keys.Contains(key); }
        public bool ValueExists(string key, string value) { return KeyValues.Contains(key + "|" + value); }
        public DateTime? KeyLastWriteTimeUtc(string key)
        {
            DateTime v;
            return KeyLastWrites.TryGetValue(key, out v) ? (DateTime?)v : null;
        }
        public string[] ReadValueStrings(string key, string value)
        {
            string[] v;
            return MultiStrings.TryGetValue(key + "|" + value, out v) ? v : null;
        }
    }

    // ---- 假 KB 安装状态核对器 ----
    public sealed class FakeKbChecker : IKbInstalledChecker
    {
        public HashSet<string> Installed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, DateTime> Dates = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        /// <summary>为真时模拟 WUA 不可用（所有查询返回 CheckFailed）。</summary>
        public bool FailAll;

        public KbCheckResult Check(string kb)
        {
            if (FailAll) return new KbCheckResult { State = KbInstallState.CheckFailed };
            DateTime d;
            return new KbCheckResult
            {
                State = Installed.Contains(kb) ? KbInstallState.Installed : KbInstallState.NotFound,
                InstalledDateUtc = Dates.TryGetValue(kb, out d) ? d : (DateTime?)null
            };
        }
    }

    // ---- 假 KB 核对器：模拟组件挂死（WUA COM/WMI 无响应） ----
    public sealed class BlockingKbChecker : IKbInstalledChecker
    {
        public KbCheckResult Check(string kbNumber)
        {
            // 永不置位：验证扫描侧的超时保护能放弃挂死探针并降级。
            System.Threading.ManualResetEventSlim gate = new System.Threading.ManualResetEventSlim(false);
            gate.Wait();
            return new KbCheckResult { State = KbInstallState.Installed };
        }
    }

    // ---- 假配置文件文本读取器 ----
    public sealed class FakeFileTextReader : IFileTextReader
    {
        public Dictionary<string, string> Files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        /// <summary>仅存在性（无内容）的路径，如二进制 DLL。</summary>
        public HashSet<string> ExistsOnly = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public string ReadAllText(string path)
        {
            string v;
            return Files.TryGetValue(path, out v) ? v : null;
        }
        public bool FileExists(string path) { return Files.ContainsKey(path) || ExistsOnly.Contains(path); }
    }

    // ---- 假签名校验：通过反射替换 FixService 内部的 verifier 不现实，
    //     故签名逻辑单独用真实 WinVerifyTrust 对"未签名文件"测试（见 Program）。 ----
}
