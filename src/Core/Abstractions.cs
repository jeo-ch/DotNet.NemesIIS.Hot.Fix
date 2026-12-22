using System;
using System.Threading;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>OS 注册表读取抽象（测试可注入假实现）。</summary>
    public interface IOsRegistryReader
    {
        string GetString(string keyPath, string valueName);
        int GetInt(string keyPath, string valueName);
    }

    /// <summary>.NET Framework 检测所需的注册表读取抽象。同时覆盖 32/64 位注册表视图。</summary>
    public interface INetFxRegistryReader
    {
        /// <summary>读取指定视图下的 DWORD，缺失返回 null。</summary>
        int? GetDword(string keyPath, string valueName, RegistryViewLite view);
        /// <summary>读取指定视图下的字符串，缺失返回 null。</summary>
        string GetString(string keyPath, string valueName, RegistryViewLite view);
        /// <summary>键是否存在。</summary>
        bool KeyExists(string keyPath, RegistryViewLite view);
    }

    /// <summary>与 Microsoft.Win32.RegistryView 对应的轻量枚举，避免 Core 依赖具体框架程序集细节。</summary>
    public enum RegistryViewLite
    {
        Default,
        Registry32,
        Registry64
    }

    /// <summary>文件信息读取抽象（文件版本 / 最后写入时间 / 是否存在）。</summary>
    public interface IFileInspector
    {
        bool FileExists(string path);
        string GetFileVersion(string path);
        DateTime? GetLastWriteTimeUtc(string path);
    }

    /// <summary>IIS/ASP.NET 状态读取抽象。</summary>
    public interface IIisInspector
    {
        bool IsIisInstalled();
        bool IsAspNetRegistered();
        string GetW3SvcStatus();
        string GetAspNetFeatureState();
    }

    /// <summary>待重启信号注册表读取抽象（只读，免提权）。</summary>
    public interface IRebootSignalReader
    {
        /// <summary>注册表键是否存在。</summary>
        bool KeyExists(string keyPath);
        /// <summary>注册表键下的值是否存在。</summary>
        bool ValueExists(string keyPath, string valueName);
        /// <summary>读取 MULTI_SZ 类值（如 PendingFileRenameOperations 的条目数组）。
        /// 读取失败/不是多字符串值时返回 null，调用方优雅降级。</summary>
        string[] ReadValueStrings(string keyPath, string valueName);
        /// <summary>注册表键的最后写入时间（UTC）。不可得（平台不支持/无权限）时返回 null，
        /// 调用方必须按保守语义处理（当作时间未知）。</summary>
        DateTime? KeyLastWriteTimeUtc(string keyPath);
    }

    /// <summary>KB 安装状态核对抽象（WUA 本机已安装更新查询；测试可注入假实现）。</summary>
    public interface IKbInstalledChecker
    {
        /// <summary>核对指定 KB 是否已安装。查询失败时返回 State=CheckFailed，不作任何推断。</summary>
        KbCheckResult Check(string kbNumber);
    }

    /// <summary>配置文件文本读取抽象（读取失败/无权限返回 null，调用方优雅降级）。</summary>
    public interface IFileTextReader
    {
        string ReadAllText(string path);
        /// <summary>文件是否存在（存在性探测；无权限/不存在返回 false）。</summary>
        bool FileExists(string path);
    }

    /// <summary>下载进度信息：已接收字节数与可选的总量（服务器未返回 Content-Length 时为 null）。</summary>
    public sealed class DownloadProgressInfo
    {
        public long BytesReceived { get; set; }
        public long? TotalBytes { get; set; }
        /// <summary>百分比（0~100）；总量未知时为 null。调用方（UI）负责节流，避免高频刷新。</summary>
        public int? Percent
        {
            get
            {
                if (TotalBytes.HasValue && TotalBytes.Value > 0)
                {
                    long pct = BytesReceived * 100 / TotalBytes.Value;
                    return (int)(pct > 100 ? 100 : pct);
                }
                return null;
            }
        }
    }

    /// <summary>HTTP 下载抽象（测试可注入假实现）。token 用于取消下载（N5）。</summary>
    public interface IDownloader
    {
        void DownloadFile(string url, string destinationPath, IProgress<DownloadProgressInfo> progress, CancellationToken token);
    }

    /// <summary>进程执行抽象（测试可注入假实现）。</summary>
    public interface IProcessRunner
    {
        ProcessRunResult Run(string fileName, string arguments, bool verbRunAs);
    }

    /// <summary>进程执行结果。</summary>
    public sealed class ProcessRunResult
    {
        public int ExitCode { get; set; }
        public string StandardOutput { get; set; }
        public string StandardError { get; set; }
        public bool Started { get; set; }
    }

    /// <summary>日志抽象。</summary>
    public interface ILogger
    {
        void Log(string message, LogLevel level);
    }

    public enum LogLevel
    {
        Info,
        Success,
        Warning,
        Error
    }

    /// <summary>空日志实现。</summary>
    public sealed class NullLogger : ILogger
    {
        public void Log(string message, LogLevel level) { }
    }

    /// <summary>基于委托的 IProgress 实现，便于把进度回调映射到任意委托。</summary>
    public sealed class DelegateProgress<T> : IProgress<T>
    {
        private readonly Action<T> _action;
        public DelegateProgress(Action<T> action) { _action = action; }
        public void Report(T value) { if (_action != null) _action(value); }
    }
}
