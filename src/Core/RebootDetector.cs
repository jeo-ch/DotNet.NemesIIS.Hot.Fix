using System;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 待重启标志检测（只读注册表，免提权）。
    ///
    /// 依据公开运维实践，三个规范信号任一命中即视为"存在待重启的工作"：
    ///  1. CBS RebootPending —— 组件服务（含大量 .msu 安装）等待重启完成；
    ///  2. Windows Update Auto Update RebootRequired —— WU/WUA 安装后等待重启；
    ///  3. Session Manager PendingFileRenameOperations —— 有文件替换在等待重启。
    ///
    /// 对本工具的意义（"重启纪律"）：.NET 补丁装完后，已加载旧 System.Web 的
    /// w3wp/CLR 不会自动更换运行时。待重启标志存在时，"文件版本达标"不能
    /// 宣告"修复已生效"——复验结论必须降级为"待重启生效"。
    /// </summary>
    public sealed class RebootDetector
    {
        private const string CbsRebootPendingKey =
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
        private const string WuRebootRequiredKey =
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
        private const string SessionManagerKey =
            @"SYSTEM\CurrentControlSet\Control\Session Manager";
        private const string PendingFileRenameValue = "PendingFileRenameOperations";

        private readonly IRebootSignalReader _reader;

        public RebootDetector(IRebootSignalReader reader)
        {
            if (reader == null) throw new ArgumentNullException("reader");
            _reader = reader;
        }

        public RebootInfo Detect()
        {
            var info = new RebootInfo();
            try
            {
                if (_reader.KeyExists(CbsRebootPendingKey))
                    info.Signals.Add(L.Get("reboot.signal.cbs"));
            }
            catch (Exception) { }
            try
            {
                if (_reader.KeyExists(WuRebootRequiredKey))
                    info.Signals.Add(L.Get("reboot.signal.wu"));
            }
            catch (Exception) { }
            try
            {
                if (_reader.ValueExists(SessionManagerKey, PendingFileRenameValue))
                    info.Signals.Add(L.Get("reboot.signal.pfro"));
            }
            catch (Exception) { }
            info.RebootPending = info.Signals.Count > 0;
            return info;
        }
    }
}