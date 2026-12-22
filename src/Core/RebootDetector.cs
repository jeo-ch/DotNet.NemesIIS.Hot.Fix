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
        /// <summary>系统开机时间提供者（UTC）；null 或抛异常时按时间未知处理（保守）。</summary>
        private readonly Func<DateTime?> _bootTimeUtc;

        public RebootDetector(IRebootSignalReader reader, Func<DateTime?> bootTimeUtcProvider = null)
        {
            if (reader == null) throw new ArgumentNullException("reader");
            _reader = reader;
            _bootTimeUtc = bootTimeUtcProvider;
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
                {
                    info.PfrPresent = true;
                    // 条目样本（最多 5 条）：现场可直观看到待替换的是哪些文件，
                    // 与 .NET 路径无关的条目即是残留/第三方安装程序遗留的直接证据。
                    try
                    {
                        string[] entries = _reader.ReadValueStrings(SessionManagerKey, PendingFileRenameValue);
                        if (entries != null)
                            for (int i = 0; i < entries.Length && i < 5; i++)
                                if (!string.IsNullOrEmpty(entries[i]))
                                    info.PfrEntries.Add(entries[i]);
                    }
                    catch (Exception) { }
                    // PFR 跨重启残留是已知现象（重命名失败/第三方安装程序遗留）。
                    // 用"键最后写入时间 vs 本次开机时间"区分残留与本次会话内的
                    // 新写入：残留不计入待重启信号（报告输出说明）；时间不可得
                    // 或写入不早于开机 → 保守计入。判定原因随报告输出（透明度）。
                    DateTime? keyWrite = null;
                    try { keyWrite = _reader.KeyLastWriteTimeUtc(SessionManagerKey); }
                    catch (Exception) { }
                    DateTime? boot = null;
                    try { if (_bootTimeUtc != null) boot = _bootTimeUtc(); }
                    catch (Exception) { }
                    info.PfrKeyLastWriteUtc = keyWrite;
                    info.BootTimeUtc = boot;
                    // 条目与 .NET 路径的关联性（有样本时才有结论）：全部条目都不涉及
                    // .NET 组件路径 → "与本 CVE 补丁替换无关"的直接证据，报告输出提示。
                    // 口径不变：仍保守计入待重启（PFR 语义是"有重命名待完成"），
                    // 修复生效与否永远以文件版本基线为准。
                    if (info.PfrEntries.Count > 0)
                    {
                        bool touchesNet = false;
                        foreach (string entry in info.PfrEntries)
                        {
                            if (entry == null) continue;
                            if (entry.IndexOf("microsoft.net", StringComparison.OrdinalIgnoreCase) >= 0
                                || entry.IndexOf(@"v2.0.50727", StringComparison.OrdinalIgnoreCase) >= 0
                                || entry.IndexOf(@"v4.0.30319", StringComparison.OrdinalIgnoreCase) >= 0)
                            { touchesNet = true; break; }
                        }
                        info.PfrTouchesNet = touchesNet;
                    }
                    info.PfrStale = keyWrite.HasValue && boot.HasValue &&
                        RebootPendingPolicy.IsStaleRename(keyWrite.Value, boot.Value);
                    if (!info.PfrStale)
                    {
                        info.Signals.Add(L.Get("reboot.signal.pfro"));
                        info.PfrReason = (!keyWrite.HasValue || !boot.HasValue)
                            ? "probeUnavailable"   // 探针失败/权限不足 → 保守口径
                            : "writtenAfterBoot";  // 写入不早于开机（含裕量内）→ 按口径计入
                    }
                    else
                    {
                        info.PfrReason = "stale";
                    }
                }
            }
            catch (Exception) { }
            info.RebootPending = info.Signals.Count > 0;
            return info;
        }
    }
}