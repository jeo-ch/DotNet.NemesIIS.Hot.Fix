using System;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 待重启判定策略（纯函数，可单测）。
    ///
    /// 背景（真机反馈）：PendingFileRenameOperations 在重启后仍可能存在——
    /// Session Manager 在开机时处理重命名，失败/未完成或第三方安装程序遗留的
    /// 条目会跨重启存活。此时若 CBS RebootPending 与 WU RebootRequired 两个
    /// 权威信号都不存在、且磁盘文件版本已达基线，"仅剩 PFR"不应再把复验结论
    /// 降级为"待重启生效"（假警报），而应输出残留说明。
    ///
    /// 判据：Session Manager 键的最后写入时间 &lt; 系统本次开机时间 - 裕量。
    /// 键的 LastWriteTime 会随 PFR 值写入而更新，因此：
    ///  - 写入早于开机 → 条目在开机前就已存在且仍存活 → 残留；
    ///  - 写入不早于开机 → 本次会话内新写入 → 按待重启处理（保守）。
    /// 时间不可得（探针失败）时调用方必须走保守路径（当作待重启）。
    /// </summary>
    public static class RebootPendingPolicy
    {
        /// <summary>保守裕量：键最后写入至少早于开机时间这么多才判残留。
        /// 防御开机时间估计偏差（GetTickCount64 不计入睡眠/休眠时长，
        /// 混合睡眠场景下开机时间可能被高估）与文件时间戳粒度。</summary>
        public static readonly TimeSpan StaleMargin = TimeSpan.FromMinutes(5);

        /// <summary>键最后写入时间是否早到可以判定为"本次开机前的残留"。</summary>
        public static bool IsStaleRename(DateTime keyLastWriteUtc, DateTime bootTimeUtc)
        {
            if (bootTimeUtc == default(DateTime) || keyLastWriteUtc == default(DateTime))
                return false; // 时间未知 → 不判残留（保守）
            return keyLastWriteUtc.Add(RebootPendingPolicy.StaleMargin) < bootTimeUtc;
        }
    }
}