using System;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// CBS 组件存储包键的纯判定逻辑（注册表读取在 WindowsAdapters 的 CbsRegistryKbProbe 中注入）。
    ///
    /// 背景：WUA COM 与 WMI 在个别真机上同时损坏（搜索抛异常、Caption 返回主机名），
    /// 两条核对通道都失效时工具看不到"已登记安装"的 KB，只能照列方案。本探针作为第三通道，
    /// 直接读组件存储注册表（HKLM\...\Component Based Servicing\Packages）。
    ///
    /// 保守语义（宁可漏报"已装"，不可误报）：
    ///  - 仅当包名含 "KB&lt;kb&gt;~" 且 CurrentState == 0x70（Installed）才报 Installed；
    ///  - 命中包但状态为其它值（Superseded / Staged / Pending 等）→ NotFound；
    ///  - 无命中包 → NotFound；枚举失败/键不存在 → CheckFailed（不作任何推断）。
    /// 误报"已装"会把真没打的机器引向"只重启即可"，危害大于漏报，故状态判定只认 0x70。
    /// </summary>
    internal static class CbsKbProbe
    {
        /// <summary>CBS 包状态：Installed（0x70）。其它状态值一律不视为已安装。</summary>
        internal const int StateInstalled = 0x70;

        /// <summary>
        /// 判定逻辑。names 返回包键子键名数组（键不存在返回 null）；state 返回指定包键的
        /// CurrentState（读取失败返回 null）。委托内部异常由本方法捕获降级。
        /// </summary>
        internal static KbCheckResult Evaluate(string kbNumber, Func<string[]> names, Func<string, int?> state)
        {
            var result = new KbCheckResult { State = KbInstallState.CheckFailed };
            if (string.IsNullOrEmpty(kbNumber) || names == null || state == null) return result;

            string[] subKeys;
            try { subKeys = names(); }
            catch (Exception) { return result; }
            if (subKeys == null) return result; // 键不存在：无法判定

            string needle = "KB" + kbNumber + "~";
            foreach (string name in subKeys)
            {
                if (name == null || name.IndexOf(needle, StringComparison.OrdinalIgnoreCase) < 0) continue;
                int? st;
                try { st = state(name); }
                catch (Exception) { continue; }
                if (st.HasValue && st.Value == StateInstalled)
                {
                    result.State = KbInstallState.Installed;
                    return result;
                }
            }
            // 枚举成功但无 Installed 态命中（含完全无匹配包）：按未安装处理。
            result.State = KbInstallState.NotFound;
            return result;
        }
    }
}