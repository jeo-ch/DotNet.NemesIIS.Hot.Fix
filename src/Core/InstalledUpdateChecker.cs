using System;
using System.Threading;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 给 KB 核对加超时保护：WUA COM / WMI 探针在组件损坏的机器上可能无限期阻塞
    /// （真机曾因此把同步调用线程整个卡死）。核对改在独立后台线程执行，超时即返回
    /// CheckFailed(TimedOut) 并放弃该线程（IsBackground=true，不阻碍进程退出）。
    /// 核对只是辅助信号，超时降级不影响文件版本主判定。
    /// </summary>
    internal static class KbCheckTimeout
    {
        internal const int DefaultTimeoutMs = 5000;

        internal static KbCheckResult Check(IKbInstalledChecker checker, string kbNumber, int timeoutMs)
        {
            KbCheckResult result = null;
            Thread worker = new Thread((ThreadStart)delegate
            {
                try { result = checker.Check(kbNumber); }
                catch (Exception) { result = null; }
            });
            worker.IsBackground = true;
            worker.Start();
            if (!worker.Join(timeoutMs))
                return new KbCheckResult { State = KbInstallState.CheckFailed, TimedOut = true };
            return result ?? new KbCheckResult { State = KbInstallState.CheckFailed };
        }
    }
    /// <summary>
    /// 通过 Windows Update Agent (WUA) COM 后期绑定查询"已安装更新"中是否包含指定 KB，
    /// 并尽力取得安装时间（与配套核查脚本 V3 的口径一致）。
    ///
    /// 查询只访问本机更新存储（IsInstalled=1），不连接 Windows Update 服务器：
    /// 速度快、无网络依赖、禁网服务器同样可用。
    ///
    /// 重要口径（来自微软 2026-12-08 更新说明）：OS 层"提供更新"的 KB 本就不会
    /// 出现在设备已安装列表中，应核对的是 .NET 版本组件 KB（本工具正是如此）。
    /// 且 KB 可能被后续累积更新替代而查无记录——因此核对结果只是辅助信号，
    /// 修复与否的判定永远以文件版本基线为准。
    /// </summary>
    public sealed class WuaKbInstalledChecker : IKbInstalledChecker
    {
        public KbCheckResult Check(string kbNumber)
        {
            var result = new KbCheckResult { State = KbInstallState.CheckFailed };
            if (string.IsNullOrWhiteSpace(kbNumber)) return result;
            object session = null, searcher = null, searchResult = null, updates = null;
            try
            {
                session = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session"));
                if (session == null) return result;
                searcher = WuaInstaller.Invoke(session, "CreateUpdateSearcher");
                string query = "IsInstalled=1 and KBArticleID='" + kbNumber + "'";
                searchResult = WuaInstaller.Invoke(searcher, "Search", query);
                updates = WuaInstaller.Get(searchResult, "Updates");
                int count = Convert.ToInt32(WuaInstaller.Get(updates, "Count"));
                if (count > 0)
                {
                    result.State = KbInstallState.Installed;
                    try
                    {
                        object first = WuaInstaller.Index(updates, 0);
                        object installed = WuaInstaller.Get(first, "InstalledDate");
                        if (installed is DateTime)
                            result.InstalledDateUtc = ((DateTime)installed).ToUniversalTime();
                    }
                    catch (Exception)
                    {
                        // 安装时间取不到不影响"已安装"结论。
                    }
                }
                else
                {
                    result.State = KbInstallState.NotFound;
                }
            }
            catch (Exception)
            {
                // WUA 不可用/查询失败（企业服务器禁用 Windows Update 服务后很常见）：
                // 回退 QFE 探针（WMI Win32_QuickFixEngineering）；仍失败才报 CheckFailed，
                // 绝不把"查不了"推断成"未安装"。
                KbCheckResult fallback = null;
                try { fallback = QfeKbProbe.Check(kbNumber); }
                catch (Exception) { fallback = null; }
                if (fallback != null && fallback.State != KbInstallState.CheckFailed)
                    return fallback;
                // 第三通道：CBS 组件存储注册表（WUA+WMI 双坏的真机仍能看见已登记安装）。
                KbCheckResult cbs = null;
                try { cbs = CbsRegistryKbProbe.Check(kbNumber); }
                catch (Exception) { cbs = null; }
                if (cbs != null && cbs.State != KbInstallState.CheckFailed)
                    return cbs;
                result.State = KbInstallState.CheckFailed;
                result.InstalledDateUtc = null;
            }
            finally
            {
                WuaInstaller.ReleaseCom(updates);
                WuaInstaller.ReleaseCom(searchResult);
                WuaInstaller.ReleaseCom(searcher);
                WuaInstaller.ReleaseCom(session);
            }
            return result;
        }
    }
}