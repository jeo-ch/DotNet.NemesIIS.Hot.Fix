using System;
using System.Collections;
using System.Reflection;
using System.Runtime.InteropServices;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 通过 Windows Update Agent (WUA) COM API 的后期绑定（纯反射，无程序集引用、无 NuGet）
    /// 按 KB 编号搜索并安装更新。这是"一键修复"最可靠的实现：由 Windows 自己决定
    /// 下载 URL、体系结构与适用性，无需抓取脆弱的 Update Catalog 页面。
    /// </summary>
    public sealed class WuaInstaller
    {
        /// <summary>搜索指定 KB 是否可用于本机（未安装且适用）。</summary>
        public WuaSearchResult Search(string kbNumber)
        {
            var result = new WuaSearchResult();
            if (string.IsNullOrWhiteSpace(kbNumber)) return result;
            object session = null, searcher = null, searchResult = null, updates = null;
            try
            {
                session = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session"));
                searcher = Invoke(session, "CreateUpdateSearcher");
                // KBArticleID 查询语法由 WUA 支持，只返回适用且未安装的更新
                string query = "IsInstalled=0 and KBArticleID='" + kbNumber + "'";
                searchResult = Invoke(searcher, "Search", query);
                updates = Get(searchResult, "Updates");
                int count = Convert.ToInt32(Get(updates, "Count"));
                result.FoundCount = count;
                if (count > 0)
                {
                    object first = Index(updates, 0);
                    result.FirstTitle = Convert.ToString(Get(first, "Title"));
                }
            }
            catch (Exception ex)
            {
                // 解包 TargetInvocationException 并附服务状态提示，避免只报"调用的目标发生了异常"。
                result.Error = DescribeFailure(ex) + ServiceHintSuffix();
            }
            finally
            {
                // updates 原实现漏释放；且异常路径下也需要释放已创建的 COM 对象
                ReleaseCom(updates); ReleaseCom(searchResult); ReleaseCom(searcher); ReleaseCom(session);
            }
            return result;
        }

        /// <summary>
        /// 按 KB 编号下载并安装更新。返回安装结果（含是否需要重启）。
        /// </summary>
        public InstallResult Install(string kbNumber, IProgress<string> progress)
        {
            var result = new InstallResult();
            object session = null, searcher = null, searchResult = null, updates = null, installer = null, job = null;
            try
            {
                if (progress != null) progress.Report(L.Get("wua.connecting") + kbNumber + " ...");
                session = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session"));
                searcher = Invoke(session, "CreateUpdateSearcher");
                string query = "IsInstalled=0 and KBArticleID='" + kbNumber + "'";
                searchResult = Invoke(searcher, "Search", query);
                updates = Get(searchResult, "Updates");
                int count = Convert.ToInt32(Get(updates, "Count"));
                if (count == 0)
                {
                    result.Success = false;
                    result.Message = L.Get("wua.notFound") + kbNumber +
                        L.Get("wua.notFoundTail");
                    return result;
                }

                // 搜索命中信息直接由 Install 汇报：调用方（UI）无需再单独执行一次
                // 相同的 WQL 全量搜索（WUA 全量搜索耗时可达数十秒，重复执行翻倍）。
                string firstTitle = Convert.ToString(Get(Index(updates, 0), "Title"));
                if (progress != null)
                {
                    progress.Report(L.Get("wua.found") + count + L.Get("wua.foundTail") +
                                    (string.IsNullOrEmpty(firstTitle) ? string.Empty : ": " + firstTitle));
                }
                installer = Invoke(updates, "CreateUpdateInstaller");
                Set(installer, "IsForced", false);
                // 异步安装以便回调进度；这里用同步等待获取结果，WUA 会在内部处理下载。
                job = Invoke(installer, "Install");
                int hresult = Convert.ToInt32(Get(job, "ResultCode"));
                // 0=成功, 1=成功需重启, 2=失败, 3=中止
                switch (hresult)
                {
                    case 0:
                        result.Success = true; result.RestartRequired = false;
                        result.Message = "KB" + kbNumber + L.Get("wua.success");
                        break;
                    case 1:
                        result.Success = true; result.RestartRequired = true;
                        result.Message = "KB" + kbNumber + L.Get("wua.restart");
                        break;
                    case 2:
                        result.Success = false;
                        result.Message = "KB" + kbNumber + L.Get("wua.fail");
                        break;
                    case 3:
                        result.Success = false;
                        result.Message = "KB" + kbNumber + L.Get("wua.abort");
                        break;
                    default:
                        result.Success = false;
                        result.Message = "KB" + kbNumber + L.Get("wua.unknown") + hresult + L.Get("wua.unknownTail");
                        break;
                }
                result.ExitCode = hresult;
            }
            catch (COMException cex)
            {
                result.Success = false;
                result.ExitCode = cex.ErrorCode;
                result.Message = L.Get("wua.comFail") + DescribeFailure(cex) + ServiceHintSuffix();
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = L.Get("wua.exception") + DescribeFailure(ex) + ServiceHintSuffix();
            }
            finally
            {
                // job（IInstallationJob）原实现漏释放，COM 引用泄漏
                ReleaseCom(job); ReleaseCom(installer); ReleaseCom(updates); ReleaseCom(searchResult); ReleaseCom(searcher); ReleaseCom(session);
            }
            return result;
        }

        /// <summary>
        /// 解包反射/COM 异常链并格式化：后期绑定会把 COM 异常包进 TargetInvocationException，
        /// 其外层 Message 只有"调用的目标发生了异常"，真因（含 HRESULT）在 InnerException 里。
        /// </summary>
        internal static string DescribeFailure(Exception ex)
        {
            while (ex is TargetInvocationException && ex.InnerException != null)
                ex = ex.InnerException;
            if (ex == null) return string.Empty;
            COMException cex = ex as COMException;
            if (cex != null)
                return string.Format("0x{0:X8} {1}", unchecked((uint)cex.ErrorCode), cex.Message);
            return ex.Message;
        }

        /// <summary>wuauserv 服务非运行时的本地化提示后缀（运行中/不可探测时为空）。</summary>
        private static string ServiceHintSuffix()
        {
            string svc = WuaServiceProbe.StateSuffix();
            return string.IsNullOrEmpty(svc) ? string.Empty : " " + svc;
        }

        // ---- 后期绑定辅助（internal：供 WuaKbInstalledChecker 等复用） ----
        internal static object Invoke(object target, string method, params object[] args)
        {
            return target.GetType().InvokeMember(method, BindingFlags.InvokeMethod, null, target, args);
        }
        internal static object Get(object target, string property)
        {
            return target.GetType().InvokeMember(property, BindingFlags.GetProperty, null, target, null);
        }
        private static void Set(object target, string property, object value)
        {
            target.GetType().InvokeMember(property, BindingFlags.SetProperty, null, target, new[] { value });
        }
        internal static object Index(object target, int index)
        {
            return target.GetType().InvokeMember("Item", BindingFlags.GetProperty, null, target, new object[] { index });
        }
        internal static void ReleaseCom(object obj)
        {
            if (obj != null && Marshal.IsComObject(obj))
            {
                try { Marshal.ReleaseComObject(obj); } catch (Exception) { }
            }
        }
    }

    public sealed class WuaSearchResult
    {
        public int FoundCount { get; set; }
        public string FirstTitle { get; set; }
        public string Error { get; set; }
    }
}
