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
        /// 优先走 BeginInstall/EndInstall 异步路径：安装期间轮询 IInstallationJob.GetProgress
        /// 汇报百分比；老系统异步调用失败时回退同步 Install()（无进度，结果映射相同）。
        /// </summary>
        /// <summary>异步安装轮询上限：超限按超时失败处理（安装可能仍在系统侧进行）。</summary>
        private static readonly TimeSpan MaxInstallWait = TimeSpan.FromMinutes(45);

        public InstallResult Install(string kbNumber, IProgress<string> progress)
        {
            var result = new InstallResult();
            object session = null, searcher = null, searchResult = null, updates = null, installer = null, job = null, installResult = null;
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

                // N6/B15：原实现直接调同步 Install() 并把返回值当 IInstallationJob 读
                // ResultCode——实际返回的是 IInstallationResult（同步方法），且原映射
                // 0/1/2/3 与真实枚举不符（2=成功 4=失败 5=中止，重启与否是独立的
                // RebootRequired 布尔属性），真机成功会被误报为"失败"。
                // 现改为：异步 BeginInstall + 轮询进度 + EndInstall 取结果；
                // 异步调用不可用时回退同步 Install()，两条路径共用同一结果映射。
                bool asyncOk = false;
                try
                {
                    job = Invoke(installer, "BeginInstall", new object[] { null, null });
                    asyncOk = true;
                }
                catch (Exception) { /* 老系统/环境不支持异步路径 → 回退同步安装 */ }

                // HA：异步轮询必须带上限——COM 挂起/job 永不完成时不能让修复线程
                // 永久卡死（UI 会停在"修复中"且无取消入口）。超限按超时失败处理：
                // 安装可能仍在系统侧进行，提示查日志确认终态，绝不重复触发安装。
                bool pollTimedOut = false;
                if (asyncOk)
                {
                    DateTime pollStart = DateTime.UtcNow;
                    while (!Convert.ToBoolean(Get(job, "IsCompleted")))
                    {
                        if (DateTime.UtcNow - pollStart > MaxInstallWait)
                        {
                            pollTimedOut = true;
                            break;
                        }
                        ReportInstallProgress(job, progress);
                        System.Threading.Thread.Sleep(500);
                    }
                    if (!pollTimedOut)
                        installResult = Invoke(installer, "EndInstall", job);
                }
                else
                {
                    installResult = Invoke(installer, "Install");
                }

                if (pollTimedOut)
                {
                    result.Success = false;
                    result.Message = L.Get("wua.pollTimeout");
                }
                else
                {
                    MapInstallationResult(installResult, kbNumber, result);
                }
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
                // job（IInstallationJob）与 IInstallationResult 均需释放，COM 引用泄漏
                ReleaseCom(installResult); ReleaseCom(job); ReleaseCom(installer); ReleaseCom(updates); ReleaseCom(searchResult); ReleaseCom(searcher); ReleaseCom(session);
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

        /// <summary>轮询安装进度：IInstallationProgress 提供整体百分比与当前/总更新数。</summary>
        private static void ReportInstallProgress(object job, IProgress<string> progress)
        {
            if (progress == null) return;
            try
            {
                object p = Invoke(job, "GetProgress");
                int pct = Convert.ToInt32(Get(p, "PercentComplete"));
                int idx = Convert.ToInt32(Get(p, "CurrentUpdateIndex"));
                int total = Convert.ToInt32(Get(p, "TotalUpdates"));
                ReleaseCom(p);
                progress.Report(L.Get("wua.progress") + pct + "%" +
                                (total > 0 ? " (" + idx + "/" + total + ")" : string.Empty));
            }
            catch (Exception) { }
        }

        /// <summary>
        /// IInstallationResult → InstallResult。
        /// OperationResultCode：0=NotStarted 1=InProgress 2=Succeeded
        /// 3=SucceededWithErrors 4=Failed 5=Aborted；重启与否看 RebootRequired 布尔属性。
        /// </summary>
        private static void MapInstallationResult(object installResult, string kbNumber, InstallResult result)
        {
            int code = Convert.ToInt32(Get(installResult, "ResultCode"));
            bool rebootRequired;
            try { rebootRequired = Convert.ToBoolean(Get(installResult, "RebootRequired")); }
            catch (Exception) { rebootRequired = false; }
            switch (code)
            {
                case 2:
                    result.Success = true;
                    result.RestartRequired = rebootRequired;
                    result.Message = "KB" + kbNumber +
                        (rebootRequired ? L.Get("wua.restart") : L.Get("wua.success"));
                    break;
                case 3:
                    // 单 KB 安装时该码等价于该更新安装失败
                    result.Success = false;
                    result.Message = "KB" + kbNumber + L.Get("wua.partial") + " (HResult " +
                        Convert.ToString(Get(installResult, "HResult")) + ")";
                    break;
                case 4:
                    result.Success = false;
                    result.Message = "KB" + kbNumber + L.Get("wua.fail") + " (HResult " +
                        Convert.ToString(Get(installResult, "HResult")) + ")";
                    break;
                case 5:
                    result.Success = false;
                    result.Message = "KB" + kbNumber + L.Get("wua.abort");
                    break;
                default:
                    result.Success = false;
                    result.Message = "KB" + kbNumber + L.Get("wua.unknown") + code + L.Get("wua.unknownTail");
                    break;
            }
            result.ExitCode = code;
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
