using System;
using System.IO;
using System.Net;
using System.Threading;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>基于 HttpWebRequest 的真实下载器：超时可控、先写 .tmp 再原子替换、
    /// 汇报含总量的进度、支持通过 CancellationToken 取消（N5）、TLS1.2。</summary>
    public sealed class HttpDownloader : IDownloader
    {
        public HttpDownloader()
        {
            // 微软更新站点要求 TLS1.2
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            }
            catch (Exception) { }
        }

        public void DownloadFile(string url, string destinationPath, IProgress<DownloadProgressInfo> progress, CancellationToken token)
        {
            if (string.IsNullOrEmpty(url)) throw new ArgumentException(L.Get("http.emptyUrl"), "url");
            token.ThrowIfCancellationRequested();
            string dir = Path.GetDirectoryName(destinationPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);

            // B13：先下载到 .tmp，成功后原子替换目标文件。
            // 原实现直接写目标路径，中断会留下损坏的半截包；同时 WebClient 无超时可控。
            string tmpPath = destinationPath + ".tmp";
            try
            {
                var request = (HttpWebRequest)WebRequest.Create(new Uri(url));
                request.UserAgent = "DotNet.NemesIIS.Hot.Fix/1.0";
                request.AllowAutoRedirect = true;
                request.Timeout = 60000;           // 建立请求/响应超时
                request.ReadWriteTimeout = 300000; // 流读写超时

                // N5：取消时中止请求，阻塞中的 Read 立即抛 WebException（下方转译为取消异常）
                using (token.Register(() => { try { request.Abort(); } catch (Exception) { } }))
                using (var response = request.GetResponse())
                using (var respStream = response.GetResponseStream())
                using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write))
                {
                    // 服务器未返回 Content-Length 时为 -1 → 总量未知，Percent 为 null
                    long total = response.ContentLength;
                    long? totalBytes = total > 0 ? total : (long?)null;
                    byte[] buffer = new byte[81920];
                    long received = 0;
                    int read;
                    while ((read = respStream.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        token.ThrowIfCancellationRequested();
                        fs.Write(buffer, 0, read);
                        received += read;
                        if (progress != null)
                            progress.Report(new DownloadProgressInfo { BytesReceived = received, TotalBytes = totalBytes });
                    }
                }

                if (File.Exists(destinationPath)) File.Delete(destinationPath);
                File.Move(tmpPath, destinationPath);
            }
            catch (WebException)
            {
                // 请求被 Abort 中止时以 WebException 呈现：若由取消引发则转译为取消异常，
                // 否则原样抛出（由 FixService 统一转"获取失败"）。
                token.ThrowIfCancellationRequested();
                throw;
            }
            finally
            {
                // 失败路径清理残留 .tmp；成功路径此时 tmp 已不存在
                try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch (Exception) { }
            }
        }
    }

    /// <summary>基于 System.Diagnostics.Process 的真实进程执行器。</summary>
    public sealed class SystemProcessRunner : IProcessRunner
    {
        public ProcessRunResult Run(string fileName, string arguments, bool verbRunAs)
        {
            var result = new ProcessRunResult();
            var psi = new System.Diagnostics.ProcessStartInfo();
            psi.FileName = fileName;
            psi.Arguments = arguments;
            psi.UseShellExecute = verbRunAs;
            if (verbRunAs)
            {
                psi.Verb = "runas";
            }
            else
            {
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
            }

            using (var process = new System.Diagnostics.Process())
            {
                process.StartInfo = psi;
                try
                {
                    if (!process.Start()) return result;
                    result.Started = true;
                    if (!verbRunAs)
                    {
                        // B8：stdout/stderr 改为异步读取。原实现顺序 ReadToEnd()——stderr 缓冲填满
                        // 时子进程阻塞在写 stderr、父进程阻塞在等 stdout，形成经典管道死锁。
                        var stdoutBuf = new System.Text.StringBuilder();
                        var stderrBuf = new System.Text.StringBuilder();
                        process.OutputDataReceived += (s, e) => { if (e.Data != null) stdoutBuf.AppendLine(e.Data); };
                        process.ErrorDataReceived += (s, e) => { if (e.Data != null) stderrBuf.AppendLine(e.Data); };
                        process.BeginOutputReadLine();
                        process.BeginErrorReadLine();
                        process.WaitForExit();
                        // 第二次 WaitForExit 用于确保异步读取器把缓冲读完（MSDN 推荐模式）
                        process.WaitForExit();
                        result.StandardOutput = stdoutBuf.ToString();
                        result.StandardError = stderrBuf.ToString();
                    }
                    else
                    {
                        process.WaitForExit();
                    }
                    result.ExitCode = process.ExitCode;
                }
                catch (System.ComponentModel.Win32Exception ex)
                {
                    // 用户取消 UAC：错误码 1223
                    result.ExitCode = ex.NativeErrorCode;
                    result.StandardError = ex.Message;
                }
                catch (Exception ex)
                {
                    result.ExitCode = -1;
                    result.StandardError = ex.Message;
                }
            }
            return result;
        }
    }
}
