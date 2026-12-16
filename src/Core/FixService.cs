using System;
using System.IO;
using System.Threading;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 修复流程编排：获取（在线下载/离线导入）→ 数字签名校验 → 静默安装 → 安装结果。
    /// 所有外部动作通过接口注入，便于测试中替换假实现。
    /// </summary>
    public sealed class FixService
    {
        private readonly IDownloader _downloader;
        private readonly IProcessRunner _runner;
        private readonly SignatureVerifier _verifier;

        public FixService(IDownloader downloader, IProcessRunner runner)
        {
            _downloader = downloader ?? throw new ArgumentNullException("downloader");
            _runner = runner ?? throw new ArgumentNullException("runner");
            _verifier = new SignatureVerifier();
        }

        /// <summary>判断输入是本地路径还是 URL。</summary>
        public static bool IsLocalFile(string source)
        {
            if (string.IsNullOrWhiteSpace(source)) return false;
            if (Uri.TryCreate(source, UriKind.Absolute, out Uri uri) &&
                (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
                return false;
            return File.Exists(source);
        }

        /// <summary>
        /// 获取补丁包：source 可为本地路径（离线导入）或 http(s) URL（在线下载）。
        /// token 用于取消在线下载（N5）；默认值保证既有三参调用兼容。
        /// </summary>
        public PackageAcquireResult Acquire(string source, string destinationPath, IProgress<DownloadProgressInfo> progress,
                                            CancellationToken token = default(CancellationToken))
        {
            var result = new PackageAcquireResult();
            try
            {
                if (IsLocalFile(source))
                {
                    // 本地导入：直接在原路径验签与安装，不复制进临时目录。
                    // 原因有二：① 复制目标子目录可能不存在（服务器 TEMP 常为
                    // Temp\2 这类会话级路径），File.Copy 会抛 DirectoryNotFoundException；
                    // ② 大包（如 KB5134786 x64 约 1.65GB）复制一份会白白占用系统盘临时区。
                    result.Success = true;
                    result.LocalPath = Path.GetFullPath(source);
                    result.Message = L.Get("fix.local") + source;
                }
                else
                {
                    Uri uri;
                    if (!Uri.TryCreate(source, UriKind.Absolute, out uri) ||
                        (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
                    {
                        result.Success = false;
                        result.Message = L.Get("fix.unknownSource") + source;
                        return result;
                    }
                    string dir = Path.GetDirectoryName(destinationPath);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                    _downloader.DownloadFile(source, destinationPath, progress, token);
                    result.Success = true;
                    result.LocalPath = destinationPath;
                    result.Message = L.Get("fix.remote") + source;
                }
            }
            catch (OperationCanceledException)
            {
                // N5：用户主动取消下载——与真实获取失败区分开，给出专属提示。
                result.Success = false;
                result.Message = L.Get("fix.cancelled");
                return result;
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = L.Get("fix.acquireFail") + ex.Message;
            }
            return result;
        }

        /// <summary>校验数字签名（微软签名 + 未被篡改）。</summary>
        public SignatureResult VerifySignature(string path)
        {
            return _verifier.Verify(path);
        }

        /// <summary>静默安装（提权由调用方依据 PrivilegeHelper 决定；安装器会传 verbRunAs）。</summary>
        public InstallResult Install(string path, PackageKind kind, bool elevate)
        {
            return new Installer(_runner).Install(path, kind, elevate);
        }
    }
}
