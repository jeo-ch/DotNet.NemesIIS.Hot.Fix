using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>nemesiis-waf 固化清单条目（相对路径 + SHA256 + 字节数）。</summary>
    public sealed class WafManifestEntry
    {
        public string RelativePath { get; set; }
        public string Sha256 { get; set; }
        public long Size { get; set; }
    }

    /// <summary>
    /// nemesiis-waf 导出包的版本固定清单（vendor drop：vendor/nemesiis-waf，
    /// 来源 jeo-ch/nemesiis-waf@a733230，tag v1.0.0，MIT）。
    ///
    /// 固定策略：升级 = 整体替换 vendor 目录 + 同步更新本清单（哈希/大小/版本），
    /// 导出时逐文件双阶段校验（先全部验 hash 再落盘，避免半套包）。
    /// </summary>
    public static class WafManifest
    {
        public const string Version = "1.0.0";
        public const string SourceCommit = "a733230";
        public const string SourceRepo = "https://github.com/jeo-ch/nemesiis-waf";

        public static readonly WafManifestEntry[] Entries =
        {
            new WafManifestEntry { RelativePath = @"bin\nemesiis_waf_x64.dll",
                Sha256 = "2747f97d5fbea3bf061b984c0a7f308df8cb9ac177b9cba0345a73c55084efc2", Size = 212480 },
            new WafManifestEntry { RelativePath = @"bin\nemesiis_waf_x86.dll",
                Sha256 = "749f4ecd7e39338e275758fdfa80f79396b632365f72118121c484044c2ea632", Size = 166400 },
            new WafManifestEntry { RelativePath = @"bin\nemesiis_waf_verify.exe",
                Sha256 = "f7d69bb45321458081cbc792e2d1d597e7b563feb21f70d898fccdab5520da3f", Size = 215040 },
            new WafManifestEntry { RelativePath = @"scripts\install-iis-module.bat",
                Sha256 = "a38e2680037d9014bf8feddecb41f44b441d7eeaf6c42b9c519c6461a3fce157", Size = 7515 },
            new WafManifestEntry { RelativePath = @"scripts\uninstall-iis-module.bat",
                Sha256 = "49e454922b5efcfa3907ef1e0be5a522be54e54283f749dd2fbfe846b16293e3", Size = 3121 },
        };
    }

    /// <summary>WAF 部署包导出结果。</summary>
    public sealed class WafExportResult
    {
        public bool Success { get; set; }
        public string TargetDir { get; set; }
        /// <summary>本地化结果行（成功=写入清单；失败=原因）。</summary>
        public List<string> Lines { get; set; }

        public WafExportResult()
        {
            Lines = new List<string>();
        }
    }

    /// <summary>
    /// nemesiis-waf 部署包导出器（纯逻辑，可单测）。
    ///
    /// 半自动线路的安全边界：本导出器【只写文件，绝不执行任何解包产物】——
    /// 安装由操作员在提权 cmd 中自行运行 scripts\install-iis-module.bat。
    /// 两阶段导出：先对全部资源按固化清单验 SHA256 与大小（任一不符即整体失败、
    /// 不落任何盘），全部通过后才写入——避免"半套新半套旧"的混合包。
    /// </summary>
    public static class WafPackageExporter
    {
        /// <summary>
        /// 导出部署包。resources 的键为清单相对路径（'\' 或 '/' 分隔均可）。
        /// 目标目录已存在且 overwrite=false 时失败（防覆盖误操作）。
        /// </summary>
        public static WafExportResult Export(IDictionary<string, byte[]> resources, string targetDir, bool overwrite,
            WafManifestEntry[] manifest = null)
        {
            var result = new WafExportResult { TargetDir = targetDir };
            if (resources == null) throw new ArgumentNullException("resources");
            WafManifestEntry[] entries = manifest ?? WafManifest.Entries;
            if (string.IsNullOrEmpty(targetDir))
            {
                result.Success = false;
                result.Lines.Add(L.Get("waf.export.noTarget"));
                return result;
            }

            // 防路径穿越：清单虽是常量，导出器仍对每个条目做防御性校验。
            foreach (WafManifestEntry e in entries)
            {
                if (string.IsNullOrEmpty(e.RelativePath) ||
                    e.RelativePath.IndexOf("..", StringComparison.Ordinal) >= 0 ||
                    Path.IsPathRooted(e.RelativePath))
                {
                    result.Success = false;
                    result.Lines.Add(L.Format("waf.export.badEntry", e.RelativePath ?? "(null)"));
                    return result;
                }
            }

            // 阶段 1：全量校验（内存中完成，不落盘）。
            // 文本脚本（.bat）按 LF 规范形比对：清单哈希/大小以仓库 LF 规范形为准，
            // 因此 LF 与 CRLF 两种 checkout 形都能通过校验（内容篡改仍然拦截）——
            // 行尾形变来自 checkout/打包策略差异，不是完整性问题。二进制（DLL/EXE）逐字节比对。
            var verified = new List<KeyValuePair<WafManifestEntry, byte[]>>();
            foreach (WafManifestEntry e in entries)
            {
                byte[] data;
                if (!TryGetResource(resources, e.RelativePath, out data))
                {
                    result.Success = false;
                    result.Lines.Add(L.Format("waf.export.missing", e.RelativePath));
                    return result;
                }
                byte[] canonical = IsTextScript(e) ? NormalizeToLf(data) : data;
                if (canonical.Length != e.Size)
                {
                    result.Success = false;
                    result.Lines.Add(L.Format("waf.export.sizeMismatch", e.RelativePath, canonical.Length, e.Size));
                    return result;
                }
                string actual = ComputeSha256(canonical);
                if (!string.Equals(actual, e.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    result.Success = false;
                    result.Lines.Add(L.Format("waf.export.hashMismatch", e.RelativePath, actual));
                    return result;
                }
                verified.Add(new KeyValuePair<WafManifestEntry, byte[]>(e, canonical));
            }

            // 阶段 2：全部通过后才落盘。
            try
            {
                if (Directory.Exists(targetDir))
                {
                    if (!overwrite)
                    {
                        result.Success = false;
                        result.Lines.Add(L.Get("waf.export.exists"));
                        return result;
                    }
                    Directory.Delete(targetDir, true);
                }
                foreach (KeyValuePair<WafManifestEntry, byte[]> kv in verified)
                {
                    string path = Path.Combine(targetDir, kv.Key.RelativePath);
                    string dir = Path.GetDirectoryName(path);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                    // .bat 导出统一 CRLF：老 cmd.exe（尤其 2008 R2）对 LF-only 批处理的
                    // goto/label 解析有已知缺陷；规范形为 LF，写出前转回 CRLF。
                    byte[] outBytes = IsTextScript(kv.Key) ? ToCrlf(kv.Value) : kv.Value;
                    File.WriteAllBytes(path, outBytes);
                    result.Lines.Add(kv.Key.RelativePath);
                }
                // 出处与校验记录随包落盘（现场可离线核对）。
                File.WriteAllText(Path.Combine(targetDir, "PROVENANCE.txt"),
                    BuildProvenance(entries));
                result.Success = true;
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Lines.Add(L.Get("waf.export.writeFail") + ex.Message);
            }
            return result;
        }

        /// <summary>随包出处记录（版本/提交/逐文件哈希）。</summary>
        public static string BuildProvenance(WafManifestEntry[] manifest = null)
        {
            WafManifestEntry[] entries = manifest ?? WafManifest.Entries;
            var sb = new StringBuilder();
            sb.AppendLine("nemesiis-waf " + WafManifest.Version + " (vendor drop)");
            sb.AppendLine("source: " + WafManifest.SourceRepo + " @ " + WafManifest.SourceCommit);
            sb.AppendLine("license: MIT (see LICENSE of the source repository)");
            sb.AppendLine();
            foreach (WafManifestEntry e in entries)
                sb.AppendLine(e.Sha256 + "  " + e.RelativePath);
            return sb.ToString();
        }

        private static bool TryGetResource(IDictionary<string, byte[]> resources, string relativePath, out byte[] data)
        {
            return resources.TryGetValue(relativePath.Replace('\\', '/'), out data)
                || resources.TryGetValue(relativePath, out data);
        }

        /// <summary>文本脚本（清单中扩展名 .bat/.cmd）：按行尾规范形校验、按 CRLF 导出。</summary>
        private static bool IsTextScript(WafManifestEntry e)
        {
            string ext = System.IO.Path.GetExtension(e.RelativePath ?? string.Empty);
            return string.Equals(ext, ".bat", StringComparison.OrdinalIgnoreCase)
                || string.Equals(ext, ".cmd", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>CRLF → LF 规范化（清单哈希以 LF 规范形为准；字节级，不假设编码）。</summary>
        private static byte[] NormalizeToLf(byte[] data)
        {
            if (data == null) return new byte[0];
            var outBuf = new byte[data.Length];
            int o = 0;
            for (int i = 0; i < data.Length; i++)
            {
                if (data[i] == 0x0D && i + 1 < data.Length && data[i + 1] == 0x0A) continue; // 跳过 CR，保留 LF
                outBuf[o++] = data[i];
            }
            if (o == data.Length) return data;
            Array.Resize(ref outBuf, o);
            return outBuf;
        }

        /// <summary>LF → CRLF（导出 .bat 用；输入须已是 LF 规范形）。</summary>
        private static byte[] ToCrlf(byte[] lfData)
        {
            if (lfData == null || lfData.Length == 0) return lfData ?? new byte[0];
            int count = 0;
            for (int i = 0; i < lfData.Length; i++) if (lfData[i] == 0x0A) count++;
            var outBuf = new byte[lfData.Length + count];
            int o = 0;
            for (int i = 0; i < lfData.Length; i++)
            {
                if (lfData[i] == 0x0A) { outBuf[o++] = 0x0D; }
                outBuf[o++] = lfData[i];
            }
            return outBuf;
        }

        public static string ComputeSha256(byte[] data)
        {
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                var sb = new StringBuilder(hash.Length * 2);
                foreach (byte b in hash) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }
    }
}