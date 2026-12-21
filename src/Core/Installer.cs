using System;
using System.IO;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// 补丁静默安装器。
    ///  - .msu → wusa.exe /quiet /norestart
    ///  - .exe (NDP 运行时) → /q /norestart
    /// 退出码：0=成功无需重启，3010/1641=成功需重启，1223=用户取消UAC。
    /// 安装动作在原实现里统一走提权（runas）；是否提权由调用方根据场景决定。
    /// </summary>
    public sealed class Installer
    {
        private readonly IProcessRunner _runner;

        public Installer(IProcessRunner runner)
        {
            if (runner == null) throw new ArgumentNullException("runner");
            _runner = runner;
        }

        public InstallResult Install(string packagePath, PackageKind kind, bool elevate)
        {
            var result = new InstallResult();
            if (string.IsNullOrEmpty(packagePath) || !File.Exists(packagePath))
            {
                result.Success = false;
                result.Message = L.Get("install.notFound") + packagePath;
                return result;
            }

            string fileName;
            string arguments;
            string ext = Path.GetExtension(packagePath).ToLowerInvariant();

            if (kind == PackageKind.Ms || ext == ".msu")
            {
                string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
                fileName = Path.Combine(sysDir, "wusa.exe");
                arguments = string.Format("\"{0}\" /quiet /norestart", packagePath);
            }
            else if (ext == ".exe")
            {
                fileName = packagePath;
                arguments = "/q /norestart";
            }
            else
            {
                result.Success = false;
                result.Message = L.Get("install.unsupported") + ext;
                return result;
            }

            ProcessRunResult run = _runner.Run(fileName, arguments, elevate);
            result.ExitCode = run.ExitCode;

            // 用户取消 UAC（1223）：必须先于 !run.Started 判断。
            // 真实场景中 Win32Exception 在 Start 阶段抛出，run.Started 为 false，
            // 原实现先判 Started 导致该分支不可达，用户永远看到"无法启动安装进程"。
            if (run.ExitCode == 1223)
            {
                result.Success = false;
                result.Message = L.Get("install.uacCancel");
                return result;
            }

            if (!run.Started)
            {
                result.Success = false;
                result.Message = L.Get("install.startFail") + run.StandardError;
                return result;
            }

            // wusa 的 HRESULT 型退出码按无符号比较（0x8… 开头在 int 里是负数）。
            // 注：2359302 即 0x240006（"该更新已安装"），统一由下方 u == 0x240006 分支处理：
            // 按成功处理但提示重启复验——真机案例中该码常伴随"文件待重启换入"，
            // "无需重启"的旧口径会误导这类机器（合并冲突解决：采用真机验证语义）。
            uint u = unchecked((uint)run.ExitCode);
            if (u == 0x80240017)
            {
                // WU_E_NOT_APPLICABLE：更新不适用于此系统（架构/分支/OS 不匹配或已被覆盖）。
                result.Success = false;
                result.Message = L.Get("install.notApplicable");
                return result;
            }
            if (u == 0x240006)
            {
                // 该更新已安装（现场实测码 2359302）。文件版本仍低通常因未重启换入。
                result.Success = true;
                result.RestartRequired = true;
                result.Message = L.Get("install.alreadyInstalled");
                return result;
            }
            if (u == 0x800F0823)
            {
                // CBS_E_NEW_SERVICING_STACK_REQUIRED：服务栈（SSU）过旧，先装 SSU 再装本包。
                result.Success = false;
                result.Message = L.Get("install.ssuTooOld");
                return result;
            }
            if (u == 0x8007000D)
            {
                // E_INVALIDARG：包数据无效——语言/架构不匹配、包损坏、或服务栈状态异常
                // （现场案例：注册表与组件存储版本漂移的机器上，LCU 经 wusa 安装即报此码）。
                result.Success = false;
                result.Message = L.Get("install.dataInvalid");
                return result;
            }
            if (u == 0x80070032)
            {
                // ERROR_NOT_SUPPORTED(50)：CBS 拒绝应用该包——组件存储损坏或基线版本状态
                // 不匹配（14393 分支 LCU 的已知故障形态：Package_for_RollupFix 报此码，
                // 常见根因为 WinSxS 损坏或注册表版本与组件存储实际版本漂移）。
                result.Success = false;
                result.Message = L.Get("install.storeStateBad");
                return result;
            }
            if (run.ExitCode == SystemProcessRunner.ExitTimeoutSentinel)
            {
                // HA：安装进程超过等待上限仍在运行（未被强杀，避免组件存储中间态）。
                result.Success = false;
                result.Message = L.Get("install.procTimeout");
                return result;
            }

            if (run.ExitCode == 0 || run.ExitCode == 3010 || run.ExitCode == 1641)
            {
                result.Success = true;
                result.RestartRequired = (run.ExitCode == 3010 || run.ExitCode == 1641);
                result.Message = run.ExitCode == 0
                    ? L.Get("install.success")
                    : L.Get("install.restart");
            }
            else
            {
                result.Success = false;
                result.Message = L.Format("install.fail", run.ExitCode, u, run.StandardError);
            }
            return result;
        }
    }
}
