using System;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// IIS / ASP.NET 暴露面检测。漏洞仅在实际启用经典 ASP.NET 时形成远程可利用入口。
    /// </summary>
    public sealed class IisDetector
    {
        private readonly IIisInspector _inspector;
        private readonly AspNetConfigInspector _configInspector;

        public IisDetector(IIisInspector inspector)
            : this(inspector, null)
        {
        }

        /// <summary>configInspector 为 null 时跳过配置姿态检查（保持旧行为）。</summary>
        public IisDetector(IIisInspector inspector, AspNetConfigInspector configInspector)
        {
            if (inspector == null) throw new ArgumentNullException("inspector");
            _inspector = inspector;
            _configInspector = configInspector;
        }

        public IisInfo Detect()
        {
            var info = new IisInfo();
            info.IisInstalled = _inspector.IsIisInstalled();
            info.W3SvcStatus = _inspector.GetW3SvcStatus();
            info.AspNetFeatureState = string.Empty;
            try
            {
                info.AspNetFeatureState = _inspector.GetAspNetFeatureState();
            }
            catch (Exception)
            {
                info.AspNetFeatureState = L.Get("iis.unreadable");
            }
            info.AspNetRegistered = _inspector.IsAspNetRegistered();

            if (!info.IisInstalled)
                info.Detail = L.Get("iis.detail.none");
            else if (!info.AspNetRegistered)
                info.Detail = L.Get("iis.detail.limited");
            else
                info.Detail = L.Get("iis.detail.exposed");

            // 利用前提姿态只在经典 ASP.NET 已注册时检查（未注册则无编译管线暴露面）。
            if (_configInspector != null && info.AspNetRegistered)
            {
                try
                {
                    info.Config = _configInspector.Inspect();
                }
                catch (Exception)
                {
                    info.Config = null; // 姿态检查失败不影响主判定
                }
            }

            return info;
        }
    }
}
