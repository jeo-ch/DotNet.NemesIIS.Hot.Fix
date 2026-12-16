using System;
using System.Windows.Forms;

namespace DotNet.NemesIIS.Hot.Fix.UI
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string[] args = Environment.GetCommandLineArgs();
            bool langSpecified = false;
            bool demo = false;
            int initialTab = -1;
            string shotPath = null;
            // 大小写不敏感：--lang=EN / --Lang=zh 等写法同样生效（原实现仅精确匹配小写）；
            // 参数可按任意顺序出现：--demo 启用演示模式（内置示例数据 + 自动扫描，修复禁用）；
            // --tab=N（0~5）与 --shot=路径 配合用于文档截图：直落指定页，渲染完成后自绘
            // 整窗位图保存为 PNG 并退出。
            for (int i = 1; i < args.Length; i++)
            {
                string a = args[i];
                if (string.Equals(a, "--lang=en", StringComparison.OrdinalIgnoreCase))
                {
                    DotNet.NemesIIS.Hot.Fix.Core.L.Language = DotNet.NemesIIS.Hot.Fix.Core.AppLanguage.English;
                    langSpecified = true;
                }
                else if (string.Equals(a, "--lang=zh", StringComparison.OrdinalIgnoreCase))
                {
                    DotNet.NemesIIS.Hot.Fix.Core.L.Language = DotNet.NemesIIS.Hot.Fix.Core.AppLanguage.Chinese;
                    langSpecified = true;
                }
                else if (string.Equals(a, "--demo", StringComparison.OrdinalIgnoreCase))
                {
                    demo = true;
                }
                else if (a != null && a.StartsWith("--tab=", StringComparison.OrdinalIgnoreCase))
                {
                    int tab;
                    if (int.TryParse(a.Substring(6), out tab)) initialTab = tab;
                }
                else if (a != null && a.StartsWith("--shot=", StringComparison.OrdinalIgnoreCase))
                {
                    shotPath = a.Substring(7).Trim('"');
                }
            }
            if (!langSpecified)
                DotNet.NemesIIS.Hot.Fix.Core.L.InitializeFromSystem();
            // 演示模式注入假数据源（OS/.NET/IIS）；下载器与进程执行器留真实实现
            // （演示模式下修复动作被禁用，这两个不会被调用到）。
            var mainForm = demo
                ? new MainForm(new DemoOsRegistryReader(), new DemoNetFxRegistryReader(), new DemoFileInspector(),
                               new DemoIisInspector(), null, null, true, initialTab, shotPath)
                : new MainForm(null, null, null, null, null, null, false, initialTab, shotPath);
            Application.Run(mainForm);
        }
    }
}
