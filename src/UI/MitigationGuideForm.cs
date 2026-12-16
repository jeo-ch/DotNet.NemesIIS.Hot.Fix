using System;
using System.Drawing;
using System.IO;

using System.Windows.Forms;
using DotNet.NemesIIS.Hot.Fix.Core;

namespace DotNet.NemesIIS.Hot.Fix.UI
{
    /// <summary>
    /// 缓解指南查看器（内嵌资源版）。
    ///
    /// 背景：目标机可能完全无网络，GitHub 上的缓解指南打不开。指南双语 Markdown
    /// 以嵌入资源随单 exe 分发，本查看器只读展示内嵌文本；在线版本降级为查看器内
    /// 的可选链接（有网络时可用）。资源缺失时给出占位说明，不抛异常、不阻塞查看。
    /// </summary>
    internal sealed class MitigationGuideForm : Form
    {
        private const string ZhResource = "DotNet.NemesIIS.Hot.Fix.UI.MitigationGuide.zh-CN.md";
        private const string EnResource = "DotNet.NemesIIS.Hot.Fix.UI.MitigationGuide.en.md";

        internal MitigationGuideForm()
        {
            Text = L.Get("guide.title");
            StartPosition = FormStartPosition.CenterParent;
            Size = new Size(880, 660);
            MinimumSize = new Size(640, 420);

            var text = new TextBox
            {
                Multiline = true,
                ReadOnly = true,
                Dock = DockStyle.Fill,
                ScrollBars = ScrollBars.Both,
                WordWrap = false,
                Font = new Font("Consolas", 9.5f),
                BackColor = Color.White,
                Text = LoadGuideText()
            };
            Controls.Add(text);

            var bottom = new FlowLayoutPanel
            {
                Dock = DockStyle.Bottom,
                Height = 46,
                FlowDirection = FlowDirection.LeftToRight,
                Padding = new Padding(8, 8, 8, 6)
            };
            var link = new LinkLabel { Text = L.Get("guide.openOnline"), AutoSize = true };
            string url = OnlineUrl();
            link.Links.Add(0, link.Text.Length, url);
            link.LinkClicked += (s, e) =>
            {
                try
                {
                    System.Diagnostics.Process.Start((string)e.Link.LinkData ?? url);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(L.Get("msg.browserFail") + ex.Message, L.Get("msg.error"));
                }
            };
            var close = new Button { Text = L.Get("guide.close"), Width = 92, Height = 30 };
            close.Click += (s, e) => Close();
            bottom.Controls.Add(link);
            bottom.Controls.Add(close);
            Controls.Add(bottom);
        }

        private static string OnlineUrl()
        {
            string name = L.Language == AppLanguage.English
                ? "web-config-mitigation.md"
                : "web-config-mitigation.zh-CN.md";
            return "https://github.com/cuiwenyuan/DotNet.NemesIIS.Hot.Fix/blob/main/docs/" + name;
        }

        /// <summary>读取内嵌指南文本（按当前语言）；失败时返回占位说明。</summary>
        private static string LoadGuideText()
        {
            string name = L.Language == AppLanguage.English ? EnResource : ZhResource;
            try
            {
                using (var stream = typeof(MitigationGuideForm).Assembly.GetManifestResourceStream(name))
                {
                    if (stream == null) return L.Get("guide.missing");
                    using (var reader = new StreamReader(stream, System.Text.Encoding.UTF8))
                        return reader.ReadToEnd();
                }
            }
            catch (Exception)
            {
                return L.Get("guide.missing");
            }
        }
    }
}