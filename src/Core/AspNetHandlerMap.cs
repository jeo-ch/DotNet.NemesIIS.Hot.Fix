using System;
using System.Xml;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// ASP.NET 处理程序映射判定的纯逻辑（零依赖、可独立测试）：
    /// applicationHost.config 的 handlers/modules 等集合 add 元素启发式——
    /// type 以 System.Web 开头、或 name 含 "aspnet"、或 image 含 "aspnet_isapi" 即视为已挂载。
    /// 文件读取与存在性判断留在调用方（Windows 适配层），本类只消费内容字符串。
    /// </summary>
    internal static class AspNetHandlerMap
    {
        /// <summary>true=已挂载；false=内容可读但无映射；null=内容缺失/解析失败（无法判定）。</summary>
        internal static bool? Check(string content)
        {
            if (string.IsNullOrEmpty(content)) return null;
            try
            {
                var doc = new XmlDocument();
                doc.LoadXml(content);
                foreach (XmlNode node in doc.GetElementsByTagName("add"))
                {
                    string type = GetAttr(node, "type");
                    string name = GetAttr(node, "name");
                    string image = GetAttr(node, "image");
                    if ((type != null && type.StartsWith("System.Web", StringComparison.OrdinalIgnoreCase)) ||
                        (name != null && name.IndexOf("aspnet", StringComparison.OrdinalIgnoreCase) >= 0) ||
                        (image != null && image.IndexOf("aspnet_isapi", StringComparison.OrdinalIgnoreCase) >= 0))
                        return true;
                }
                return false;
            }
            catch (Exception) { return null; }
        }

        private static string GetAttr(XmlNode node, string name)
        {
            var a = node.Attributes != null ? node.Attributes[name] : null;
            return a == null ? null : a.Value;
        }
    }
}