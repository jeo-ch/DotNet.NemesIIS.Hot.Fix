using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows.Forms;
using DotNet.NemesIIS.Hot.Fix.Core;

namespace DotNet.NemesIIS.Hot.Fix.UI
{
    /// <summary>
    /// 主窗体：向导式界面。
    /// 步骤：欢迎 → 检测 → 结果 → 方案 → 修复 → 复验报告。
    /// 检测免提权；仅安装动作按需 UAC 提权。
    /// </summary>
    public sealed class MainForm : Form
    {
        private readonly IOsRegistryReader _osReader;
        private readonly INetFxRegistryReader _netFxReader;
        private readonly IFileInspector _files;
        private readonly IIisInspector _iis;
        private readonly IProcessRunner _runner;
        private readonly IDownloader _downloader;
        private readonly IRebootSignalReader _rebootSignals;
        private readonly IKbInstalledChecker _kbChecker;
        private readonly IFileTextReader _configFiles;

        private ScanSnapshot _snapshot;
        private List<PatchPlan> _plans;
        private Button _btnCancel;

        // 控件
        private TabControl _tabs;
        private TabPage _tabWelcome, _tabScan, _tabPlan, _tabFix, _tabReport, _tabAbout;
        private DataGridView _gridResult;
        private ListView _planList;
        private TextBox _txtLog, _txtReport, _txtOsInfo, _txtPackagePath;
        private Button _btnScan, _btnGoPlan, _btnOpenPage, _btnPickPackage, _btnFix, _btnRescan, _btnExportReport;
        private Label _lblOverall, _lblPrivilege, _lblProgress;
        private ProgressBar _progress;
        private ComboBox _cmbBranch;
        private ComboBox _cmbMode;
        private ToolStripStatusLabel _statusLabel;
        private ToolStripComboBox _cmbLanguage;
        private StatusStrip _status;
        private PatchPlan _selectedPlan;
        private readonly List<string> _logLines = new List<string>();
        private bool _rebuilding;
        private bool _scanning;
        private bool _fixing;
        private CancellationTokenSource _downloadCts;
        private readonly bool _demo;

        public MainForm()
            : this(null, null, null, null, null, null, false)
        {
        }

        /// <summary>
        /// 依赖注入构造：--demo 演示模式传入假数据源与机器名覆盖；参数为 null 时使用真实系统读取器。
        /// 演示模式下修复动作被禁用，扫描结果非本机真实数据（仅供 README 截图/文档演示）。
        /// </summary>
        internal MainForm(IOsRegistryReader osReader, INetFxRegistryReader netFxReader, IFileInspector files,
                          IIisInspector iis, IProcessRunner runner, IDownloader downloader, bool demoMode,
                          int initialTab = -1, string demoShotPath = null)
        {
            _demo = demoMode;
            _osReader = osReader ?? new WindowsOsRegistryReader();
            _netFxReader = netFxReader ?? new WindowsNetFxRegistryReader();
            _files = files ?? new WindowsFileInspector();
            _iis = iis ?? new WindowsIisInspector();
            _runner = runner ?? new SystemProcessRunner();
            _downloader = downloader ?? new HttpDownloader();
            // 本地加固轮引入的三个只读探针（重启标志 / KB 核对 / 配置姿态）：
            // 均带超时保护与优雅降级，演示模式下同走真实探针（只读、有界）。
            _rebootSignals = new WindowsRebootSignalReader();
            _kbChecker = new WuaKbInstalledChecker();
            _configFiles = new WindowsFileTextReader();

            InitializeLayout();
            RefreshPrivilegeLabel();
            AppendLog(L.Get("ui.ready.log"), LogLevel.Info);
            if (_demo) AppendLog(L.Get("ui.demo.log"), LogLevel.Warning);

            // 演示模式（截图/文档用）：加载后自动执行扫描，无需人工点击；
            // 指定 --shot=路径 时，渲染完成后自绘整窗位图保存为 PNG 并退出
            // （DrawToBitmap 不依赖屏幕坐标，不受提权/DPI 缩放影响，截图脚本无需 UI 自动化）。
            if (_demo)
            {
                Load += (s, e) => BeginInvoke(new Action(DoScan));
                if (initialTab >= 0 && initialTab < _tabs.TabCount) _tabs.SelectedIndex = initialTab;
                if (!string.IsNullOrEmpty(demoShotPath))
                {
                var shotTimer = new System.Windows.Forms.Timer { Interval = 2000 };
                shotTimer.Tick += (s, e) =>
                {
                    // N8：定时器触发即自毁，不留未 Dispose 的句柄
                    var timer = (System.Windows.Forms.Timer)s;
                    timer.Stop();
                    timer.Dispose();
                    CaptureDemoShot(demoShotPath);
                };
                shotTimer.Start();
                }
            }

            // 标题栏/任务栏图标：ApplicationIcon 只设置 exe 文件图标，
            // 窗口 Icon 必须显式设置，否则显示 .NET 默认四色图标。
            SetWindowIcon();
        }

        /// <summary>演示模式截图：DrawToBitmap 自绘整窗位图后保存并退出。</summary>
        private void CaptureDemoShot(string path)
        {
            try
            {
                string dir = System.IO.Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir) && !System.IO.Directory.Exists(dir)) System.IO.Directory.CreateDirectory(dir);
                using (var bmp = new Bitmap(Width, Height))
                {
                    DrawToBitmap(bmp, new Rectangle(0, 0, Width, Height));
                    bmp.Save(path, System.Drawing.Imaging.ImageFormat.Png);
                }
            }
            catch (Exception)
            {
                // 截图失败不阻塞演示流程；脚本侧以产物文件是否存在判断成败。
            }
            finally
            {
                Close();
            }
        }

        /// <summary>从嵌入资源加载 Util 图标作为窗口图标（单文件，无外部依赖）。</summary>
        private void SetWindowIcon()
        {
            try
            {
                var asm = typeof(MainForm).Assembly;
                using (var stream = asm.GetManifestResourceStream("DotNet.NemesIIS.Hot.Fix.UI.AppIcon.ico"))
                {
                    if (stream != null) Icon = new Icon(stream);
                }
            }
            catch (Exception)
            {
                // 图标加载失败不影响工具功能，保留系统默认图标。
            }
        }

        // ---------------- 布局 ----------------
        private void InitializeLayout()
        {
            Text = L.Get("app.title") + "  v" + GetAppVersion();
            Size = new Size(1000, 680);
            MinimumSize = new Size(880, 600);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = SystemColors.Control;

            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1, Padding = new Padding(12) };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 64));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            // 状态栏需容纳 ToolStripComboBox（默认约 25px）；28px 会把下拉框底边裁掉。
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));

            // 顶部标题区
            var header = new Panel { Dock = DockStyle.Fill, Height = 64 };
            var title = new Label
            {
                Text = L.Get("ui.header.title"),
                Font = new Font(L.FontName, 15f, FontStyle.Bold),
                Location = new Point(4, 4), AutoSize = true
            };
            var sub = new Label
            {
                Text = L.Get("ui.header.sub"),
                Font = new Font(L.FontName, 9f), ForeColor = Color.FromArgb(90, 90, 90),
                Location = new Point(4, 32), AutoSize = true
            };
            _lblPrivilege = new Label { Anchor = AnchorStyles.Top | AnchorStyles.Right, Location = new Point(700, 12), AutoSize = true, Font = new Font(L.FontName, 9f) };
            header.Controls.Add(title); header.Controls.Add(sub); header.Controls.Add(_lblPrivilege);
            root.Controls.Add(header);

            // 中部 Tab
            _tabs = new TabControl { Dock = DockStyle.Fill, Font = new Font(L.FontName, 9f) };
            _tabWelcome = BuildWelcomeTab();
            _tabScan = BuildScanTab();
            _tabPlan = BuildPlanTab();
            _tabFix = BuildFixTab();
            _tabReport = BuildReportTab();
            _tabAbout = BuildAboutTab();
            _tabs.TabPages.Add(_tabWelcome);
            _tabs.TabPages.Add(_tabScan);
            _tabs.TabPages.Add(_tabPlan);
            _tabs.TabPages.Add(_tabFix);
            _tabs.TabPages.Add(_tabReport);
            _tabs.TabPages.Add(_tabAbout);
            root.Controls.Add(_tabs);

            // 底部状态栏：左侧为状态与版本，右侧为语言切换。
            // 显式关闭 AutoSize / 尺寸手柄并固定高度，避免下拉框被底边裁切。
            _status = new StatusStrip
            {
                AutoSize = false,
                Height = 36,
                SizingGrip = false,
                Padding = new Padding(8, 5, 8, 3)
            };
            _statusLabel = new ToolStripStatusLabel(L.Get("ui.status.ready"))
            {
                Margin = new Padding(0, 0, 8, 0)
            };
            _cmbLanguage = new ToolStripComboBox
            {
                DropDownStyle = ComboBoxStyle.DropDownList,
                Width = 120,
                AutoSize = false,
                Height = 24,
                Margin = new Padding(2, 0, 2, 0)
            };
            _cmbLanguage.Items.Add("中文");
            _cmbLanguage.Items.Add("English");
            _cmbLanguage.SelectedIndex = L.Language == AppLanguage.English ? 1 : 0;
            _cmbLanguage.SelectedIndexChanged += OnLanguageChanged;
            _status.Items.Add(_statusLabel);
            _status.Items.Add(new ToolStripStatusLabel(" ") { Spring = true });
            _status.Items.Add(new ToolStripStatusLabel(L.Get("about.version") + GetAppVersion()));
            _status.Items.Add(new ToolStripSeparator());
            _status.Items.Add(new ToolStripStatusLabel(L.Get("ui.language"))
            {
                Margin = new Padding(4, 0, 2, 0)
            });
            _status.Items.Add(_cmbLanguage);
            root.Controls.Add(_status);

            Controls.Add(root);
        }

        private TabPage BuildWelcomeTab()
        {
            var page = new TabPage(L.Get("ui.tab.welcome"));
            var p = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(18) };
            var tb = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, BorderStyle = BorderStyle.None,
                BackColor = Color.White, Font = new Font(L.FontName, 10f),
                ScrollBars = ScrollBars.Vertical,
                Text = L.Get("ui.welcome.text")
            };
            var next = new Button { Text = L.Get("ui.button.start"), Dock = DockStyle.Bottom, Height = 40, Font = new Font(L.FontName, 10f, FontStyle.Bold) };
            next.Click += (s, e) => { _tabs.SelectedTab = _tabScan; DoScan(); };
            p.Controls.Add(tb); p.Controls.Add(next);
            page.Controls.Add(p);
            return page;
        }

        private TabPage BuildScanTab()
        {
            var page = new TabPage(L.Get("ui.tab.scan"));
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1, Padding = new Padding(12) };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));

            _btnScan = new Button { Text = L.Get("ui.button.rescan"), Width = 110, Height = 32, Dock = DockStyle.Left, Font = new Font(L.FontName, 9f) };
            _btnScan.Click += (s, e) => DoScan();
            _lblOverall = new Label { Dock = DockStyle.Fill, AutoSize = false, Text = L.Get("ui.notScanned"), Font = new Font(L.FontName, 11f, FontStyle.Bold), Padding = new Padding(8, 6, 0, 0) };
            // 用两列表格布局：按钮固定在左列，结论 label 填充右列，避免 Dock.Fill 与手动 Location 冲突导致文字被按钮遮挡。
            var top = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, Margin = Padding.Empty, Padding = Padding.Empty };
            top.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 122));
            top.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            top.Controls.Add(_btnScan, 0, 0);
            top.Controls.Add(_lblOverall, 1, 0);
            root.Controls.Add(top);

            _txtOsInfo = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Top, Height = 122, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9f), BackColor = Color.White };

            _gridResult = new DataGridView
            {
                Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, RowHeadersVisible = false,
                Font = new Font(L.FontName, 9f), BackgroundColor = Color.White
            };
            _gridResult.Columns.Add("Branch", L.Get("ui.col.branch"));
            _gridResult.Columns.Add("FileVersion", L.Get("ui.col.fileVersion"));
            _gridResult.Columns.Add("Required", L.Get("ui.col.required"));
            _gridResult.Columns.Add("Release", L.Get("ui.col.release"));
            _gridResult.Columns.Add("Risk", L.Get("ui.col.risk"));
            _gridResult.Columns.Add("Kb", L.Get("ui.col.kb"));
            _gridResult.Columns.Add("Reason", L.Get("ui.col.reason"));
            _gridResult.Columns["Reason"].Width = 260;

            var middle = new Panel { Dock = DockStyle.Fill };
            middle.Controls.Add(_gridResult); middle.Controls.Add(_txtOsInfo);
            _gridResult.BringToFront();
            root.Controls.Add(middle);

            _btnGoPlan = new Button { Text = L.Get("ui.button.nextPlan"), Dock = DockStyle.Right, Width = 200, Height = 34, Font = new Font(L.FontName, 10f, FontStyle.Bold), Enabled = false };
            _btnGoPlan.Click += (s, e) => { BuildPlansUi(); _tabs.SelectedTab = _tabPlan; };
            root.Controls.Add(_btnGoPlan);

            page.Controls.Add(root);
            return page;
        }

        private TabPage BuildPlanTab()
        {
            var page = new TabPage(L.Get("ui.tab.plan"));
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 4, ColumnCount = 1, Padding = new Padding(12) };
            // 顶部醒目原则框，随后是方案说明、方案列表与操作按钮。
            // 高度需容纳第③条补充的 web.config 说明（中英均可能折行），避免裁切。
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 104));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 30));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));

            var principleBox = new Panel
            {
                Dock = DockStyle.Fill, BackColor = Color.FromArgb(255, 249, 226), Padding = new Padding(2)
            };
            var pg = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, Margin = Padding.Empty };
            pg.RowStyles.Add(new RowStyle(SizeType.Absolute, 22));
            pg.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            pg.Controls.Add(new Label
            {
                Text = L.Get("ui.principles.title"), Dock = DockStyle.Fill,
                Font = new Font(L.FontName, 10f, FontStyle.Bold), ForeColor = Color.FromArgb(160, 90, 0)
            }, 0, 0);
            pg.Controls.Add(new Label
            {
                Text = L.Get("ui.principles.body"), Dock = DockStyle.Fill, Font = new Font(L.FontName, 9f)
            }, 0, 1);
            principleBox.Controls.Add(pg);
            root.Controls.Add(principleBox, 0, 0);

            root.Controls.Add(new Label { Text = L.Get("ui.plan.hint"), Dock = DockStyle.Fill, Font = new Font(L.FontName, 9f) }, 0, 1);

            _planList = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, MultiSelect = false, Font = new Font(L.FontName, 9f) };
            _planList.Columns.Add(L.Get("ui.plan.col.branch"), 130);
            _planList.Columns.Add(L.Get("ui.plan.col.current"), 130);
            _planList.Columns.Add(L.Get("ui.plan.col.required"), 130);
            _planList.Columns.Add("KB", 100);
            _planList.Columns.Add(L.Get("ui.plan.col.os"), 190);
            _planList.Columns.Add(L.Get("ui.plan.col.note"), 260);
            _planList.DoubleClick += (s, e) => OpenSelectedPlanPage();
            _planList.SelectedIndexChanged += (s, e) => OnPlanSelected();
            root.Controls.Add(_planList, 0, 2);

            var bottom = new Panel { Dock = DockStyle.Fill, Height = 48 };
            // 英文文案 "Open official download page" 在 9pt 下约 170px，140 宽会触发换行且
            // 第二行被裁掉，视觉上文字顶部对齐；加宽保证单行 + 显式垂直居中。
            _btnOpenPage = new Button { Text = L.Get("ui.button.openPage"), Location = new Point(0, 6), Width = 185, Height = 34, Font = new Font(L.FontName, 9f), TextAlign = ContentAlignment.MiddleCenter };
            _btnOpenPage.Click += (s, e) => OpenSelectedPlanPage();
            var btnNext = new Button { Text = L.Get("ui.button.nextFix"), Location = new Point(195, 6), Width = 170, Height = 34, Font = new Font(L.FontName, 10f, FontStyle.Bold), TextAlign = ContentAlignment.MiddleCenter };
            btnNext.Click += (s, e) => { if (_selectedPlan == null) { MessageBox.Show(L.Get("msg.selectPlan")); return; } _tabs.SelectedTab = _tabFix; };
            bottom.Controls.Add(_btnOpenPage); bottom.Controls.Add(btnNext);
            root.Controls.Add(bottom, 0, 3);

            page.Controls.Add(root);
            return page;
        }

        private TabPage BuildFixTab()
        {
            var page = new TabPage(L.Get("ui.tab.fix"));
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 6, ColumnCount = 2, Padding = new Padding(14) };
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 130));
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            // 行高：按钮行（第 4 行）固定 48px——按钮高 38 + FlowLayoutPanel 默认上下 Margin 各 3px
            // = 44px，原 40px 行高不够，按钮底部被进度行裁掉（视觉上像被进度条遮挡）。
            for (int i = 0; i < 6; i++) root.RowStyles.Add(new RowStyle(SizeType.Absolute, i == 5 ? 100 : i == 0 ? 34 : i == 3 ? 48 : 40));

            root.Controls.Add(new Label { Text = L.Get("ui.label.target"), TextAlign = ContentAlignment.MiddleRight, Font = new Font(L.FontName, 9f) }, 0, 0);
            _cmbBranch = new ComboBox { Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDownList, Font = new Font(L.FontName, 9f) };
            _cmbBranch.SelectedIndexChanged += (s, e) => OnComboPlanChanged();
            root.Controls.Add(_cmbBranch, 1, 0);

            root.Controls.Add(new Label { Text = L.Get("ui.label.source"), TextAlign = ContentAlignment.MiddleRight, Font = new Font(L.FontName, 9f) }, 0, 1);
            var sourcePanel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight };
            _txtPackagePath = new TextBox { Width = 560, Font = new Font("Consolas", 9f) };
            _btnPickPackage = new Button { Text = L.Get("ui.button.pickPackage"), Width = 140, Height = 30, Font = new Font(L.FontName, 9f) };
            _btnPickPackage.Click += (s, e) => PickPackage();
            sourcePanel.Controls.Add(_txtPackagePath); sourcePanel.Controls.Add(_btnPickPackage);
            root.Controls.Add(sourcePanel, 1, 1);

            root.Controls.Add(new Label { Text = L.Get("ui.label.mode"), TextAlign = ContentAlignment.MiddleRight, Font = new Font(L.FontName, 9f) }, 0, 2);
            var modePanel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight };
            _cmbMode = new ComboBox { Width = 460, DropDownStyle = ComboBoxStyle.DropDownList, Font = new Font(L.FontName, 9f) };
            _cmbMode.Items.Add(L.Get("ui.mode.wua"));
            _cmbMode.Items.Add(L.Get("ui.mode.online"));
            _cmbMode.Items.Add(L.Get("ui.mode.offline"));
            _cmbMode.SelectedIndex = 0;
            _cmbMode.SelectedIndexChanged += (s, e) => UpdateSourceVisibility();
            modePanel.Controls.Add(_cmbMode);
            root.Controls.Add(modePanel, 1, 2);

            var actionPanel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight };
            _btnFix = new Button { Text = L.Get("ui.button.fix"), Width = 280, Height = 38, Font = new Font(L.FontName, 10f, FontStyle.Bold), BackColor = Color.FromArgb(0, 120, 215), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            _btnFix.Click += (s, e) => DoFix();
            var btnOpen2 = new Button { Text = L.Get("ui.button.openPageShort"), Width = 120, Height = 38, Font = new Font(L.FontName, 9f) };
            btnOpen2.Click += (s, e) => OpenSelectedPlanPage();
            // N5：在线下载期间的取消入口（默认禁用，FixWorker 获取阶段启用）
            _btnCancel = new Button { Text = L.Get("ui.button.cancel"), Width = 110, Height = 38, Font = new Font(L.FontName, 9f), Enabled = false };
            _btnCancel.Click += (s, e) =>
            {
                if (_downloadCts != null && !_downloadCts.IsCancellationRequested)
                {
                    _downloadCts.Cancel();
                    AppendLog(L.Get("msg.cancelRequested"), LogLevel.Warning);
                }
            };
            actionPanel.Controls.Add(_btnFix); actionPanel.Controls.Add(btnOpen2); actionPanel.Controls.Add(_btnCancel);
            root.Controls.Add(new Label { Text = "", TextAlign = ContentAlignment.MiddleRight }, 0, 3);
            root.Controls.Add(actionPanel, 1, 3);

            _progress = new ProgressBar { Dock = DockStyle.Fill, Height = 18, Style = ProgressBarStyle.Continuous };
            _lblProgress = new Label { Text = "", Dock = DockStyle.Fill, Font = new Font(L.FontName, 9f) };
            root.Controls.Add(new Label { Text = L.Get("ui.label.progress"), TextAlign = ContentAlignment.MiddleRight, Font = new Font(L.FontName, 9f) }, 0, 4);
            var progPanel = new Panel { Dock = DockStyle.Fill };
            progPanel.Controls.Add(_progress); _progress.Dock = DockStyle.Top;
            root.Controls.Add(progPanel, 1, 4);

            _txtLog = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9f), BackColor = Color.FromArgb(245, 245, 245) };
            root.Controls.Add(new Label { Text = L.Get("ui.label.log"), TextAlign = ContentAlignment.TopRight, Font = new Font(L.FontName, 9f) }, 0, 5);
            root.Controls.Add(_txtLog, 1, 5);

            page.Controls.Add(root);
            return page;
        }

        private TabPage BuildReportTab()
        {
            var page = new TabPage(L.Get("ui.tab.report"));
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, Padding = new Padding(12) };
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));
            _txtReport = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, Font = new Font("Consolas", 9f), BackColor = Color.White, ScrollBars = ScrollBars.Vertical };
            root.Controls.Add(_txtReport);
            var bottom = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight };
            _btnRescan = new Button { Text = L.Get("ui.button.rescanReport"), Width = 190, Height = 34, Font = new Font(L.FontName, 9f) };
            _btnRescan.Click += (s, e) => { DoScan(); _tabs.SelectedTab = _tabReport; };
            _btnExportReport = new Button { Text = L.Get("ui.button.exportReport"), Width = 150, Height = 34, Font = new Font(L.FontName, 9f) };
            _btnExportReport.Click += (s, e) => ExportReport();
            bottom.Controls.Add(_btnRescan); bottom.Controls.Add(_btnExportReport);
            root.Controls.Add(bottom);
            page.Controls.Add(root);
            return page;
        }

        private TabPage BuildAboutTab()
        {
            var page = new TabPage(L.Get("ui.tab.about"));
            // FlowLayoutPanel 按添加顺序自上而下排列，不会出现 Dock.Top 的逆序问题。
            var root = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown,
                WrapContents = false, AutoScroll = true, Padding = new Padding(24, 18, 24, 18),
                BackColor = Color.White
            };

            root.Controls.Add(new Label
            {
                Text = L.Get("about.title"), Font = new Font(L.FontName, 14f, FontStyle.Bold),
                AutoSize = true, Margin = new Padding(0, 0, 0, 10)
            });
            root.Controls.Add(new Label
            {
                Text = L.Get("about.version") + GetAppVersion(),
                Font = new Font(L.FontName, 10f), AutoSize = true, Margin = new Padding(0, 0, 0, 6)
            });
            root.Controls.Add(new Label
            {
                Text = L.Get("about.desc"), Font = new Font(L.FontName, 9f),
                AutoSize = true, Margin = new Padding(0, 0, 0, 6), MaximumSize = new Size(900, 0)
            });
            root.Controls.Add(new Label
            {
                Text = L.Get("about.license"), Font = new Font(L.FontName, 9f),
                AutoSize = true, Margin = new Padding(0, 4, 0, 4), MaximumSize = new Size(900, 0)
            });
            root.Controls.Add(new Label
            {
                Text = L.Get("about.links"), Font = new Font(L.FontName, 10f, FontStyle.Bold),
                AutoSize = true, Margin = new Padding(0, 16, 0, 8)
            });

            AddLinkRow(root, L.Get("about.link.toolRepo"), "https://github.com/cuiwenyuan/DotNet.NemesIIS.Hot.Fix");
            AddLinkRow(root, L.Get("about.link.utilRepo"), "https://github.com/cuiwenyuan/DotNet.Util");
            AddLinkRow(root, L.Get("about.link.utilNuget"), "https://www.nuget.org/packages/Wangcaisoft.DotNet.Util");
            AddLinkRow(root, L.Get("about.link.newlifeCore"), "https://www.nuget.org/packages/NewLife.Core");
            AddLinkRow(root, L.Get("about.link.releaseNotes"), "https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update");
            AddLinkRow(root, L.Get("about.link.msrc"), "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748");

            root.Controls.Add(new Label
            {
                Text = L.Get("about.iconsrc"), Font = new Font(L.FontName, 8f), ForeColor = Color.FromArgb(110, 110, 110),
                AutoSize = true, Margin = new Padding(0, 14, 0, 0), MaximumSize = new Size(900, 0)
            });
            root.Controls.Add(new Label
            {
                Text = L.Get("about.footer"), Font = new Font(L.FontName, 8f), ForeColor = Color.FromArgb(110, 110, 110),
                AutoSize = true, Margin = new Padding(0, 4, 0, 0)
            });

            page.Controls.Add(root);
            return page;
        }

        private void AddLinkRow(FlowLayoutPanel root, string label, string url)
        {
            var row = new Panel { Size = new Size(900, 22), Margin = new Padding(0, 1, 0, 1) };
            var nameLabel = new Label
            {
                Text = label, AutoSize = true, Font = new Font(L.FontName, 9f),
                Location = new Point(0, 2), Width = 260
            };
            // 部分官方 URL 很长（如微软 2026-12-08 release notes），8pt 才能在 900px 行宽内单行显示，避免换行压到下一行链接。
            var link = new LinkLabel
            {
                Text = url, AutoSize = true, Font = new Font(L.FontName, 8f),
                LinkColor = Color.FromArgb(0, 102, 204), Location = new Point(266, 2)
            };
            link.Links.Add(0, link.Text.Length, url);
            link.LinkClicked += (s, e) =>
            {
                try
                {
                    string target = e.Link.LinkData as string ?? url;
                    System.Diagnostics.Process.Start(target);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(L.Get("msg.browserFail") + ex.Message, L.Get("msg.error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            };
            row.Controls.Add(link);
            row.Controls.Add(nameLabel);
            root.Controls.Add(row);
        }

        private static string GetAppVersion()
        {
            try
            {
                var asm = typeof(MainForm).Assembly;
                var v = asm.GetName().Version;
                if (v != null) return v.ToString();
            }
            catch (Exception) { }
            return "1.0.0.0";
        }

        // ---------------- 行为 ----------------
        private void OnLanguageChanged(object sender, EventArgs e)
        {
            if (_rebuilding) return;
            ToolStripComboBox cmb = sender as ToolStripComboBox;
            if (cmb == null || cmb.SelectedIndex < 0) return;
            AppLanguage target = cmb.SelectedIndex == 1 ? AppLanguage.English : AppLanguage.Chinese;
            if (target == L.Language) return;
            L.Language = target;
            RebuildUi();
        }

        /// <summary>切换语言后重建所有控件文本，保留日志、扫描结果与当前步骤。</summary>
        private void RebuildUi()
        {
            _rebuilding = true;
            try
            {
                int mode = CurrentModeIndex();
                int tabIndex = _tabs == null ? 0 : _tabs.SelectedIndex;
                PatchPlan selected = _selectedPlan;
                string logs = _logLines.Count == 0 ? string.Empty : string.Join("\r\n", _logLines.ToArray()) + "\r\n";
                // B9：补丁包路径/URL 也随语言切换保留（旧控件即将被 Dispose，先取文本）。
                // 下方 BuildPlansUi 恢复选中项时 OnComboPlanChanged 会清空新输入框，所以最后统一回填。
                string packagePath = _txtPackagePath == null ? string.Empty : _txtPackagePath.Text;

                // 原实现 Controls.Clear() 不 Dispose 旧控件，每次切换语言泄漏整棵控件树
                // （GDI 句柄 + 事件订阅）直至 GC；先摘下再显式 Dispose（Dispose 会级联子控件）。
                var oldControls = new List<Control>();
                foreach (Control c in Controls) oldControls.Add(c);
                Controls.Clear();
                foreach (Control c in oldControls) c.Dispose();
                InitializeLayout();
                _cmbLanguage.SelectedIndex = L.Language == AppLanguage.English ? 1 : 0;
                _txtLog.Text = logs;
                RefreshPrivilegeLabel();

                // N3：重建后的按钮是全新实例（默认启用态）。若扫描/修复仍在进行，
                // 必须按真实状态恢复禁用，避免按钮可点却无效或触发并发动作。
                SetScanButtonsEnabled(!_scanning);
                if (_btnFix != null) _btnFix.Enabled = !_fixing;
                if (_btnCancel != null) _btnCancel.Enabled = _fixing && _downloadCts != null;

                if (_snapshot != null) RenderScan(_snapshot);
                if (_plans != null && _plans.Count > 0)
                {
                    BuildPlansUi();
                    if (selected != null)
                    {
                        for (int i = 0; i < _cmbBranch.Items.Count; i++)
                        {
                            var p = _cmbBranch.Items[i] as PatchPlan;
                            if (p != null && p.Branch == selected.Branch && p.KbNumber == selected.KbNumber)
                            {
                                _cmbBranch.SelectedIndex = i;
                                break;
                            }
                        }
                        for (int i = 0; i < _planList.Items.Count; i++)
                        {
                            var p = _planList.Items[i].Tag as PatchPlan;
                            if (p != null && p.Branch == selected.Branch && p.KbNumber == selected.KbNumber)
                            {
                                _planList.Items[i].Selected = true;
                                break;
                            }
                        }
                    }
                }
                if (_cmbMode.Items.Count > 0 && mode >= 0 && mode < _cmbMode.Items.Count)
                    _cmbMode.SelectedIndex = mode;
                UpdateSourceVisibility();
                if (_tabs.TabCount > 0 && tabIndex >= 0 && tabIndex < _tabs.TabCount)
                    _tabs.SelectedIndex = tabIndex;
                // B9：最后回填，避免被 OnComboPlanChanged 的清空逻辑覆盖
                if (_txtPackagePath != null && packagePath.Length > 0)
                    _txtPackagePath.Text = packagePath;
            }
            finally
            {
                _rebuilding = false;
            }
        }

        private void RefreshPrivilegeLabel()
        {
            bool admin = PrivilegeHelper.IsAdministrator();
            _lblPrivilege.Text = admin ? L.Get("ui.privilege.admin") : L.Get("ui.privilege.user");
            _lblPrivilege.ForeColor = admin ? Color.FromArgb(16, 124, 16) : Color.FromArgb(190, 120, 0);
        }

        /// <summary>
        /// 执行检测。检测全程在后台线程运行（ServiceController/注册表/文件版本查询可能耗时数秒，
        /// 扫描链还含 WUA/WMI 外部探针——组件损坏的机器上可能长时间无响应，故探针另带 5 秒超时保护），
        /// 原实现在 UI 线程同步执行导致整个窗体冻结；完成/失败通过 RunWorkerCompleted 回到 UI 线程渲染。
        /// </summary>
        private void DoScan()
        {
            if (_scanning) return;
            _scanning = true;
            SetScanButtonsEnabled(false);
            _statusLabel.Text = L.Get("ui.status.scanning");

            var worker = new BackgroundWorker();
            ScanSnapshot snap = null;
            Exception error = null;
            worker.DoWork += (s, e) =>
            {
                try
                {
                    // 命名参数接入本地加固轮的三个探针与超时保护；demo 模式覆盖主机名。
                    snap = new ScanService(_osReader, _netFxReader, _files, _iis,
                        rebootSignals: _rebootSignals, kbChecker: _kbChecker, configFiles: _configFiles,
                        machineName: _demo ? DemoData.MachineName : null,
                        bootTimeUtcProvider: BootClock.EstimateBootTimeUtc).Scan();
                }
                catch (Exception ex)
                {
                    error = ex;
                }
            };
            worker.RunWorkerCompleted += (s, e) =>
            {
                _scanning = false;
                SetScanButtonsEnabled(true);
                if (error != null)
                {
                    _statusLabel.Text = L.Get("ui.status.failed");
                    AppendLog(L.Get("msg.scanFailed") + error.Message, LogLevel.Error);
                    MessageBox.Show(L.Get("msg.scanFailed") + error.Message, L.Get("msg.error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                _snapshot = snap;
                RenderScan(_snapshot);
                // 演示模式（--demo 截图/文档用）：扫描完成后同步构建修复方案与目标分支下拉，
                // 使 3/4/5 页直落时内容完整（正常交互中这些由"下一步"按钮触发）。
                if (_demo) BuildPlansUi();
                _statusLabel.Text = L.Get("ui.status.scanned") + DateTime.Now.ToString("HH:mm:ss");
                AppendLog(L.Get("msg.scanDoneLog") + (_snapshot.HasVulnerability ? L.Get("msg.foundVulnerable") : L.Get("msg.noVulnerable")), _snapshot.HasVulnerability ? LogLevel.Warning : LogLevel.Success);
            };
            worker.RunWorkerAsync();
        }

        private void SetScanButtonsEnabled(bool enabled)
        {
            // 语言切换重建控件后按钮是新实例，按当前字段判空取用
            if (_btnScan != null) _btnScan.Enabled = enabled;
            if (_btnRescan != null) _btnRescan.Enabled = enabled;
        }

        /// <summary>N5：取消按钮的启停发生在后台线程（FixWorker），统一经 BeginInvoke 回 UI 线程。</summary>
        private void SafeSetCancelEnabled(bool enabled)
        {
            if (_btnCancel == null) return;
            if (_btnCancel.InvokeRequired)
                _btnCancel.BeginInvoke(new Action(() => { if (_btnCancel != null) _btnCancel.Enabled = enabled; }));
            else
                _btnCancel.Enabled = enabled;
        }

        private void RenderScan(ScanSnapshot snap)
        {
            _txtOsInfo.Text =
                L.Get("msg.host") + snap.MachineName + "\r\n" +
                L.Get("msg.os") + snap.Os + "\r\n" +
                L.Get("msg.profileReason") + snap.Os.ProfileReason + "\r\n" +
                (snap.Os.IsProfileUncertain ? L.Get("ui.profileUncertain") + "\r\n" : string.Empty) +
                (PatchCatalog.IsOutOfSupport(snap.Os.Profile) ? L.Get("ui.osUnsupported") + "\r\n" : string.Empty) +
                L.Get("msg.iis") + (snap.Iis.IisInstalled ? L.Get("ui.yes") : L.Get("ui.no")) +
                L.Get("msg.aspnet") + (snap.Iis.AspNetRegistered ? L.Get("ui.registered") : L.Get("ui.unregistered")) + L.Get("msg.w3svc") + snap.Iis.W3SvcStatus + "\r\n" +
                snap.Iis.Detail + "\r\n" +
                (snap.Reboot != null && snap.Reboot.RebootPending ? L.Get("msg.rebootPending") + "\r\n" : string.Empty) +
                (snap.RelatedAdvisories != null && snap.RelatedAdvisories.Count > 0 ? L.Get("msg.relatedHint") : string.Empty);

            _gridResult.Rows.Clear();
            foreach (var f in snap.Frameworks)
            {
                int row = _gridResult.Rows.Add(
                    f.DisplayName,
                    f.FileVersion ?? L.Get("text.unreadable"),
                    f.RequiredVersion ?? L.Get("text.none"),
                    f.Release.ToString(),
                    ReportGenerator.RiskText(f.Risk),
                    f.KbState != KbInstallState.NotChecked ? ReportGenerator.KbStateText(f.KbState) : "-",
                    f.RiskReason);
                ColorizeRiskRow(_gridResult.Rows[row], f.Risk);
            }

            if (snap.HasVulnerability)
            {
                _lblOverall.Text = L.Get("ui.overall.vulnerable");
                _lblOverall.ForeColor = Color.FromArgb(200, 30, 30);
                _btnGoPlan.Enabled = true;
            }
            else
            {
                bool hasUnknown = false;
                foreach (var f in snap.Frameworks) if (f.Risk == RiskLevel.Unknown) hasUnknown = true;
                if (hasUnknown)
                {
                    _lblOverall.Text = L.Get("ui.overall.unknown");
                    _lblOverall.ForeColor = Color.FromArgb(190, 120, 0);
                }
                else if (snap.AwaitingReboot)
                {
                    // 文件版本达标但待重启：w3wp 仍可能加载旧运行时，不能宣告"已修复"。
                    _lblOverall.Text = L.Get("ui.overall.safeRebootPending");
                    _lblOverall.ForeColor = Color.FromArgb(190, 120, 0);
                }
                else
                {
                    _lblOverall.Text = L.Get("ui.overall.safe");
                    _lblOverall.ForeColor = Color.FromArgb(16, 124, 16);
                }
                _btnGoPlan.Enabled = snap.Frameworks.Count > 0;
            }
            _txtReport.Text = ReportGenerator.Generate(snap);
        }

        private static void ColorizeRiskRow(DataGridViewRow row, RiskLevel risk)
        {
            Color c;
            switch (risk)
            {
                case RiskLevel.Vulnerable: c = Color.FromArgb(255, 220, 220); break;
                case RiskLevel.Safe: c = Color.FromArgb(220, 245, 220); break;
                case RiskLevel.Unknown: c = Color.FromArgb(255, 245, 210); break;
                default: c = Color.White; break;
            }
            row.DefaultCellStyle.BackColor = c;
        }

        private void BuildPlansUi()
        {
            // DoScan 已改为异步：快照未生成前此方法不会到达（按钮仅在 RenderScan 后启用），
            // 直接返回避免基于 null 快照静默生成空方案列表。
            if (_snapshot == null) return;
            _plans = FixPlanBuilder.Build(_snapshot);
            _planList.Items.Clear();
            _cmbBranch.Items.Clear();
            foreach (var p in _plans)
            {
                var item = new ListViewItem(new[] {
                    p.DisplayName, p.CurrentVersion ?? "-", p.RequiredVersion, p.KbNumber ?? "-",
                    p.OsProfileName, p.Note ?? "" });
                item.Tag = p;
                _planList.Items.Add(item);
                _cmbBranch.Items.Add(p);
            }
            if (_plans.Count > 0)
            {
                _planList.Items[0].Selected = true;
                _cmbBranch.SelectedIndex = 0;
            }
        }

        private void OnPlanSelected()
        {
            if (_planList.SelectedItems.Count == 0) { _selectedPlan = null; return; }
            _selectedPlan = _planList.SelectedItems[0].Tag as PatchPlan;
        }

        private void OnComboPlanChanged()
        {
            if (_cmbBranch.SelectedItem is PatchPlan p)
            {
                _selectedPlan = p;
                _txtPackagePath.Text = string.Empty;
            }
        }

        private void UpdateSourceVisibility()
        {
            // WUA 模式下不需要补丁包来源；另两种模式需要。
            bool needSource = _cmbMode != null && _cmbMode.SelectedIndex > 0;
            _txtPackagePath.Enabled = needSource;
            _btnPickPackage.Enabled = needSource;
        }

        private int CurrentModeIndex()
        {
            return _cmbMode == null ? 0 : _cmbMode.SelectedIndex;
        }

        private void OpenSelectedPlanPage()
        {
            PatchPlan p = _selectedPlan;
            if (_planList.SelectedItems.Count > 0 && _planList.SelectedItems[0].Tag is PatchPlan lp) p = lp;
            if (p == null) { MessageBox.Show(L.Get("msg.selectPlan")); return; }
            try
            {
                System.Diagnostics.Process.Start(p.OfficialPageUrl);
                AppendLog(L.Get("msg.openPageLog") + p.OfficialPageUrl, LogLevel.Info);
            }
            catch (Exception ex)
            {
                MessageBox.Show(L.Get("msg.browserFail") + ex.Message);
            }
        }

        private void PickPackage()
        {
            using (var ofd = new OpenFileDialog())
            {
                ofd.Title = L.Get("dlg.package.title");
                ofd.Filter = L.Get("dlg.package.filter");
                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    _txtPackagePath.Text = ofd.FileName;
                    AppendLog(L.Get("msg.packageSelected") + ofd.FileName, LogLevel.Info);
                }
            }
        }

        private void DoFix()
        {
            // 演示模式数据非本机真实状态，禁止触发真实下载/安装，防止误操作。
            if (_demo)
            {
                MessageBox.Show(L.Get("msg.demoFixBlocked"), L.Get("msg.demoTitle"), MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            PatchPlan p = _cmbBranch.SelectedItem as PatchPlan ?? _selectedPlan;
            if (p == null) { MessageBox.Show(L.Get("msg.selectPlan")); return; }

            // 已停止支持的 OS 无对应官方补丁：不做 WUA 搜索/下载/安装，明确提示升级，
            // 并给出按分支的临时缓解措施，询问是否打开缓解指南（Issue #1）。
            if (string.IsNullOrEmpty(p.KbNumber))
            {
                AppendLog(L.Get("msg.noOfficialFix") + " " + p.DisplayName, LogLevel.Warning);
                string text = L.Get("msg.noOfficialFix") + "\r\n\r\n" + (p.Note ?? string.Empty)
                    + "\r\n\r\n" + L.Get("msg.mitigationAsk");
                DialogResult openGuide = MessageBox.Show(text, L.Get("msg.hint"),
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (openGuide == DialogResult.Yes)
                {
                    // 指南随 exe 内嵌（无网络机器打不开 GitHub 链接），
                    // 应用内只读查看器直接展示；在线版在查看器内降级为可选链接。
                    AppendLog(L.Get("msg.openMitigationLog") + L.Get("guide.title"), LogLevel.Info);
                    using (var guide = new MitigationGuideForm())
                        guide.ShowDialog(this);
                }
                // 半自动线路：导出 nemesiis-waf 部署包（只校验+解包，绝不自动执行）。
                // 已部署则不再询问——对已装机器重复弹导出只会造成"是不是没装上"的困惑；
                // 状态以复验报告【缓解层】节为准。
                NemesiisWafInfo wafInfo = _snapshot != null ? _snapshot.Waf : null;
                if (wafInfo != null && wafInfo.Installed)
                {
                    AppendLog(wafInfo.Enabled == false
                        ? L.Get("msg.wafInstalledBypassed")
                        : L.Get("msg.wafInstalledSkipExport"), LogLevel.Info);
                }
                else
                {
                    DialogResult exportPkg = MessageBox.Show(L.Get("msg.wafExportAsk"), L.Get("dlg.wafExport"),
                        MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                    if (exportPkg == DialogResult.Yes)
                        ExportWafPackage();
                }
                return;
            }

            // 已安装短路：KB 已装但版本未达基线 → 多为未重启（文件待重启换入），
            // 重复安装只会得到 0x240006/不适用；引导重启复验，用户坚持才继续。
            if (p.KbAlreadyInstalled)
            {
                var rAsk = MessageBox.Show(
                    L.Format("msg.kbInstalledAsk", p.KbNumber ?? "-"),
                    L.Get("dlg.reverify"), MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (rAsk != DialogResult.Yes)
                {
                    AppendLog(L.Get("msg.kbInstalledSkip") + " KB" + p.KbNumber, LogLevel.Warning);
                    return;
                }
            }
            else if (p.RebootPending)
            {
                AppendLog(L.Get("msg.rebootPendingInstallWarn"), LogLevel.Warning);
            }

            int mode = CurrentModeIndex();
            string source = (_txtPackagePath.Text ?? string.Empty).Trim();

            if (mode == 2 && source.Length == 0)
            {
                MessageBox.Show(L.Get("msg.offlineNeedPackage"), L.Get("msg.hint"), MessageBoxButtons.OK, MessageBoxIcon.Information);
                PickPackage();
                source = (_txtPackagePath.Text ?? string.Empty).Trim();
                if (source.Length == 0) return;
            }
            if (mode == 1 && source.Length == 0)
            {
                var r = MessageBox.Show(
                    L.Get("msg.onlineNeedUrl"),
                    L.Get("dlg.getUrl"), MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
                if (r == DialogResult.OK) OpenSelectedPlanPage();
                return;
            }

            bool admin = PrivilegeHelper.IsAdministrator();
            if (!admin)
            {
                var r = MessageBox.Show(
                    L.Get("msg.needElevate"),
                    L.Get("dlg.elevate"), MessageBoxButtons.OKCancel, MessageBoxIcon.Question);
                if (r != DialogResult.OK) return;
                RestartAsAdmin();
                return;
            }

            _btnFix.Enabled = false;
            _fixing = true;
            _progress.Value = 0;
            var bw = new BackgroundWorker { WorkerReportsProgress = true };
            bw.DoWork += (s, e) => FixWorker(p, source, mode, bw);
            bw.ProgressChanged += (s, e) => { _progress.Value = Math.Max(0, Math.Min(100, e.ProgressPercentage)); _lblProgress.Text = e.UserState as string; };
            bw.RunWorkerCompleted += (s, e) =>
            {
                _btnFix.Enabled = true;
                _fixing = false;
                if (e.Error != null)
                {
                    AppendLog(L.Get("msg.fixException") + e.Error.Message, LogLevel.Error);
                    MessageBox.Show(L.Get("msg.fixException") + e.Error.Message, L.Get("msg.error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                else
                {
                    AppendLog(L.Get("msg.fixDone"), LogLevel.Info);
                    var r = MessageBox.Show(L.Get("msg.reverifyAsk"), L.Get("dlg.reverify"), MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                    if (r == DialogResult.Yes) { DoScan(); _tabs.SelectedTab = _tabReport; }
                }
            };
            bw.RunWorkerAsync();
        }

        /// <summary>
        /// 导出 nemesiis-waf 部署包到桌面（半自动线路）：
        /// 从内嵌资源读取 vendor 固定件 → WafPackageExporter 逐文件 SHA256 校验后落盘
        /// → 写部署说明 → 打开资源管理器。全程不执行任何解包产物；安装由操作员
        /// 在提权 cmd 中运行 scripts\install-iis-module.bat（说明文件已写明步骤）。
        /// </summary>
        private void ExportWafPackage()
        {
            try
            {
                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                string target = Path.Combine(desktop, "nemesiis-waf-" + WafManifest.Version);
                if (Directory.Exists(target))
                    target = target + "-" + DateTime.Now.ToString("yyyyMMddHHmmss");

                var resources = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
                foreach (WafManifestEntry e in WafManifest.Entries)
                {
                    string resName = "DotNet.NemesIIS.Hot.Fix.UI.Waf." + Path.GetFileName(e.RelativePath);
                    using (var s = typeof(MainForm).Assembly.GetManifestResourceStream(resName))
                    {
                        if (s == null)
                        {
                            AppendLog(L.Format("waf.export.missing", e.RelativePath), LogLevel.Error);
                            return;
                        }
                        using (var ms = new MemoryStream())
                        {
                            s.CopyTo(ms);
                            resources[e.RelativePath.Replace('\\', '/')] = ms.ToArray();
                        }
                    }
                }

                var r = WafPackageExporter.Export(resources, target, false);
                foreach (string line in r.Lines)
                    AppendLog(line, r.Success ? LogLevel.Info : LogLevel.Error);
                if (!r.Success) return;

                // 部署说明（按当前语言）随包落盘，离线可查。
                string readmeName = L.Language == AppLanguage.English ? "README-en.txt" : "部署说明.txt";
                File.WriteAllText(Path.Combine(target, readmeName),
                    L.Format("waf.readme", WafManifest.Version, WafManifest.SourceRepo,
                        WafManifest.SourceCommit, target));

                AppendLog(L.Format("msg.wafExported", target), LogLevel.Success);
                try { System.Diagnostics.Process.Start(target); }
                catch (Exception) { /* 打开资源管理器失败不影响导出结果 */ }
            }
            catch (Exception ex)
            {
                AppendLog(L.Get("msg.wafExportFail") + ex.Message, LogLevel.Error);
            }
        }

        private void FixWorker(PatchPlan plan, string source, int mode, BackgroundWorker bw)
        {
            try
            {
                if (mode == 0)
                {
                    // WUA 一键安装：无需补丁包，由 Windows Update 自动匹配架构与下载。
                    // 搜索与安装合并为一次调用：Install 内部自带相同 WQL 搜索并汇报命中信息，
                    // 不再先单独执行 Search（重复全量搜索会把 WUA 路径耗时翻倍）。
                    bw.ReportProgress(10, L.Get("progress.wuaSearch") + plan.KbNumber + " ...");
                    var wua = new WuaInstaller();
                    var install = wua.Install(plan.KbNumber, new DelegateProgress<string>(msg => AppendLog(msg, LogLevel.Info)));
                    AppendLog(install.Message, install.Success ? LogLevel.Success : LogLevel.Error);
                    if (install.RestartRequired)
                        AppendLog(L.Get("msg.restartNeeded"), LogLevel.Warning);
                    bw.ReportProgress(100, L.Get("progress.done"));
                    return;
                }

                // mode 1/2：在线下载 或 离线导入本地包
                string cacheDir = Path.Combine(Path.GetTempPath(), "NemesIISHotFix");
                string ext = source.EndsWith(".msu", StringComparison.OrdinalIgnoreCase) ? ".msu" : ".exe";
                string dest = Path.Combine(cacheDir, "KB" + (plan.KbNumber ?? "patch") + "_" + plan.Branch + ext);

                // N1：复用注入的 _runner（原实现在此处直接 new，绕过了依赖注入）
                var service = new FixService(_downloader, _runner);

                bw.ReportProgress(5, L.Get("progress.acquire"));

                // N5：下载取消令牌 + 取消按钮状态（按钮启停在后台线程，需 BeginInvoke 回 UI 线程）。
                // 仅在线下载（mode 1）提供取消；离线导入是本地文件复制，瞬间完成无需取消。
                var cts = new CancellationTokenSource();
                _downloadCts = cts;
                if (mode == 1) SafeSetCancelEnabled(true);

                // N2/N7：下载进度接线。HttpDownloader 每 chunk 汇报一次（约 80KB 一片），
                // 这里节流为每 500ms 或百分比变化时才汇报，避免上千次跨线程调用拖慢 UI。
                int lastPct = -1;
                DateTime lastReportUtc = DateTime.MinValue;
                var dlProgress = new DelegateProgress<DownloadProgressInfo>(p =>
                {
                    bool pctChanged = p.Percent.HasValue && p.Percent.Value != lastPct;
                    DateTime nowUtc = DateTime.UtcNow;
                    if (!pctChanged && nowUtc - lastReportUtc < TimeSpan.FromMilliseconds(500)) return;
                    lastReportUtc = nowUtc;
                    if (p.Percent.HasValue)
                    {
                        lastPct = p.Percent.Value;
                        // 下载阶段映射到进度条 5~29%（30% 起为验签阶段）
                        int bar = 5 + p.Percent.Value * 25 / 100;
                        if (bar > 29) bar = 29;
                        bw.ReportProgress(bar, L.Get("progress.acquire") + " " + p.Percent.Value + "%");
                    }
                    AppendLog(string.Format(L.Get("progress.downloadMB"), p.BytesReceived / 1048576.0), LogLevel.Info);
                });

                PackageAcquireResult acquire;
                try
                {
                    acquire = service.Acquire(source, dest, dlProgress, cts.Token);
                }
                finally
                {
                    SafeSetCancelEnabled(false);
                    _downloadCts = null;
                    cts.Dispose();
                }

                AppendLog(acquire.Message, acquire.Success ? LogLevel.Info : LogLevel.Error);
                if (!acquire.Success) return;

                bw.ReportProgress(30, L.Get("progress.verifySig"));
                var sig = service.VerifySignature(acquire.LocalPath);
                AppendLog(L.Get("msg.sigPrefix") + sig.Message + (sig.SignerName != null ? L.Get("msg.signer") + sig.SignerName : ""), sig.Valid ? LogLevel.Success : LogLevel.Error);
                if (!sig.Valid)
                {
                    AppendLog(L.Get("msg.sigAborted"), LogLevel.Error);
                    return;
                }

                bw.ReportProgress(55, L.Get("progress.installSilent"));
                var install2 = service.Install(acquire.LocalPath, plan.PackageKind, true);
                AppendLog(install2.Message, install2.Success ? LogLevel.Success : LogLevel.Error);
                if (!install2.Success) return;

                bw.ReportProgress(90, L.Get("progress.waitVerify"));
                if (install2.RestartRequired)
                    AppendLog(L.Get("msg.restartNeeded"), LogLevel.Warning);
            }
            catch (Exception ex)
            {
                AppendLog(L.Get("msg.fixException") + ex.Message, LogLevel.Error);
            }
            bw.ReportProgress(100, L.Get("progress.done"));
        }

        private void RestartAsAdmin()
        {
            try
            {
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = Application.ExecutablePath,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                System.Diagnostics.Process.Start(psi);
                Application.Exit();
            }
            catch (Exception ex)
            {
                MessageBox.Show(L.Get("msg.elevateFail") + ex.Message, L.Get("msg.error"), MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ExportReport()
        {
            if (_snapshot == null) { MessageBox.Show(L.Get("msg.scanFirst")); return; }
            using (var sfd = new SaveFileDialog())
            {
                sfd.Title = L.Get("dlg.export.title");
                sfd.Filter = L.Get("dlg.export.filter");
                sfd.FileName = L.Get("dlg.export.prefix") + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".txt";
                if (sfd.ShowDialog(this) == DialogResult.OK)
                {
                    try
                    {
                        File.WriteAllText(sfd.FileName, ReportGenerator.Generate(_snapshot), System.Text.Encoding.UTF8);
                        AppendLog(L.Get("msg.exported") + sfd.FileName, LogLevel.Success);
                    }
                    catch (Exception ex) { MessageBox.Show(L.Get("msg.exportFail") + ex.Message); }
                }
            }
        }

        private void AppendLog(string message, LogLevel level)
        {
            if (_txtLog.InvokeRequired)
            {
                _txtLog.BeginInvoke(new Action(() => AppendLog(message, level)));
                return;
            }
            string prefix = "[" + DateTime.Now.ToString("HH:mm:ss") + "] ";
            string line = prefix + message;
            // N9：日志上限保护——超过 1000 条时裁掉最早 200 条并重写显示区，
            // 防止超长会话（反复扫描/修复）下 TextBox 文本与 _logLines 无限增长。
            if (_logLines.Count >= 1000)
            {
                _logLines.RemoveRange(0, 200);
                _txtLog.Text = string.Join("\r\n", _logLines.ToArray()) + "\r\n";
            }
            _logLines.Add(line);
            _txtLog.AppendText(line + "\r\n");
            _txtLog.SelectionStart = _txtLog.Text.Length;
            _txtLog.ScrollToCaret();
        }
    }
}
