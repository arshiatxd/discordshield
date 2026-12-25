using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Navigation;
using System.Windows.Threading;
using DiscordTunnel.Models;
using DiscordTunnel.Services;
using Application = System.Windows.Application;
using Button = System.Windows.Controls.Button;
using Clipboard = System.Windows.Clipboard;
using DataFormats = System.Windows.DataFormats;
using DragDropEffects = System.Windows.DragDropEffects;
using DragEventArgs = System.Windows.DragEventArgs;
using KeyEventArgs = System.Windows.Input.KeyEventArgs;
using MessageBox = System.Windows.MessageBox;
using Point = System.Windows.Point;

namespace DiscordTunnel
{
    public partial class MainWindow : Window
    {
        private const string AppVersion = "2.0.4";
        private const string RegistryPath = @"Software\DiscordShield";
        private const string RegistryRegionValue = "Region";
        private const string RegistryMinimizeToTrayValue = "MinimizeToTray";
        private const string RegistryCustomProxyEnabledValue = "CustomProxyEnabled";
        private const string RegistryCustomProxyUriValue = "CustomProxyUri";

        private const int WM_DROPFILES = 0x0233;
        private const uint WM_COPYGLOBALDATA = 0x0049;
        private const uint WM_COPYDATA = 0x004A;
        private const uint MSGFLT_ALLOW = 1;

        [DllImport("ole32.dll")]
        private static extern int RevokeDragDrop(IntPtr hWnd);

        [DllImport("shell32.dll")]
        private static extern void DragAcceptFiles(IntPtr hWnd, bool fAccept);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern uint DragQueryFileW(IntPtr hDrop, uint iFile, StringBuilder? lpszFile, uint cch);

        [DllImport("shell32.dll")]
        private static extern void DragFinish(IntPtr hDrop);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool ChangeWindowMessageFilterEx(IntPtr hWnd, uint msg, uint action, IntPtr changeFilterStruct);

        private readonly IReadOnlyList<RegionOption> _regions = RegionCatalog.All;
        private readonly CleanDnsService _dnsService = new();
        private readonly SocksRelayService _socksRelay;
        private readonly DiagnosticTracker _diagnostics = new();
        private readonly GatewayVerifier _verifier;
        private readonly RouteMemoryService _routeMemory = new();
        private readonly TelegramMtProxyService _telegramProxy;
        private readonly UdpDesyncService _udpDesync = new();
        private readonly DnsGateService _dnsGate;
        private readonly CustomProxyService _customProxy = new();

        private bool _isConnected;
        private bool _shutdownComplete;
        private bool _isInitializing = true;
        private string? _pendingImportArg;
        private bool _customProxyEnabled;
        private string _customProxyUri = string.Empty;
        private bool _customProxyTesting;
        private IReadOnlyList<ImportedProxyEntry> _importedEntries = Array.Empty<ImportedProxyEntry>();
        private int _importedIndex;
        private bool _suppressImportReset;
        private CancellationTokenSource? _customProxyTestCts;
        private int _isProcessing;
        private int _selectedRegionIndex;
        private int _copyFeedbackVersion;
        private string? _preCopyStatusText;
        private Process? _tunnelProcess;
        private Process? _proxyProcess;
        private volatile bool _tunnelLayerBlocked;
        private System.Windows.Forms.NotifyIcon? _trayIcon;
        private string _coreDir = string.Empty;
        private string _enginePath = string.Empty;
        private string _proxyPath = string.Empty;
        private string _activeProfileName = "Auto-Detect";
        private string _activeRegionCode = string.Empty;
        private string _activeStrategyLabel = string.Empty;
        private string _currentNetworkKey = string.Empty;
        private DateTime _lastAutoRecoverUtc = DateTime.MinValue;
        private string _lastSystemDnsSummary = "pending";
        private IPEndPoint? _dnsRedirectEndpoint;
        private CancellationTokenSource? _pingCts;
        private CancellationTokenSource? _connectCts;

        public MainWindow(string? initialImportArg = null)
        {
            _pendingImportArg = initialImportArg;
            _verifier = new GatewayVerifier(_dnsService);
            _telegramProxy = new TelegramMtProxyService(status => _diagnostics.SetAuxRelayStatus(status));
            _socksRelay = new SocksRelayService(_dnsService, 1080, _telegramProxy);
            _dnsGate = new DnsGateService(_dnsService);

            InitializeComponent();
            InitializeVisuals();
            MinimizeToTrayCheckBox.IsChecked = LoadMinimizeToTraySetting();
            _isInitializing = false;

            RegionList.ItemsSource = _regions;
            LoadCustomProxySettings();
            SelectRegion(LoadSelectedRegion(), persist: false);
            _diagnostics.BeginSession(AppVersion, _regions[_selectedRegionIndex].Code, IsProcessElevated());

            InitializeCoreEngine();
            SetupSystemTray();
            _ = CheckForUpdatesAsync();
            Task.Run(() =>
            {
                SystemUtilities.CleanupLegacyArtifacts();
                SystemUtilities.DisableBrowserProxy();
            });

            Closing += MainWindow_Closing;
            Loaded += (_, _) =>
            {
                UpdateRootClip();
                PlayEntrance();
                if (!string.IsNullOrWhiteSpace(_pendingImportArg))
                {
                    string pending = _pendingImportArg;
                    _pendingImportArg = null;
                    ImportFromExternalArg(pending);
                }
            };
        }

        protected override void OnSourceInitialized(EventArgs e)
        {
            base.OnSourceInitialized(e);
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd == IntPtr.Zero) return;

            if (IsProcessElevated())
            {
                HwndSource.FromHwnd(hwnd)?.AddHook(WndProc);
                Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () => EnableElevatedFileDrop(hwnd));
            }
            else
            {
                AllowDrop = true;
                PreviewDragEnter += Window_PreviewDragOver;
                PreviewDragOver += Window_PreviewDragOver;
                PreviewDragLeave += Window_PreviewDragLeave;
                PreviewDrop += Window_PreviewDrop;
            }
        }

        private static void EnableElevatedFileDrop(IntPtr hwnd)
        {
            try { _ = RevokeDragDrop(hwnd); } catch { }
            try
            {
                ChangeWindowMessageFilterEx(hwnd, (uint)WM_DROPFILES, MSGFLT_ALLOW, IntPtr.Zero);
                ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, IntPtr.Zero);
                ChangeWindowMessageFilterEx(hwnd, WM_COPYGLOBALDATA, MSGFLT_ALLOW, IntPtr.Zero);
            }
            catch { }
            try { DragAcceptFiles(hwnd, true); } catch { }
        }

        private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            if (msg == WM_DROPFILES)
            {
                try
                {
                    uint count = DragQueryFileW(wParam, 0xFFFFFFFF, null, 0);
                    if (count > 0)
                    {
                        uint chars = DragQueryFileW(wParam, 0, null, 0);
                        if (chars > 0)
                        {
                            var sb = new StringBuilder((int)chars + 2);
                            DragQueryFileW(wParam, 0, sb, chars + 1);
                            string droppedPath = sb.ToString();
                            Dispatcher.BeginInvoke(() => ImportProxyFromFile(droppedPath));
                        }
                    }
                }
                finally
                {
                    DragFinish(wParam);
                }
                handled = true;
            }
            return IntPtr.Zero;
        }

        private void Window_PreviewDragOver(object sender, DragEventArgs e)
        {
            bool supported = e.Data.GetDataPresent(DataFormats.FileDrop) || e.Data.GetDataPresent(DataFormats.UnicodeText);
            if (supported)
            {
                e.Effects = DragDropEffects.Copy;
                DropOverlay.Visibility = Visibility.Visible;
            }
            else
            {
                e.Effects = DragDropEffects.None;
            }
            e.Handled = true;
        }

        private void Window_PreviewDragLeave(object sender, DragEventArgs e)
        {
            DropOverlay.Visibility = Visibility.Collapsed;
        }

        private void Window_PreviewDrop(object sender, DragEventArgs e)
        {
            DropOverlay.Visibility = Visibility.Collapsed;
            e.Handled = true;

            if (e.Data.GetDataPresent(DataFormats.FileDrop) && e.Data.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
            {
                ImportProxyFromFile(files[0]);
                return;
            }

            if (e.Data.GetDataPresent(DataFormats.UnicodeText) && e.Data.GetData(DataFormats.UnicodeText) is string droppedText && !string.IsNullOrWhiteSpace(droppedText))
            {
                ImportProxyFromText(droppedText, "Dropped text");
            }
        }

        private static bool LoadMinimizeToTraySetting()
        {
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RegistryPath);
                if (key?.GetValue(RegistryMinimizeToTrayValue) is int flag)
                {
                    return flag != 0;
                }
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException) { }

            return true;
        }

        private static void SaveMinimizeToTraySetting(bool enabled)
        {
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(RegistryPath);
                key?.SetValue(RegistryMinimizeToTrayValue, enabled ? 1 : 0, Microsoft.Win32.RegistryValueKind.DWord);
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException) { }
        }

        private void MinimizeToTrayCheckBox_Changed(object sender, RoutedEventArgs e)
        {
            if (_isInitializing) return;
            SaveMinimizeToTraySetting(MinimizeToTrayCheckBox.IsChecked == true);
        }

        private void Window_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            if (OverlayLayer.Visibility == Visibility.Visible || PrivacyModal.Visibility == Visibility.Visible || UpdateModal.Visibility == Visibility.Visible || CustomProxyModal.Visibility == Visibility.Visible) return;

            try { DragMove(); } catch (InvalidOperationException) { }
        }

        private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key != Key.Escape) return;

            if (CustomProxyModal.Visibility == Visibility.Visible)
            {
                if (!_customProxyTesting) HideCustomProxy();
                e.Handled = true;
            }
            else if (PrivacyModal.Visibility == Visibility.Visible)
            {
                HidePrivacy();
                e.Handled = true;
            }
            else if (UpdateModal.Visibility == Visibility.Visible)
            {
                if (!_updateDownloading) HideUpdate();
                e.Handled = true;
            }
            else if (_openPanel != null)
            {
                ClosePanel();
                e.Handled = true;
            }
        }

        private void MinimizeBtn_Click(object sender, RoutedEventArgs e)
        {
            if (MinimizeToTrayCheckBox.IsChecked == true)
            {
                Hide();
                ShowInTaskbar = false;
                if (_isConnected)
                {
                    _trayIcon?.ShowBalloonTip(1200, "Discord Shield", "Running in the tray. Discord traffic is protected.", System.Windows.Forms.ToolTipIcon.Info);
                }
            }
            else
            {
                WindowState = WindowState.Minimized;
            }
        }

        private void CloseBtn_Click(object sender, RoutedEventArgs e)
        {
            if (MinimizeToTrayCheckBox.IsChecked == true)
            {
                Hide();
                ShowInTaskbar = false;
            }
            else
            {
                Close();
            }
        }

        private void MainWindow_Closing(object? sender, CancelEventArgs e) => Shutdown();

        private void ForceExit()
        {
            Shutdown();
            Application.Current.Shutdown();
        }

        private void Shutdown()
        {
            if (_shutdownComplete) return;
            _shutdownComplete = true;

            _isConnected = false;
            StopBackgroundPing();
            CancelConnection();

            if (_trayIcon != null)
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
                _trayIcon = null;
            }

            StopAllEnginesSync();
            _customProxyTestCts?.Cancel();
            _customProxyTestCts?.Dispose();
            _customProxy.Dispose();
            _dnsGate.Dispose();
            _udpDesync.Dispose();
            _socksRelay.Dispose();
            _dnsService.Dispose();
            _verifier.Dispose();
            DisposeUpdater();
        }

        private void SetupSystemTray()
        {
            _trayIcon = new System.Windows.Forms.NotifyIcon
            {
                Text = $"Discord Shield v{AppVersion} - Disconnected",
                Icon = LoadTrayIcon(),
                Visible = true
            };

            var menu = new System.Windows.Forms.ContextMenuStrip();
            menu.Items.Add(new System.Windows.Forms.ToolStripMenuItem("Show Discord Shield", null, (_, _) => RestoreWindow()));
            menu.Items.Add(new System.Windows.Forms.ToolStripMenuItem("Connect", null, (_, _) => Dispatcher.Invoke(() => ConnectBtn_Click(this, new RoutedEventArgs()))));
            menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            menu.Items.Add(new System.Windows.Forms.ToolStripMenuItem("Exit", null, (_, _) => Dispatcher.Invoke(ForceExit)));

            _trayIcon.ContextMenuStrip = menu;
            _trayIcon.DoubleClick += (_, _) => RestoreWindow();
        }

        private static System.Drawing.Icon LoadTrayIcon()
        {
            try
            {
                string localIcon = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "app.ico");
                if (File.Exists(localIcon)) return new System.Drawing.Icon(localIcon, 32, 32);

                using var stream = Application.GetResourceStream(new Uri("pack://application:,,,/app.ico"))?.Stream;
                if (stream != null) return new System.Drawing.Icon(stream, 32, 32);
            }
            catch (Exception ex) when (ex is IOException or ArgumentException or UriFormatException) { }

            return System.Drawing.SystemIcons.Shield;
        }

        private void UpdateTrayState(string tooltip, string toggleLabel)
        {
            if (_trayIcon == null) return;

            _trayIcon.Text = tooltip;
            if (_trayIcon.ContextMenuStrip is { Items.Count: > 1 } strip) strip.Items[1].Text = toggleLabel;
        }

        public void RestoreWindow()
        {
            if (!Dispatcher.CheckAccess())
            {
                Dispatcher.BeginInvoke(RestoreWindow);
                return;
            }

            ShowInTaskbar = true;
            Show();
            if (WindowState == WindowState.Minimized)
            {
                WindowState = WindowState.Normal;
            }
            Activate();
            Topmost = true;
            Topmost = false;
            Focus();
        }

        private void InitializeCoreEngine()
        {
            try
            {
                string localCore = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Core");
                _coreDir = Directory.Exists(localCore)
                    ? localCore
                    : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DiscordShield", "Core");

                Directory.CreateDirectory(_coreDir);
                _enginePath = Path.Combine(_coreDir, "winws.exe");
                _proxyPath = Path.Combine(_coreDir, "ciadpi.exe");
                _diagnostics.SetCoreDirectory(_coreDir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                MessageBox.Show($"Failed to initialize core engine:\n{ex.Message}", "Initialization Error", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private int LoadSelectedRegion()
        {
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RegistryPath);
                if (key?.GetValue(RegistryRegionValue) is string code)
                {
                    for (int i = 0; i < _regions.Count; i++)
                    {
                        if (_regions[i].Code == code) return i;
                    }
                }
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException) { }

            return RegionCatalog.DefaultIndex;
        }

        private static void SaveSelectedRegion(string code)
        {
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(RegistryPath);
                key?.SetValue(RegistryRegionValue, code, Microsoft.Win32.RegistryValueKind.String);
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException) { }
        }

        private void SelectRegion(int index, bool persist)
        {
            if (index < 0 || index >= _regions.Count) index = RegionCatalog.DefaultIndex;

            _selectedRegionIndex = index;
            for (int i = 0; i < _regions.Count; i++) _regions[i].IsSelected = i == index;

            var option = _regions[index];
            RegionSelector.Content = option;

            if (persist) SaveSelectedRegion(option.Code);

            if (!_isConnected && Volatile.Read(ref _isProcessing) == 0)
            {
                string readyText = IsCustomProxyConfigured() ? "Ready for Custom Proxy" : $"Ready for {option.ShortName}";
                SetText(StatusSubLabel, readyText, animate: persist);
            }
        }

        private void RegionSelector_Click(object sender, RoutedEventArgs e)
        {
            if (_openPanel == RegionDropdown)
            {
                ClosePanel();
                return;
            }

            Point anchor = RegionSelector.TransformToAncestor(RootContainer).Transform(new Point(0, 0));
            double height = RegionDropdown.ActualHeight > 0 ? RegionDropdown.ActualHeight : (_regions.Count * 40 + 12);
            double below = RootContainer.ActualHeight - (anchor.Y + RegionSelector.ActualHeight) - 16;
            bool openBelow = below >= height + 6;
            double top = openBelow ? anchor.Y + RegionSelector.ActualHeight + 6 : Math.Max(56, anchor.Y - height - 6);

            RegionSelector.Tag = "Open";
            OpenPanel(RegionDropdown, RegionDropdownScale, anchor.X, top, new Point(0.5, openBelow ? 0 : 1));
        }

        private void RegionItem_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button { DataContext: RegionOption option })
            {
                SelectRegion(RegionCatalog.IndexOf(option), persist: true);
            }

            ClosePanel();
        }

        private void MenuBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_openPanel == AppMenu)
            {
                ClosePanel();
                return;
            }

            Point anchor = MenuBtn.TransformToAncestor(RootContainer).Transform(new Point(0, 0));
            double left = anchor.X + MenuBtn.ActualWidth - AppMenu.Width;
            OpenPanel(AppMenu, AppMenuScale, left, anchor.Y + MenuBtn.ActualHeight + 6, new Point(1, 0));
        }

        private async void CopyDiagnosticsMenuItem_Click(object sender, RoutedEventArgs e)
        {
            ClosePanel();
            _diagnostics.SetDnsProbe(_lastSystemDnsSummary, _dnsService.LastDohSummary);
            _diagnostics.SetDnsGate(_dnsGate.IsActive, _dnsGate.InterceptedQueries, _dnsGate.AnsweredQueries, _dnsGate.LastErrorCode);
            _diagnostics.SetRelayStats(_socksRelay.TotalConnections, _dnsService.DohResolutionCount, _dnsService.EdgeFallbackCount, _socksRelay.FailedConnections);
            _diagnostics.SetUdpDesync(
                _udpDesync.IsActive,
                _udpDesync.DesyncedPackets,
                _udpDesync.LastErrorCode,
                _udpDesync.DiscoveryPackets,
                _udpDesync.StunPackets,
                _udpDesync.DtlsPackets,
                _udpDesync.Ipv6Packets,
                _udpDesync.DtlsOnlyMode);
            string report = _diagnostics.BuildReport();

            bool copied = false;
            for (int attempt = 0; attempt < 3 && !copied; attempt++)
            {
                try
                {
                    Clipboard.SetDataObject(report, true);
                    copied = true;
                }
                catch (Exception ex) when (ex is ExternalException or COMException)
                {
                    if (attempt < 2)
                    {
                        await Task.Delay(50);
                    }
                }
            }

            if (!copied) return;

            if (StatusSubLabel.Text != "Diagnostics copied to clipboard")
            {
                _preCopyStatusText = StatusSubLabel.Text;
            }

            int copyVersion = ++_copyFeedbackVersion;
            SetText(StatusSubLabel, "Diagnostics copied to clipboard");
            await Task.Delay(2000);

            if (copyVersion == _copyFeedbackVersion
                && StatusSubLabel.Text == "Diagnostics copied to clipboard"
                && _preCopyStatusText != null)
            {
                SetText(StatusSubLabel, _preCopyStatusText);
            }
        }

        private bool IsCustomProxyConfigured() => _customProxyEnabled && !string.IsNullOrWhiteSpace(_customProxyUri);

        private void LoadCustomProxySettings()
        {
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RegistryPath);
                if (key == null) return;
                _customProxyEnabled = key.GetValue(RegistryCustomProxyEnabledValue) is int flag && flag == 1;
                _customProxyUri = key.GetValue(RegistryCustomProxyUriValue) as string ?? string.Empty;
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException) { }
        }

        private void SaveCustomProxySettings()
        {
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(RegistryPath);
                key?.SetValue(RegistryCustomProxyEnabledValue, _customProxyEnabled ? 1 : 0, Microsoft.Win32.RegistryValueKind.DWord);
                key?.SetValue(RegistryCustomProxyUriValue, _customProxyUri, Microsoft.Win32.RegistryValueKind.String);
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException) { }
        }

        private void CustomProxyMenuItem_Click(object sender, RoutedEventArgs e)
        {
            ClosePanel();
            ClearImportedEntries();
            CustomProxyEnabledCheck.IsChecked = _customProxyEnabled;
            SetCustomProxyUriTextWithoutReset(_customProxyUri);
            CustomProxyStatus.Visibility = Visibility.Collapsed;
            CustomProxyStatus.Text = string.Empty;
            UpdateCustomProxyPreview();
            ShowCustomProxy();
        }

        private void CustomProxyCloseBtn_Click(object sender, RoutedEventArgs e)
        {
            if (!_customProxyTesting) HideCustomProxy();
        }

        private void CustomProxyModal_BackgroundMouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.OriginalSource == CustomProxyModal && !_customProxyTesting) HideCustomProxy();
        }

        private void CustomProxyUriBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (!_suppressImportReset)
            {
                ClearImportedEntries();
            }
            UpdateCustomProxyPreview();
        }

        private void SetCustomProxyUriTextWithoutReset(string text)
        {
            _suppressImportReset = true;
            try
            {
                CustomProxyUriBox.Text = text;
            }
            finally
            {
                _suppressImportReset = false;
            }
        }

        private void ClearImportedEntries()
        {
            _importedEntries = Array.Empty<ImportedProxyEntry>();
            _importedIndex = 0;
            CustomProxyMultiBar.Visibility = Visibility.Collapsed;
            CustomProxyMultiLabel.Text = string.Empty;
        }

        private void UpdateMultiImportBar()
        {
            if (_importedEntries.Count <= 1)
            {
                CustomProxyMultiBar.Visibility = Visibility.Collapsed;
                CustomProxyMultiLabel.Text = string.Empty;
                return;
            }

            if (_importedIndex < 0 || _importedIndex >= _importedEntries.Count) _importedIndex = 0;
            var entry = _importedEntries[_importedIndex];
            CustomProxyMultiLabel.Text = $"{_importedIndex + 1}/{_importedEntries.Count} \u2022 {entry.Label}";
            CustomProxyMultiBar.Visibility = Visibility.Visible;
        }

        private void CustomProxyPrevBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_importedEntries.Count <= 1) return;
            _importedIndex = _importedIndex <= 0 ? _importedEntries.Count - 1 : _importedIndex - 1;
            SetCustomProxyUriTextWithoutReset(_importedEntries[_importedIndex].UriOrJson);
            CustomProxyStatus.Visibility = Visibility.Collapsed;
            UpdateMultiImportBar();
        }

        private void CustomProxyNextBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_importedEntries.Count <= 1) return;
            _importedIndex = _importedIndex >= _importedEntries.Count - 1 ? 0 : _importedIndex + 1;
            SetCustomProxyUriTextWithoutReset(_importedEntries[_importedIndex].UriOrJson);
            CustomProxyStatus.Visibility = Visibility.Collapsed;
            UpdateMultiImportBar();
        }

        private void CustomProxyImportBtn_Click(object sender, RoutedEventArgs e)
        {
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Import Proxy Config File",
                Filter = "Proxy Config Files (*.json;*.txt;*.yaml;*.yml;*.conf;*.sub;*.uri;*.npvt)|*.json;*.txt;*.yaml;*.yml;*.conf;*.sub;*.uri;*.npvt|All Files (*.*)|*.*",
                CheckFileExists = true,
                Multiselect = false
            };

            if (dialog.ShowDialog(this) == true)
            {
                ImportProxyFromFile(dialog.FileName);
            }
        }

        public void ImportFromExternalArg(string arg)
        {
            if (!Dispatcher.CheckAccess())
            {
                Dispatcher.BeginInvoke(() => ImportFromExternalArg(arg));
                return;
            }

            string cleaned = arg.Trim().Trim('"');
            if (cleaned.Length == 0) return;

            RestoreWindow();
            if (File.Exists(cleaned))
            {
                ImportProxyFromFile(cleaned);
            }
            else
            {
                ImportProxyFromText(cleaned, "Shared link");
            }
        }

        private void ImportProxyFromFile(string path)
        {
            bool ok = ProxyFileImporter.TryImportFile(path, out var result, out string error);
            if (ok && result != null)
            {
                DiagnosticTracker.SetImportSummary($"file={result.SourceName} imported={result.Entries.Count}");
            }
            else
            {
                string magic = string.Empty;
                long size = 0;
                try
                {
                    var info = new FileInfo(path);
                    if (info.Exists)
                    {
                        size = info.Length;
                        using var fs = info.OpenRead();
                        byte[] head = new byte[8];
                        int read = fs.Read(head, 0, head.Length);
                        if (read > 0) magic = ProxyFileImporter.InspectHeaderHex(head, read);
                    }
                }
                catch { }
                DiagnosticTracker.SetImportSummary($"file={Path.GetFileName(path)} bytes={size} magic={magic} err={error}");
            }
            ApplyImportResult(ok, result, error);
        }

        private void ImportProxyFromText(string text, string sourceName)
        {
            bool ok = ProxyFileImporter.TryImportText(text, sourceName, out var result, out string error);
            if (ok && result != null)
            {
                DiagnosticTracker.SetImportSummary($"source={sourceName} bytes={text.Length} imported={result.Entries.Count}");
            }
            else
            {
                DiagnosticTracker.SetImportSummary($"source={sourceName} bytes={text.Length} err={error}");
            }
            ApplyImportResult(ok, result, error);
        }

        private void ApplyImportResult(bool ok, ImportedProxyResult? result, string error)
        {
            ClosePanel();
            if (PrivacyModal.Visibility == Visibility.Visible) HidePrivacy();
            RestoreWindow();
            if (CustomProxyModal.Visibility != Visibility.Visible) ShowCustomProxy();

            if (ok && result != null && result.Entries.Count > 0)
            {
                _importedEntries = result.Entries;
                _importedIndex = 0;
                CustomProxyEnabledCheck.IsChecked = true;
                SetCustomProxyUriTextWithoutReset(result.Entries[0].UriOrJson);
                UpdateMultiImportBar();
                CustomProxyStatus.Text = result.Entries.Count == 1
                    ? $"Imported from {result.SourceName}"
                    : $"Imported {result.Entries.Count} configs from {result.SourceName}";
                CustomProxyStatus.Foreground = new System.Windows.Media.SolidColorBrush(Hex("#4ADE80"));
                CustomProxyStatus.Visibility = Visibility.Visible;
            }
            else
            {
                ClearImportedEntries();
                CustomProxyStatus.Text = string.IsNullOrWhiteSpace(error) ? "Failed to import proxy file." : error;
                CustomProxyStatus.Foreground = new System.Windows.Media.SolidColorBrush(Hex("#EF4444"));
                CustomProxyStatus.Visibility = Visibility.Visible;
            }
        }

        private void UpdateCustomProxyPreview()
        {
            string raw = CustomProxyUriBox.Text;
            if (string.IsNullOrWhiteSpace(raw))
            {
                CustomProxyPreview.Text = "No custom proxy configured.";
                CustomProxyPreview.Foreground = new System.Windows.Media.SolidColorBrush(Hex("#80848E"));
                return;
            }

            if (ProxyUriParser.TryParse(raw, out var parsed, out string err) && parsed != null)
            {
                CustomProxyPreview.Text = $"Detected: {parsed.ProtocolLabel} \u2022 {parsed.DisplayName}";
                CustomProxyPreview.Foreground = new System.Windows.Media.SolidColorBrush(Hex("#4ADE80"));
            }
            else
            {
                CustomProxyPreview.Text = err;
                CustomProxyPreview.Foreground = new System.Windows.Media.SolidColorBrush(Hex("#EF4444"));
            }
        }

        private void CustomProxyPasteBtn_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (Clipboard.ContainsText())
                {
                    ClearImportedEntries();
                    CustomProxyUriBox.Text = Clipboard.GetText().Trim();
                    CustomProxyStatus.Visibility = Visibility.Collapsed;
                }
            }
            catch (Exception ex) when (ex is ExternalException or COMException) { }
        }

        private void CustomProxyClearBtn_Click(object sender, RoutedEventArgs e)
        {
            ClearImportedEntries();
            CustomProxyUriBox.Text = string.Empty;
            CustomProxyStatus.Visibility = Visibility.Collapsed;
            CustomProxyStatus.Text = string.Empty;
        }

        private async void CustomProxyTestBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_customProxyTesting) return;
            string raw = CustomProxyUriBox.Text.Trim();
            if (string.IsNullOrEmpty(raw))
            {
                CustomProxyStatus.Text = "Enter a proxy or V2Ray URI first.";
                CustomProxyStatus.Foreground = new System.Windows.Media.SolidColorBrush(Hex("#EF4444"));
                CustomProxyStatus.Visibility = Visibility.Visible;
                return;
            }

            _customProxyTesting = true;
            CustomProxyTestBtn.IsEnabled = false;
            CustomProxySaveBtn.IsEnabled = false;
            CustomProxyTestBtn.Content = "Testing...";
            CustomProxyStatus.Text = "Testing connection to Discord Gateway...";
            CustomProxyStatus.Foreground = new System.Windows.Media.SolidColorBrush(Hex("#B5BAC1"));
            CustomProxyStatus.Visibility = Visibility.Visible;

            var cts = new CancellationTokenSource();
            var prev = Interlocked.Exchange(ref _customProxyTestCts, cts);
            prev?.Cancel();
            prev?.Dispose();

            try
            {
                var (ok, message) = await CustomProxyService.TestAsync(_coreDir, raw, cts.Token);
                CustomProxyStatus.Text = message;
                CustomProxyStatus.Foreground = new System.Windows.Media.SolidColorBrush(Hex(ok ? "#4ADE80" : "#EF4444"));
            }
            finally
            {
                _customProxyTesting = false;
                CustomProxyTestBtn.IsEnabled = true;
                CustomProxySaveBtn.IsEnabled = true;
                CustomProxyTestBtn.Content = "Test";
                if (ReferenceEquals(_customProxyTestCts, cts))
                {
                    _customProxyTestCts = null;
                    cts.Dispose();
                }
            }
        }

        private void CustomProxySaveBtn_Click(object sender, RoutedEventArgs e)
        {
            _customProxyUri = CustomProxyUriBox.Text.Trim();
            _customProxyEnabled = CustomProxyEnabledCheck.IsChecked == true && !string.IsNullOrEmpty(_customProxyUri);
            SaveCustomProxySettings();
            if (!_isConnected && Volatile.Read(ref _isProcessing) == 0)
            {
                var option = _regions[_selectedRegionIndex];
                SetText(StatusSubLabel, IsCustomProxyConfigured() ? "Ready for Custom Proxy" : $"Ready for {option.ShortName}");
            }
            HideCustomProxy();
        }

        private void PrivacyMenuItem_Click(object sender, RoutedEventArgs e)
        {
            ClosePanel();
            ShowPrivacy();
        }

        private void PrivacyCloseBtn_Click(object sender, RoutedEventArgs e) => HidePrivacy();

        private void PrivacyModal_BackgroundMouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.OriginalSource == PrivacyModal) HidePrivacy();
        }

        private void ExternalLink_RequestNavigate(object sender, RequestNavigateEventArgs e)
        {
            try
            {
                Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true });
            }
            catch (Win32Exception) { }
            e.Handled = true;
        }

        private void OverlayLayer_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.OriginalSource != OverlayLayer) return;

            ClosePanel();
            e.Handled = true;
        }

        private async void ConnectBtn_Click(object sender, RoutedEventArgs e)
        {
            if (Interlocked.Exchange(ref _isProcessing, 1) == 1) return;

            try
            {
                if (_isConnected) await StopTunnelAsync();
                else await StartTunnelAsync();
            }
            finally
            {
                Interlocked.Exchange(ref _isProcessing, 0);
            }
        }

        private async void CancelBtn_Click(object sender, RoutedEventArgs e)
        {
            CancelBtn.IsEnabled = false;
            if (_isConnected)
            {
                await StopTunnelAsync();
                return;
            }

            ConnectBtn.Content = "Cancelling...";
            SetText(StatusSubLabel, "Cancelling connection");
            CancelConnection();
        }

        private void CancelConnection()
        {
            var cts = Volatile.Read(ref _connectCts);
            if (cts == null) return;

            try { cts.Cancel(); }
            catch (ObjectDisposedException) { }
        }

        private static bool IsProcessElevated()
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or InvalidOperationException)
            {
                return false;
            }
        }

        private async Task StartTunnelAsync()
        {
            var newCts = new CancellationTokenSource();
            var previousCts = Interlocked.Exchange(ref _connectCts, newCts);
            if (previousCts != null)
            {
                try { previousCts.Cancel(); }
                catch (ObjectDisposedException) { }
                previousCts.Dispose();
            }

            var token = newCts.Token;
            var selected = _regions[_selectedRegionIndex];
            bool isElevated = IsProcessElevated();
            bool isCellular = SystemUtilities.IsCellularOrTetheredNetwork();
            string networkLabel = isCellular ? "Cellular/Tethered" : "Broadband/Wi-Fi";
            _currentNetworkKey = RouteMemoryService.ComputeCurrentNetworkKey(isCellular);
            bool customMode = IsCustomProxyConfigured();
            _lastSystemDnsSummary = "pending";
            _diagnostics.BeginSession(AppVersion, selected.Code, isElevated, networkLabel, customMode ? "enabled" : "off");
            var rememberedInfo = _routeMemory.GetRemembered(_currentNetworkKey);
            _diagnostics.SetRouteMemoryStatus(rememberedInfo is { } ri ? $"{ri.RegionCode}/{ri.StrategyLabel}" : "none");

            try
            {
                BeginConnectingUi();

                if (!File.Exists(_enginePath) || !File.Exists(_proxyPath)) InitializeCoreEngine();

                string bridgeStatus = "pending";
                await Task.Run(() =>
                {
                    StopProcessesAndDriverSync();
                    _socksRelay.Stop();
                    _dnsService.ClearCache();
                    SystemUtilities.CleanupLegacyArtifacts();
                    bridgeStatus = SystemUtilities.DeployDiscordBridge(_coreDir);
                    Thread.Sleep(200);
                    SystemUtilities.FlushDnsCache();
                }, token);
                _diagnostics.SetBridgeStatus(bridgeStatus);

                if (customMode)
                {
                    if (!ProxyUriParser.TryParse(_customProxyUri, out var parsed, out string parseError) || parsed == null)
                    {
                        _diagnostics.BeginSession(AppVersion, selected.Code, isElevated, networkLabel, "invalid");
                        throw new InvalidOperationException(parseError);
                    }

                    _diagnostics.BeginSession(AppVersion, selected.Code, isElevated, networkLabel, parsed.ProtocolLabel);
                    SetText(StatusSubLabel, $"Connecting via {parsed.ProtocolLabel}");
                    SetPill(true, $"Custom Proxy ({parsed.ProtocolLabel})");
                    await EnsureRelayListeningAsync("CUSTOM", token);

                    var sw = Stopwatch.StartNew();
                    bool upReady = true;
                    string customError = string.Empty;

                    if (parsed.Kind == ProxyTransportKind.Xray)
                    {
                        int xrayPort = SocksRelayService.ReserveFreeLoopbackPort();
                        var (ok, err) = await _customProxy.StartAsync(_coreDir, parsed, xrayPort, token);
                        if (!ok)
                        {
                            upReady = false;
                            customError = err;
                        }
                        else
                        {
                            _socksRelay.ConfigureUpstream(SocksRelayService.UpstreamMode.CustomSocks5, "127.0.0.1", xrayPort);
                        }
                    }
                    else if (parsed.Kind == ProxyTransportKind.Socks5)
                    {
                        _socksRelay.ConfigureUpstream(SocksRelayService.UpstreamMode.CustomSocks5, parsed.Host, parsed.Port, parsed.Username, parsed.Password);
                    }
                    else
                    {
                        _socksRelay.ConfigureUpstream(SocksRelayService.UpstreamMode.CustomHttp, parsed.Host, parsed.Port, parsed.Username, parsed.Password);
                    }

                    if (!upReady)
                    {
                        sw.Stop();
                        _diagnostics.RecordStep("CUSTOM", parsed.ProtocolLabel, false, false, false, sw.ElapsedMilliseconds, false, customError, "down");
                        await Task.Run(() => StopAllEnginesSync());
                        SetUiFailedState(customError);
                        return;
                    }

                    ConnectBtn.Content = "Verifying...";
                    var customResult = await _verifier.VerifyAsync(2, token);
                    sw.Stop();
                    _diagnostics.RecordStep("CUSTOM", parsed.ProtocolLabel, false, false, true, sw.ElapsedMilliseconds, customResult.Success, customResult.Detail, "custom");
                    _diagnostics.SetRelayStats(_socksRelay.TotalConnections, _dnsService.DohResolutionCount, _dnsService.EdgeFallbackCount);

                    if (customResult.Success)
                    {
                        _activeRegionCode = "CUSTOM";
                        _activeStrategyLabel = parsed.ProtocolLabel;
                        _activeProfileName = $"Custom Proxy ({parsed.ProtocolLabel})";
                        _diagnostics.SetBridgeStatus(SystemUtilities.DeployDiscordBridge(_coreDir));
                        SystemUtilities.EnableBrowserProxy();
                        SetUiState(true, customResult.LatencyMs, _activeProfileName);
                        StartBackgroundPing();
                        if (_pendingUpdate == null) _ = CheckForUpdatesAsync();
                    }
                    else
                    {
                        await Task.Run(() => StopAllEnginesSync());
                        SetUiFailedState(customResult.Detail);
                    }
                    return;
                }

                var (systemDnsClean, dnsSummary) = await _dnsService.ProbeSystemDnsAsync("discord.com", token);
                var (mediaDnsClean, mediaDnsSummary) = await _dnsService.ProbeSystemDnsAsync("latency.discord.media", token);
                bool dnsAllClean = systemDnsClean && mediaDnsClean;
                _lastSystemDnsSummary = systemDnsClean ? (mediaDnsClean ? dnsSummary : $"media: {mediaDnsSummary}") : dnsSummary;
                _diagnostics.SetDnsProbe(_lastSystemDnsSummary, _dnsService.LastDohSummary);

                if (!dnsAllClean)
                {
                    SetText(StatusSubLabel, "Finding clean DNS route");
                    _dnsRedirectEndpoint = await _dnsService.ProbeWorkingDnsRedirectAsync("discord.com", token);
                    _diagnostics.SetDnsRedirect(_dnsRedirectEndpoint != null ? $"{_dnsRedirectEndpoint.Address}:{_dnsRedirectEndpoint.Port}" : "none");
                }
                else
                {
                    _dnsRedirectEndpoint = null;
                    _diagnostics.SetDnsRedirect("off (system dns clean)");
                }

                await EnsureRelayListeningAsync(selected.Code, token);

                bool isAuto = selected.Code == RegionCatalog.AutoCode;
                var steps = await BuildStrategyQueueAsync(selected, isCellular, token);
                bool multiStep = steps.Count > 1;
                string failure = "Discord Gateway unreachable.";
                long latency = 0;
                int connectedBackendPort = 0;
                bool connected = false;
                bool connectedEngineEnabled = false;
                bool connectedTimedFragment = false;

                for (int i = 0; i < steps.Count && !connected; i++)
                {
                    token.ThrowIfCancellationRequested();

                    var (region, strategy) = steps[i];
                    SetText(StatusSubLabel, multiStep
                        ? $"Testing ({i + 1}/{steps.Count}): {region.ShortName} ({strategy.Label})"
                        : $"Applying {region.ShortName}");
                    SetPill(true, region.Description);

                    var stepWatch = Stopwatch.StartNew();
                    int backendPort = SocksRelayService.ReserveFreeLoopbackPort();

                    LaunchEngines(strategy, backendPort);
                    bool usesTimedFragment = strategy.FragmentMode != TlsFragmentMode.None;
                    await Task.Delay(usesTimedFragment ? (multiStep ? 250 : 350) : (multiStep ? 650 : 850), token);

                    bool proxyAlive = usesTimedFragment ? _socksRelay.IsListening : IsEngineAlive(_proxyProcess);
                    bool engineEnabled = !string.IsNullOrWhiteSpace(strategy.EngineArguments);
                    if (_tunnelLayerBlocked)
                    {
                        StopProcess(ref _tunnelProcess);
                    }
                    bool engineAlive = engineEnabled && !_tunnelLayerBlocked && IsEngineAlive(_tunnelProcess);
                    string engineState = _tunnelLayerBlocked ? "blocked" : (engineAlive ? "alive" : "down");

                    if (!proxyAlive)
                    {
                        stepWatch.Stop();
                        failure = "Proxy process exited";
                        _diagnostics.RecordStep(region.Code, strategy.Label, engineEnabled, engineAlive, proxyAlive, stepWatch.ElapsedMilliseconds, false, failure, engineState);
                        _diagnostics.SetDnsProbe(_lastSystemDnsSummary, _dnsService.LastDohSummary);
                        _diagnostics.SetRelayStats(_socksRelay.TotalConnections, _dnsService.DohResolutionCount, _dnsService.EdgeFallbackCount);
                        await Task.Run(StopProcessesAndDriverSync);
                        continue;
                    }

                    ConnectBtn.Content = "Verifying...";
                    var result = await _verifier.VerifyAsync(
                        multiStep ? 1 : 3,
                        token,
                        verifyDirectEngine: engineAlive,
                        backendSocksPort: backendPort);
                    stepWatch.Stop();

                    if (_tunnelLayerBlocked && IsEngineAlive(_tunnelProcess))
                    {
                        StopProcess(ref _tunnelProcess);
                        engineAlive = false;
                        engineState = "blocked";
                    }

                    _diagnostics.RecordStep(region.Code, strategy.Label, engineEnabled, engineAlive, proxyAlive, stepWatch.ElapsedMilliseconds, result.Success, result.Detail, engineState);
                    _diagnostics.SetDnsProbe(_lastSystemDnsSummary, _dnsService.LastDohSummary);
                    _diagnostics.SetRelayStats(_socksRelay.TotalConnections, _dnsService.DohResolutionCount, _dnsService.EdgeFallbackCount, _socksRelay.FailedConnections);

                    if (result.Success)
                    {
                        connected = true;
                        latency = result.LatencyMs;
                        connectedBackendPort = backendPort;
                        connectedEngineEnabled = engineEnabled;
                        connectedTimedFragment = usesTimedFragment;
                        _activeRegionCode = region.Code;
                        _activeStrategyLabel = strategy.Label;
                        _activeProfileName = isAuto ? $"Auto ({region.ShortName})" : $"{region.ShortName} \u2022 {strategy.Label}";
                    }
                    else
                    {
                        failure = result.Detail;
                        _routeMemory.RecordFailure(_currentNetworkKey, region.Code, strategy.Label);
                        await Task.Run(() =>
                        {
                            StopProcessesAndDriverSync();
                            Thread.Sleep(200);
                            SystemUtilities.FlushDnsCache();
                        });
                    }
                }

                token.ThrowIfCancellationRequested();

                Process? watched = IsEngineAlive(_proxyProcess) ? _proxyProcess : null;
                if (connected && (watched != null || connectedTimedFragment))
                {
                    if (watched != null)
                    {
                        AttachEngineExitWatcher(watched);
                    }
                    bool engineAliveNow = IsEngineAlive(_tunnelProcess);
                    if (engineAliveNow)
                    {
                        AttachTunnelDriverExitWatcher(_tunnelProcess!);
                    }
                    bool dnsGateStarted = _dnsGate.Start(_coreDir, connectedTimedFragment ? 0 : connectedBackendPort);
                    if (dnsGateStarted)
                    {
                        _ = Task.Run(SystemUtilities.FlushDnsCache);
                    }
                    _diagnostics.SetDnsGate(dnsGateStarted || _dnsGate.IsActive, _dnsGate.InterceptedQueries, _dnsGate.AnsweredQueries, _dnsGate.LastErrorCode);
                    bool udpDesyncStarted = _udpDesync.Start(_coreDir, dtlsOnly: false, regionCode: _activeRegionCode);
                    _diagnostics.SetUdpDesync(
                        udpDesyncStarted || _udpDesync.IsActive,
                        _udpDesync.DesyncedPackets,
                        _udpDesync.LastErrorCode,
                        _udpDesync.DiscoveryPackets,
                        _udpDesync.StunPackets,
                        _udpDesync.DtlsPackets,
                        _udpDesync.Ipv6Packets,
                        _udpDesync.DtlsOnlyMode,
                        _udpDesync.QuicDroppedPackets);
                    _routeMemory.RecordSuccess(_currentNetworkKey, _activeRegionCode, _activeStrategyLabel);
                    _diagnostics.SetRouteMemoryStatus($"{_activeRegionCode}/{_activeStrategyLabel}");
                    _ = _dnsService.PrewarmAsync(connectedTimedFragment ? 0 : connectedBackendPort, CancellationToken.None);
                    _diagnostics.SetBridgeStatus(SystemUtilities.DeployDiscordBridge(_coreDir));
                    SystemUtilities.EnableBrowserProxy();
                    _telegramProxy.StartBackgroundProbe(1080);
                    SetUiState(true, latency, _activeProfileName);
                    if (connectedEngineEnabled && !IsEngineAlive(_tunnelProcess))
                    {
                        SetPill(true, $"{_activeProfileName}  \u2022  Proxy mode (driver busy)");
                    }
                    StartBackgroundPing();
                    if (_pendingUpdate == null) _ = CheckForUpdatesAsync();
                }
                else
                {
                    await Task.Run(() =>
                    {
                        StopAllEnginesSync();
                        Thread.Sleep(200);
                    });
                    SetUiFailedState(failure);
                }
            }
            catch (OperationCanceledException)
            {
                _diagnostics.SetDnsProbe(_lastSystemDnsSummary, _dnsService.LastDohSummary);
                _diagnostics.SetRelayStats(_socksRelay.TotalConnections, _dnsService.DohResolutionCount, _dnsService.EdgeFallbackCount);
                await StopTunnelAsync("Connection cancelled");
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or IOException or SocketException)
            {
                _diagnostics.RecordStep(selected.Code, "init", false, false, false, 0, false, ex.Message);
                _diagnostics.SetDnsProbe(_lastSystemDnsSummary, _dnsService.LastDohSummary);
                _diagnostics.SetRelayStats(_socksRelay.TotalConnections, _dnsService.DohResolutionCount, _dnsService.EdgeFallbackCount);
                await Task.Run(() =>
                {
                    StopAllEnginesSync();
                    Thread.Sleep(200);
                });
                SetUiFailedState($"Connection error: {ex.Message}");
            }
            finally
            {
                Interlocked.CompareExchange(ref _connectCts, null, newCts);
                newCts.Dispose();
                CancelBtn.IsEnabled = true;
                ShowCancel(false);
                ConnectBtn.IsEnabled = true;
            }
        }

        private async Task EnsureRelayListeningAsync(string regionCode, CancellationToken token)
        {
            try
            {
                _socksRelay.Start();
            }
            catch (InvalidOperationException)
            {
            }

            if (_socksRelay.IsListening) return;

            await Task.Delay(150, token);
            try
            {
                _socksRelay.Start();
            }
            catch (InvalidOperationException ex)
            {
                _diagnostics.RecordStep(regionCode, "relay", false, false, false, 0, false, ex.Message);
                throw;
            }

            if (!_socksRelay.IsListening)
            {
                const string message = "Local SOCKS5 relay failed to listen on port 1080.";
                _diagnostics.RecordStep(regionCode, "relay", false, false, false, 0, false, message);
                throw new InvalidOperationException(message);
            }
        }

        private async Task<List<(RegionOption Region, BypassStrategy Strategy)>> BuildStrategyQueueAsync(RegionOption selected, bool preferCellular, CancellationToken token)
        {
            var queue = new List<(RegionOption Region, BypassStrategy Strategy)>();
            IReadOnlyList<RegionOption> regions;

            if (selected.Code == RegionCatalog.AutoCode)
            {
                SetText(StatusSubLabel, "Detecting your network");
                regions = await RegionCatalog.BuildAutoQueueAsync(token);
            }
            else
            {
                regions = new[] { selected };
            }

            foreach (var region in regions)
            {
                foreach (var strategy in RegionCatalog.GetOrderedStrategies(region, preferCellular))
                {
                    queue.Add((region, strategy));
                }
            }

            var remembered = _routeMemory.GetRemembered(_currentNetworkKey);
            if (remembered is { } hit)
            {
                int idx = queue.FindIndex(item =>
                    string.Equals(item.Region.Code, hit.RegionCode, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(item.Strategy.Label, hit.StrategyLabel, StringComparison.Ordinal));
                if (idx > 0)
                {
                    var promoted = queue[idx];
                    queue.RemoveAt(idx);
                    queue.Insert(0, promoted);
                }
            }

            return queue;
        }

        private void LaunchEngines(BypassStrategy strategy, int backendPort)
        {
            _proxyProcess = null;
            _tunnelProcess = null;
            _tunnelLayerBlocked = false;

            if (strategy.FragmentMode != TlsFragmentMode.None)
            {
                _socksRelay.ConfigureTimedFragment(strategy.FragmentMode);
            }
            else
            {
                _socksRelay.BackendPort = backendPort;
                if (File.Exists(_proxyPath))
                {
                    string proxyArgs = $"-i 127.0.0.1 -p {backendPort} {strategy.ProxyArguments}";
                    _proxyProcess = Process.Start(CreateHiddenStartInfo(_proxyPath, proxyArgs));
                }
            }

            if (!string.IsNullOrWhiteSpace(strategy.EngineArguments) && File.Exists(_enginePath))
            {
                string engineArgs = strategy.EngineArguments;

                try
                {
                    var tunnel = Process.Start(CreateHiddenStartInfo(_enginePath, engineArgs, redirectOutput: true));
                    if (tunnel != null)
                    {
                        tunnel.OutputDataReceived += OnTunnelOutputReceived;
                        tunnel.ErrorDataReceived += OnTunnelOutputReceived;
                        tunnel.BeginOutputReadLine();
                        tunnel.BeginErrorReadLine();
                    }
                    _tunnelProcess = tunnel;
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception) { }
            }
        }

        private void OnTunnelOutputReceived(object sender, DataReceivedEventArgs e)
        {
            if (string.IsNullOrEmpty(e.Data)) return;

            DiagnosticTracker.AppendEngineLine(e.Data);

            if (e.Data.Contains("Error opening filter", StringComparison.OrdinalIgnoreCase)
                || e.Data.Contains("FWP_E_IN_USE", StringComparison.OrdinalIgnoreCase)
                || e.Data.Contains("Access is denied", StringComparison.OrdinalIgnoreCase))
            {
                _tunnelLayerBlocked = true;
            }
        }

        private ProcessStartInfo CreateHiddenStartInfo(string fileName, string arguments, bool redirectOutput = false) => new()
        {
            FileName = fileName,
            Arguments = arguments,
            WorkingDirectory = _coreDir,
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = redirectOutput,
            RedirectStandardError = redirectOutput,
            WindowStyle = ProcessWindowStyle.Hidden
        };

        private static bool IsEngineAlive(Process? process)
        {
            try { return process != null && !process.HasExited; }
            catch (InvalidOperationException) { return false; }
        }

        private void AttachEngineExitWatcher(Process process)
        {
            try
            {
                process.EnableRaisingEvents = true;
                process.Exited += (sender, _) => Dispatcher.BeginInvoke(async () =>
                {
                    if (_isConnected && ReferenceEquals(Volatile.Read(ref _proxyProcess), sender))
                    {
                        await StopTunnelAsync();
                        SetUiFailedState("Tunnel engine terminated unexpectedly.");
                    }
                });
            }
            catch (InvalidOperationException) { }
        }

        private void AttachTunnelDriverExitWatcher(Process process)
        {
            try
            {
                process.EnableRaisingEvents = true;
                process.Exited += (sender, _) => Dispatcher.BeginInvoke(() =>
                {
                    if (_isConnected && ReferenceEquals(Volatile.Read(ref _tunnelProcess), sender))
                    {
                        var exited = Interlocked.CompareExchange(ref _tunnelProcess, null, process);
                        exited?.Dispose();
                        _diagnostics.RecordStep(
                            _activeRegionCode,
                            _activeStrategyLabel,
                            true,
                            false,
                            IsEngineAlive(_proxyProcess),
                            0,
                            true,
                            "Kernel driver stopped; proxy active",
                            _tunnelLayerBlocked ? "blocked" : "down");
                        _udpDesync.SetDtlsOnly(false);
                        SetPill(true, $"{_activeProfileName}  \u2022  Proxy mode (driver busy)");
                    }
                });
            }
            catch (InvalidOperationException) { }
        }

        private void StartBackgroundPing()
        {
            var cts = new CancellationTokenSource();
            var previous = Interlocked.Exchange(ref _pingCts, cts);
            if (previous != null)
            {
                try { previous.Cancel(); }
                catch (ObjectDisposedException) { }
            }

            var token = cts.Token;

            Task.Run(async () =>
            {
                int consecutiveFailures = 0;
                try
                {
                    while (!token.IsCancellationRequested)
                    {
                        await Task.Delay(15000, token).ConfigureAwait(false);
                        if (!_isConnected) continue;

                        _diagnostics.SetBridgeStatus(SystemUtilities.DeployDiscordBridge(_coreDir));
                        long latency = await _verifier.PingAsync(token).ConfigureAwait(false);
                        _diagnostics.SetDnsGate(_dnsGate.IsActive, _dnsGate.InterceptedQueries, _dnsGate.AnsweredQueries, _dnsGate.LastErrorCode);
                        _diagnostics.SetRelayStats(_socksRelay.TotalConnections, _dnsService.DohResolutionCount, _dnsService.EdgeFallbackCount, _socksRelay.FailedConnections);
                        _diagnostics.SetUdpDesync(
                            _udpDesync.IsActive,
                            _udpDesync.DesyncedPackets,
                            _udpDesync.LastErrorCode,
                            _udpDesync.DiscoveryPackets,
                            _udpDesync.StunPackets,
                            _udpDesync.DtlsPackets,
                            _udpDesync.Ipv6Packets,
                            _udpDesync.DtlsOnlyMode,
                            _udpDesync.QuicDroppedPackets);

                        if (latency <= 0)
                        {
                            consecutiveFailures++;
                            if (consecutiveFailures >= 2
                                && _activeRegionCode != "CUSTOM"
                                && (DateTime.UtcNow - _lastAutoRecoverUtc).TotalSeconds >= 60)
                            {
                                consecutiveFailures = 0;
                                _lastAutoRecoverUtc = DateTime.UtcNow;
                                _routeMemory.RecordFailure(_currentNetworkKey, _activeRegionCode, _activeStrategyLabel);
                                DiagnosticTracker.RecordEvent("RECOVER", $"stall detected on {_activeRegionCode}/{_activeStrategyLabel}");
                                _dnsService.ClearCache();
                                SystemUtilities.FlushDnsCache();
                                _ = Dispatcher.BeginInvoke(async () =>
                                {
                                    if (!_isConnected || Interlocked.Exchange(ref _isProcessing, 1) == 1) return;
                                    try
                                    {
                                        await StartTunnelAsync();
                                    }
                                    finally
                                    {
                                        Interlocked.Exchange(ref _isProcessing, 0);
                                    }
                                });
                                break;
                            }
                            continue;
                        }

                        consecutiveFailures = 0;
                        _ = Dispatcher.BeginInvoke(() =>
                        {
                            if (!_isConnected) return;
                            SetText(PingBadgeText, $"{latency} ms", animate: false);
                            SetText(StatusSubLabel, $"Gateway verified  \u2022  {latency} ms latency", animate: false);
                        });
                    }
                }
                catch (OperationCanceledException) { }
                catch (ObjectDisposedException) { }
                finally
                {
                    Interlocked.CompareExchange(ref _pingCts, null, cts);
                    cts.Dispose();
                }
            }, CancellationToken.None);
        }

        private void StopBackgroundPing()
        {
            var cts = Volatile.Read(ref _pingCts);
            if (cts == null) return;

            try { cts.Cancel(); }
            catch (ObjectDisposedException) { }
        }

        private async Task StopTunnelAsync(string subStatus = "Discord traffic is direct")
        {
            _isConnected = false;
            CancelConnection();
            StopBackgroundPing();
            SetUiState(false, subStatus: subStatus);

            await Task.Run(() =>
            {
                StopAllEnginesSync();
                Thread.Sleep(200);
            });
        }

        private void StopAllEnginesSync()
        {
            _telegramProxy.Stop();
            _socksRelay.Stop();
            StopProcessesAndDriverSync();
            SystemUtilities.CleanupDiscordBridge();
            SystemUtilities.DisableBrowserProxy();
        }

        private void StopProcessesAndDriverSync()
        {
            _customProxy.Stop();
            _dnsGate.Stop();
            _udpDesync.Stop();
            StopProcess(ref _proxyProcess);
            StopProcess(ref _tunnelProcess);

            SystemUtilities.TerminateProcessByName("ciadpi");
            SystemUtilities.TerminateProcessByName("xray");
            SystemUtilities.TerminateProcessByName("winws");
            SystemUtilities.TerminateProcessByName("DiscordShieldEngine");
            SystemUtilities.StopDriverService();
        }

        private static void StopProcess(ref Process? process)
        {
            var target = Interlocked.Exchange(ref process, null);
            if (target == null) return;

            try
            {
                target.EnableRaisingEvents = false;
                if (!target.HasExited)
                {
                    target.Kill();
                    target.WaitForExit(300);
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception) { }
            finally
            {
                target.Dispose();
            }
        }
    }
}
