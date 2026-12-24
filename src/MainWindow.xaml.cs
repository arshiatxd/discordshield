using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Navigation;
using DiscordTunnel.Models;
using DiscordTunnel.Services;
using Application = System.Windows.Application;
using Button = System.Windows.Controls.Button;
using Clipboard = System.Windows.Clipboard;
using KeyEventArgs = System.Windows.Input.KeyEventArgs;
using MessageBox = System.Windows.MessageBox;
using Point = System.Windows.Point;

namespace DiscordTunnel
{
    public partial class MainWindow : Window
    {
        private const string AppVersion = "1.0.4";
        private const string RegistryPath = @"Software\DiscordShield";
        private const string RegistryRegionValue = "Region";

        private readonly IReadOnlyList<RegionOption> _regions = RegionCatalog.All;
        private readonly CleanDnsService _dnsService = new();
        private readonly SocksRelayService _socksRelay;
        private readonly DiagnosticTracker _diagnostics = new();
        private readonly GatewayVerifier _verifier = new();
        private readonly UdpDesyncService _udpDesync = new();

        private bool _isConnected;
        private bool _shutdownComplete;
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
        private string _lastSystemDnsSummary = "pending";
        private IPEndPoint? _dnsRedirectEndpoint;
        private CancellationTokenSource? _pingCts;
        private CancellationTokenSource? _connectCts;

        public MainWindow()
        {
            _socksRelay = new SocksRelayService(_dnsService, 1080);

            InitializeComponent();
            InitializeVisuals();

            RegionList.ItemsSource = _regions;
            SelectRegion(LoadSelectedRegion(), persist: false);
            _diagnostics.BeginSession(AppVersion, _regions[_selectedRegionIndex].Code, IsProcessElevated());

            InitializeCoreEngine();
            SetupSystemTray();
            Task.Run(() =>
            {
                SystemUtilities.CleanupLegacyArtifacts();
                SystemUtilities.DisableBrowserProxy();
            });

            Closing += MainWindow_Closing;
            Loaded += (_, _) =>
            {
                PlayEntrance();
                _ = CheckForUpdatesAsync();
            };
        }

        private void Window_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            if (OverlayLayer.Visibility == Visibility.Visible || PrivacyModal.Visibility == Visibility.Visible || UpdateModal.Visibility == Visibility.Visible) return;

            try { DragMove(); } catch (InvalidOperationException) { }
        }

        private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key != Key.Escape) return;

            if (PrivacyModal.Visibility == Visibility.Visible)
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
                _enginePath = Path.Combine(_coreDir, "DiscordShieldEngine.exe");
                _proxyPath = Path.Combine(_coreDir, "ciadpi.exe");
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
                SetText(StatusSubLabel, $"Ready for {option.ShortName}", animate: persist);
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
            _diagnostics.SetRelayStats(_socksRelay.TotalConnections, _dnsService.DohResolutionCount, _dnsService.EdgeFallbackCount);
            _diagnostics.SetUdpDesync(
                _udpDesync.IsActive,
                _udpDesync.DesyncedPackets,
                _udpDesync.LastErrorCode,
                _udpDesync.DiscoveryPackets,
                _udpDesync.StunPackets,
                _udpDesync.DtlsPackets,
                _udpDesync.Ipv6Packets,
                _udpDesync.DnsRedirectedPackets);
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
            _lastSystemDnsSummary = "pending";
            _diagnostics.BeginSession(AppVersion, selected.Code, isElevated);

            try
            {
                BeginConnectingUi();

                if (!File.Exists(_enginePath) || !File.Exists(_proxyPath)) InitializeCoreEngine();

                await Task.Run(() =>
                {
                    StopProcessesAndDriverSync();
                    _socksRelay.Stop();
                    _dnsService.ClearCache();
                    SystemUtilities.CleanupLegacyArtifacts();
                    SystemUtilities.DeployDiscordBridge(_coreDir);
                    Thread.Sleep(200);
                    SystemUtilities.FlushDnsCache();
                }, token);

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
                var steps = await BuildStrategyQueueAsync(selected, token);
                bool multiStep = steps.Count > 1;
                string failure = "Discord Gateway unreachable.";
                long latency = 0;
                int connectedBackendPort = 0;
                bool connected = false;
                bool connectedEngineEnabled = false;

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
                    _socksRelay.BackendPort = backendPort;

                    LaunchEngines(strategy, backendPort);
                    await Task.Delay(multiStep ? 650 : 850, token);

                    bool proxyAlive = IsEngineAlive(_proxyProcess);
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
                    var result = await _verifier.VerifyAsync(multiStep ? 1 : 3, token);
                    stepWatch.Stop();

                    if (_tunnelLayerBlocked && IsEngineAlive(_tunnelProcess))
                    {
                        StopProcess(ref _tunnelProcess);
                        engineAlive = false;
                        engineState = "blocked";
                    }

                    _diagnostics.RecordStep(region.Code, strategy.Label, engineEnabled, engineAlive, proxyAlive, stepWatch.ElapsedMilliseconds, result.Success, result.Detail, engineState);
                    _diagnostics.SetDnsProbe(_lastSystemDnsSummary, _dnsService.LastDohSummary);
                    _diagnostics.SetRelayStats(_socksRelay.TotalConnections, _dnsService.DohResolutionCount, _dnsService.EdgeFallbackCount);

                    if (result.Success)
                    {
                        connected = true;
                        latency = result.LatencyMs;
                        connectedBackendPort = backendPort;
                        connectedEngineEnabled = engineEnabled;
                        _activeRegionCode = region.Code;
                        _activeStrategyLabel = strategy.Label;
                        _activeProfileName = isAuto ? $"Auto ({region.ShortName})" : $"{region.ShortName} \u2022 {strategy.Label}";
                    }
                    else
                    {
                        failure = result.Detail;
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
                if (connected && watched != null)
                {
                    AttachEngineExitWatcher(watched);
                    if (IsEngineAlive(_tunnelProcess))
                    {
                        AttachTunnelDriverExitWatcher(_tunnelProcess!);
                    }
                    bool engineHandlesDns = _dnsRedirectEndpoint != null && connectedEngineEnabled && IsEngineAlive(_tunnelProcess);
                    bool udpDesyncStarted = _udpDesync.Start(_coreDir, engineHandlesDns ? null : _dnsRedirectEndpoint);
                    if (_dnsRedirectEndpoint != null && !engineHandlesDns && _udpDesync.DnsRedirectActive)
                    {
                        _diagnostics.SetDnsRedirect($"{_dnsRedirectEndpoint.Address}:{_dnsRedirectEndpoint.Port} (voice-layer)");
                    }
                    _diagnostics.SetUdpDesync(
                        udpDesyncStarted || _udpDesync.IsActive,
                        _udpDesync.DesyncedPackets,
                        _udpDesync.LastErrorCode,
                        _udpDesync.DiscoveryPackets,
                        _udpDesync.StunPackets,
                        _udpDesync.DtlsPackets,
                        _udpDesync.Ipv6Packets,
                        _udpDesync.DnsRedirectedPackets);
                    _ = _dnsService.PrewarmAsync(connectedBackendPort, CancellationToken.None);
                    SystemUtilities.DeployDiscordBridge(_coreDir);
                    SystemUtilities.EnableBrowserProxy();
                    SetUiState(true, latency, _activeProfileName);
                    if (connectedEngineEnabled && !IsEngineAlive(_tunnelProcess))
                    {
                        SetPill(true, $"{_activeProfileName}  \u2022  Proxy mode (driver busy)");
                    }
                    StartBackgroundPing();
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

        private async Task<List<(RegionOption Region, BypassStrategy Strategy)>> BuildStrategyQueueAsync(RegionOption selected, CancellationToken token)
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
                foreach (var strategy in region.Strategies)
                {
                    queue.Add((region, strategy));
                }
            }

            return queue;
        }

        private void LaunchEngines(BypassStrategy strategy, int backendPort)
        {
            _proxyProcess = null;
            _tunnelProcess = null;
            _tunnelLayerBlocked = false;

            if (File.Exists(_proxyPath))
            {
                string proxyArgs = $"-i 127.0.0.1 -p {backendPort} {strategy.ProxyArguments}";
                _proxyProcess = Process.Start(CreateHiddenStartInfo(_proxyPath, proxyArgs));
            }

            if (!string.IsNullOrWhiteSpace(strategy.EngineArguments) && File.Exists(_enginePath))
            {
                string engineArgs = strategy.EngineArguments;
                if (_dnsRedirectEndpoint != null && !engineArgs.Contains("--dns-addr", StringComparison.OrdinalIgnoreCase))
                {
                    engineArgs = $"{engineArgs} --dns-addr {_dnsRedirectEndpoint.Address} --dns-port {_dnsRedirectEndpoint.Port}";
                }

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
                        if (_dnsRedirectEndpoint != null && _udpDesync.IsActive && !_udpDesync.DnsRedirectActive)
                        {
                            if (_udpDesync.EnableDnsRedirect(_dnsRedirectEndpoint))
                            {
                                _diagnostics.SetDnsRedirect($"{_dnsRedirectEndpoint.Address}:{_dnsRedirectEndpoint.Port} (voice-layer)");
                            }
                        }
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
                try
                {
                    while (!token.IsCancellationRequested)
                    {
                        await Task.Delay(15000, token).ConfigureAwait(false);
                        if (!_isConnected) continue;

                        SystemUtilities.DeployDiscordBridge(_coreDir);
                        long latency = await _verifier.PingAsync(token).ConfigureAwait(false);
                        _diagnostics.SetRelayStats(_socksRelay.TotalConnections, _dnsService.DohResolutionCount, _dnsService.EdgeFallbackCount);
                        _diagnostics.SetUdpDesync(
                            _udpDesync.IsActive,
                            _udpDesync.DesyncedPackets,
                            _udpDesync.LastErrorCode,
                            _udpDesync.DiscoveryPackets,
                            _udpDesync.StunPackets,
                            _udpDesync.DtlsPackets,
                            _udpDesync.Ipv6Packets,
                            _udpDesync.DnsRedirectedPackets);
                        if (latency <= 0) continue;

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
            _socksRelay.Stop();
            StopProcessesAndDriverSync();
            SystemUtilities.CleanupDiscordBridge();
            SystemUtilities.DisableBrowserProxy();
        }

        private void StopProcessesAndDriverSync()
        {
            _udpDesync.Stop();
            StopProcess(ref _proxyProcess);
            StopProcess(ref _tunnelProcess);

            SystemUtilities.TerminateProcessByName("ciadpi");
            SystemUtilities.TerminateProcessByName("DiscordShieldEngine");
            SystemUtilities.TerminateProcessByName("goodbyedpi");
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
