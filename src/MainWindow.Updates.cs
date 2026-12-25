using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;
using DiscordTunnel.Services;

namespace DiscordTunnel
{
    public partial class MainWindow
    {
        private const string RepositoryUrl = "https://github.com/arshiatxd/discordshield";

        private UpdateService? _updateService;
        private UpdateInfo? _pendingUpdate;
        private CancellationTokenSource? _updateCts;
        private CancellationTokenSource? _downloadCts;
        private volatile bool _updateDownloading;
        private bool _updatePrompted;
        private bool _updateCheckInFlight;
        private bool _installerLaunched;
        private int _updateModalVersion;
        private System.Windows.Forms.ToolStripMenuItem? _trayUpdateItem;

        private async Task CheckForUpdatesAsync(bool showPrompt = true)
        {
            if (_updateCheckInFlight || _pendingUpdate != null || _shutdownComplete) return;
            _updateCheckInFlight = true;

            _updateService ??= new UpdateService(AppVersion);
            _updateCts ??= new CancellationTokenSource();
            var token = _updateCts.Token;

            _ = Task.Run(() => UpdateService.CleanupStaleDownloads(TimeSpan.FromSeconds(60)));

            try
            {
                var sw = Stopwatch.StartNew();
                var info = await _updateService.CheckAsync(token);
                sw.Stop();
                if (info == null || _shutdownComplete)
                {
                    DiagnosticTracker.SetUpdateStatus($"up-to-date or unreachable ({sw.ElapsedMilliseconds}ms)");
                    return;
                }

                DiagnosticTracker.SetUpdateStatus($"available v{info.Version.ToString(3)} ({sw.ElapsedMilliseconds}ms)");
                _pendingUpdate = info;
                string version = info.Version.ToString(3);
                UpdateMenuItemText.Text = $"Update & Restart (v{version})";
                UpdateMenuItem.Visibility = Visibility.Visible;
                MenuUpdateDot.Visibility = Visibility.Visible;
                EnsureTrayUpdateMenuItem(version);

                if (!showPrompt || _updatePrompted) return;
                if (!IsLoaded)
                {
                    await Task.Delay(350, token);
                }
                if (_shutdownComplete || _updatePrompted) return;

                _updatePrompted = true;
                ShowUpdate(info);
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            finally
            {
                _updateCheckInFlight = false;
            }
        }

        private void EnsureTrayUpdateMenuItem(string version)
        {
            if (_trayIcon?.ContextMenuStrip == null) return;
            string label = $"Update & Restart (v{version})";
            if (_trayUpdateItem != null)
            {
                _trayUpdateItem.Text = label;
                _trayUpdateItem.Visible = true;
                return;
            }

            _trayUpdateItem = new System.Windows.Forms.ToolStripMenuItem(label, null, (_, _) =>
                Dispatcher.Invoke(() =>
                {
                    RestoreWindow();
                    TriggerUpdateAndRestart();
                }));
            _trayIcon.ContextMenuStrip.Items.Insert(0, _trayUpdateItem);
        }

        private void UpdateMenuItem_Click(object sender, RoutedEventArgs e)
        {
            ClosePanel();
            TriggerUpdateAndRestart();
        }

        private void TriggerUpdateAndRestart()
        {
            if (_pendingUpdate == null) return;
            ShowUpdate(_pendingUpdate);
            if (!_updateDownloading)
            {
                _ = BeginUpdateDownloadAsync();
            }
        }

        private void ShowUpdate(UpdateInfo info)
        {
            string version = info.Version.ToString(3);
            UpdateTitle.Text = $"Discord Shield v{version}";
            UpdateBody.Text = $"You are on v{AppVersion}. The installer downloads in the background, then Discord Shield closes, updates in place and reopens. Your connection will drop for a moment.";
            UpdateNotes.Text = info.Notes;
            UpdateNotes.Visibility = string.IsNullOrEmpty(info.Notes) ? Visibility.Collapsed : Visibility.Visible;
            ResetUpdateControls("Update", null);

            _updateModalVersion++;
            UpdateModal.Visibility = Visibility.Visible;
            UpdateModal.BeginAnimation(OpacityProperty, new DoubleAnimation(1, TimeSpan.FromMilliseconds(180)) { EasingFunction = EaseOut });
            UpdateScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1, TimeSpan.FromMilliseconds(300)) { EasingFunction = EaseOutStrong });
            UpdateScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1, TimeSpan.FromMilliseconds(300)) { EasingFunction = EaseOutStrong });

            if (!IsVisible)
            {
                _trayIcon?.ShowBalloonTip(2500, "Discord Shield", $"Version {version} is available. Open Discord Shield to update.", System.Windows.Forms.ToolTipIcon.Info);
            }
        }

        private void HideUpdate()
        {
            int version = ++_updateModalVersion;

            var fade = new DoubleAnimation(0, TimeSpan.FromMilliseconds(140)) { EasingFunction = EaseOut };
            fade.Completed += (_, _) =>
            {
                if (version == _updateModalVersion) UpdateModal.Visibility = Visibility.Collapsed;
            };

            UpdateModal.BeginAnimation(OpacityProperty, fade);
            UpdateScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(0.97, TimeSpan.FromMilliseconds(140)) { EasingFunction = EaseOut });
            UpdateScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(0.97, TimeSpan.FromMilliseconds(140)) { EasingFunction = EaseOut });
        }

        private void ResetUpdateControls(string primaryLabel, string? status)
        {
            UpdateNowBtn.IsEnabled = true;
            UpdateNowBtn.Content = primaryLabel;
            UpdateLaterBtn.IsEnabled = true;
            UpdateLaterBtn.Content = "Later";
            UpdateProgressHost.Visibility = Visibility.Collapsed;
            UpdateProgressFill.Width = 0;
            UpdateStatus.Text = status ?? string.Empty;
            UpdateStatus.Visibility = string.IsNullOrEmpty(status) ? Visibility.Collapsed : Visibility.Visible;
        }

        private void UpdateNowBtn_Click(object sender, RoutedEventArgs e) => _ = BeginUpdateDownloadAsync();

        private async Task BeginUpdateDownloadAsync()
        {
            if (_updateDownloading || _pendingUpdate == null || _updateService == null || _updateCts == null) return;

            _updateDownloading = true;
            UpdateNowBtn.IsEnabled = false;
            UpdateNowBtn.Content = "Downloading...";
            UpdateLaterBtn.Content = "Cancel";
            UpdateProgressFill.Width = 0;
            UpdateProgressHost.Visibility = Visibility.Visible;
            UpdateStatus.Visibility = Visibility.Visible;
            UpdateStatus.Text = "Downloading installer...";

            var progress = new Progress<double>(fraction =>
            {
                UpdateProgressFill.Width = Math.Max(0, UpdateProgressHost.ActualWidth * fraction);
                UpdateStatus.Text = $"Downloading installer... {fraction:P0}";
            });

            string? installerPath = null;
            var downloadCts = CancellationTokenSource.CreateLinkedTokenSource(_updateCts.Token);
            _downloadCts = downloadCts;

            try
            {
                installerPath = await _updateService.DownloadAsync(_pendingUpdate, progress, downloadCts.Token);
            }
            catch (OperationCanceledException)
            {
                if (!_shutdownComplete) ResetUpdateControls("Update", "Download cancelled.");
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException or ObjectDisposedException)
            {
                if (!_shutdownComplete) ResetUpdateControls("Retry", $"Download failed: {ex.Message}");
            }
            finally
            {
                _updateDownloading = false;
                if (ReferenceEquals(_downloadCts, downloadCts)) _downloadCts = null;
                downloadCts.Dispose();
            }

            if (installerPath != null && !_shutdownComplete) LaunchInstaller(installerPath);
        }

        private void UpdateLaterBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_updateDownloading)
            {
                try { _downloadCts?.Cancel(); }
                catch (ObjectDisposedException) { }
                return;
            }

            HideUpdate();
        }

        private void LaunchInstaller(string installerPath)
        {
            UpdateNowBtn.IsEnabled = false;
            UpdateLaterBtn.IsEnabled = false;
            UpdateStatus.Visibility = Visibility.Visible;
            UpdateStatus.Text = "Starting installer...";

            try
            {
                var startInfo = new ProcessStartInfo(installerPath)
                {
                    UseShellExecute = true,
                    Arguments = "/SILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS",
                    WorkingDirectory = Path.GetDirectoryName(installerPath) ?? UpdateService.DownloadDirectory
                };

                if (Process.Start(startInfo) == null) throw new InvalidOperationException("Installer did not start.");
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or FileNotFoundException)
            {
                UpdateService.TryDeleteFile(installerPath);
                ResetUpdateControls("Retry", $"Could not start installer: {ex.Message}");
                return;
            }

            _installerLaunched = true;
            ForceExit();
        }

        private void CopyrightBtn_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                Process.Start(new ProcessStartInfo(RepositoryUrl) { UseShellExecute = true });
            }
            catch (Win32Exception) { }
        }

        private void DisposeUpdater()
        {
            try { _downloadCts?.Cancel(); }
            catch (ObjectDisposedException) { }

            try { _updateCts?.Cancel(); }
            catch (ObjectDisposedException) { }

            _updateCts?.Dispose();
            _updateCts = null;
            _updateService?.Dispose();
            _updateService = null;

            if (!_installerLaunched) UpdateService.CleanupStaleDownloads(TimeSpan.Zero);
        }
    }
}
