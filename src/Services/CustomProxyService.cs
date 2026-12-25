namespace DiscordTunnel.Services;

using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public sealed class CustomProxyService : IDisposable
{
    private readonly object _syncRoot = new();
    private Process? _process;
    private string? _configPath;
    private string _lastError = string.Empty;
    private bool _disposed;

    public string LastError => Volatile.Read(ref _lastError);

    public bool IsRunning
    {
        get
        {
            lock (_syncRoot)
            {
                try { return _process is { HasExited: false }; }
                catch { return false; }
            }
        }
    }

    public async Task<(bool Success, string Error)> StartAsync(string coreDir, ParsedCustomProxy parsed, int localSocksPort, CancellationToken token)
    {
        Stop();
        Volatile.Write(ref _lastError, string.Empty);

        string summary = BuildConfigSummary(parsed, localSocksPort);
        DiagnosticTracker.BeginXrayRun(summary);

        string xrayPath = Path.Combine(coreDir, "xray.exe");
        if (!File.Exists(xrayPath))
        {
            string msg = "xray.exe is missing from Core folder.";
            Volatile.Write(ref _lastError, msg);
            DiagnosticTracker.AppendXrayLine(msg);
            return (false, msg);
        }

        string configJson;
        try
        {
            configJson = ProxyUriParser.BuildXrayConfig(parsed, localSocksPort);
        }
        catch (Exception ex)
        {
            Volatile.Write(ref _lastError, ex.Message);
            DiagnosticTracker.AppendXrayLine(ex.Message);
            return (false, ex.Message);
        }

        string tempDir = Path.Combine(Path.GetTempPath(), "DiscordShield");
        Directory.CreateDirectory(tempDir);
        string cfgFile = Path.Combine(tempDir, $"xray_{localSocksPort}_{Guid.NewGuid():N}.json");

        try
        {
            await File.WriteAllTextAsync(cfgFile, configJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), token).ConfigureAwait(false);

            var psi = new ProcessStartInfo
            {
                FileName = xrayPath,
                Arguments = $"run -c \"{cfgFile}\"",
                WorkingDirectory = coreDir,
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };

            var proc = Process.Start(psi);
            if (proc == null)
            {
                DeleteQuietly(cfgFile);
                return (false, "Failed to start xray.exe.");
            }

            proc.OutputDataReceived += OnXrayOutput;
            proc.ErrorDataReceived += OnXrayOutput;
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            lock (_syncRoot)
            {
                _process = proc;
                _configPath = cfgFile;
            }

            bool ready = await WaitForPortAsync(localSocksPort, proc, TimeSpan.FromMilliseconds(3500), token).ConfigureAwait(false);
            if (!ready)
            {
                int exitCode = proc.HasExited ? proc.ExitCode : -1;
                if (proc.HasExited) DiagnosticTracker.SetXrayExit(exitCode);
                string err = LastError;
                if (string.IsNullOrWhiteSpace(err)) err = proc.HasExited ? $"Xray exited ({exitCode})" : "Xray timed out starting.";
                Stop();
                return (false, err);
            }

            DiagnosticTracker.RecordEvent("XRAY", $"ready port={localSocksPort}");
            return (true, string.Empty);
        }
        catch (OperationCanceledException)
        {
            Stop();
            throw;
        }
        catch (Exception ex)
        {
            DeleteQuietly(cfgFile);
            Stop();
            Volatile.Write(ref _lastError, ex.Message);
            return (false, ex.Message);
        }
    }

    public void Stop()
    {
        Process? proc;
        string? cfg;
        lock (_syncRoot)
        {
            proc = _process;
            cfg = _configPath;
            _process = null;
            _configPath = null;
        }

        if (proc != null)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(500);
                }
            }
            catch { }
            finally
            {
                proc.Dispose();
            }
        }

        if (!string.IsNullOrEmpty(cfg))
        {
            DeleteQuietly(cfg);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
    }

    public static async Task<(bool Success, string Message)> TestAsync(string coreDir, string rawUri, CancellationToken token)
    {
        if (!ProxyUriParser.TryParse(rawUri, out var parsed, out string parseError) || parsed == null)
        {
            DiagnosticTracker.SetCustomProxyTest($"parse failed: {parseError}");
            return (false, parseError);
        }

        using var service = new CustomProxyService();
        using var dns = new CleanDnsService();
        int relayPort = SocksRelayService.ReserveFreeLoopbackPort();
        using var relay = new SocksRelayService(dns, relayPort);

        try
        {
            if (parsed.Kind == ProxyTransportKind.Xray)
            {
                int xrayPort = SocksRelayService.ReserveFreeLoopbackPort();
                var (ok, err) = await service.StartAsync(coreDir, parsed, xrayPort, token).ConfigureAwait(false);
                if (!ok) return (false, err);
                relay.ConfigureUpstream(SocksRelayService.UpstreamMode.CustomSocks5, "127.0.0.1", xrayPort);
            }
            else if (parsed.Kind == ProxyTransportKind.Socks5)
            {
                relay.ConfigureUpstream(SocksRelayService.UpstreamMode.CustomSocks5, parsed.Host, parsed.Port, parsed.Username, parsed.Password);
            }
            else
            {
                relay.ConfigureUpstream(SocksRelayService.UpstreamMode.CustomHttp, parsed.Host, parsed.Port, parsed.Username, parsed.Password);
            }

            relay.Start();
            using var client = new HttpClient(new SocketsHttpHandler
            {
                Proxy = new WebProxy($"socks5://127.0.0.1:{relayPort}"),
                UseProxy = true,
                ConnectTimeout = TimeSpan.FromSeconds(4.5)
            })
            {
                Timeout = TimeSpan.FromSeconds(6.0)
            };

            var sw = Stopwatch.StartNew();
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://discord.com/api/v9/gateway");
            req.Headers.Add("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) DiscordShield/2.0.3");
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            string body = await resp.Content.ReadAsStringAsync(token).ConfigureAwait(false);
            sw.Stop();

            if (resp.IsSuccessStatusCode && body.Contains("gateway.discord.gg", StringComparison.OrdinalIgnoreCase))
            {
                string okMsg = $"Verified \u2022 {Math.Max(1, sw.ElapsedMilliseconds)} ms ({parsed.ProtocolLabel})";
                DiagnosticTracker.SetCustomProxyTest($"{parsed.ProtocolLabel} -> {okMsg}");
                return (true, okMsg);
            }

            string httpMsg = $"{parsed.ProtocolLabel} returned HTTP {(int)resp.StatusCode}";
            DiagnosticTracker.SetCustomProxyTest(httpMsg);
            return (false, httpMsg);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return (false, "Test cancelled.");
        }
        catch (Exception ex)
        {
            string failMsg = $"{parsed.ProtocolLabel} failed: {ex.Message}";
            DiagnosticTracker.SetCustomProxyTest(failMsg);
            return (false, failMsg);
        }
        finally
        {
            relay.Stop();
            service.Stop();
        }
    }

    public static string FormatConciseError(string rawLine)
    {
        string cleaned = DiagnosticTracker.Sanitize(rawLine).Trim();
        int sep = cleaned.LastIndexOf(" > ", StringComparison.Ordinal);
        if (sep >= 0 && sep + 3 < cleaned.Length)
        {
            cleaned = cleaned[(sep + 3)..].Trim();
        }
        foreach (string prefix in new[] { "infra/conf:", "main:", "Failed to start:" })
        {
            if (cleaned.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                cleaned = cleaned[prefix.Length..].Trim();
            }
        }
        return cleaned.Length > 220 ? cleaned[..220].TrimEnd() + "\u2026" : cleaned;
    }

    private static string BuildConfigSummary(ParsedCustomProxy parsed, int localPort)
    {
        string hostKind = string.IsNullOrWhiteSpace(parsed.Host)
            ? "json"
            : parsed.Host.Contains(':')
                ? "ipv6"
                : IPAddress.TryParse(parsed.Host, out _)
                    ? "ipv4"
                    : "domain";
        return $"proto={parsed.ProtocolLabel} host={hostKind}:{parsed.Port} local={localPort}";
    }

    private void OnXrayOutput(object sender, DataReceivedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(e.Data)) return;
        string line = e.Data.Trim();
        DiagnosticTracker.AppendXrayLine(line);
        if (line.Contains("error", StringComparison.OrdinalIgnoreCase)
            || line.Contains("failed", StringComparison.OrdinalIgnoreCase)
            || line.Contains("panic", StringComparison.OrdinalIgnoreCase))
        {
            Volatile.Write(ref _lastError, FormatConciseError(line));
        }
    }

    private static async Task<bool> WaitForPortAsync(int port, Process proc, TimeSpan timeout, CancellationToken token)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            token.ThrowIfCancellationRequested();
            if (proc.HasExited) return false;
            try
            {
                using var probe = new TcpClient();
                await probe.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
                return true;
            }
            catch
            {
                await Task.Delay(60, token).ConfigureAwait(false);
            }
        }
        return !proc.HasExited;
    }

    private static void DeleteQuietly(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch { }
    }
}
