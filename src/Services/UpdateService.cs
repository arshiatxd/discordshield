namespace DiscordTunnel.Services;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

public sealed record UpdateInfo(Version Version, string Tag, string DownloadUrl, long Size, string Notes);

public sealed class UpdateService : IDisposable
{
    private const string LatestReleaseUrl = "https://api.github.com/repos/arshiatxd/discordshield/releases/latest";
    private const string TrustedDownloadPrefix = "https://github.com/arshiatxd/discordshield/releases/download/";
    private const string PreferredAssetName = "Discord.Shield.Setup.exe";
    private const int MaxNoteLines = 5;
    private const int MaxNoteLength = 420;

    private readonly HttpClient _client;
    private readonly Version _currentVersion;
    private bool _disposed;

    public UpdateService(string currentVersion)
    {
        _currentVersion = ParseVersion(currentVersion) ?? new Version(0, 0, 0);
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(4),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 5,
            UseProxy = false,
            ConnectCallback = ConnectPreferringIpv4Async
        };
        _client = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        _client.DefaultRequestHeaders.UserAgent.ParseAdd($"DiscordShield/{_currentVersion.ToString(3)}");
    }

    public static string DownloadDirectory { get; } = Path.Combine(Path.GetTempPath(), "DiscordShieldUpdate");

    public async Task<UpdateInfo?> CheckAsync(CancellationToken token)
    {
        if (_disposed) return null;

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
            cts.CancelAfter(TimeSpan.FromSeconds(6));

            using var request = new HttpRequestMessage(HttpMethod.Get, LatestReleaseUrl);
            request.Headers.Accept.ParseAdd("application/vnd.github+json");
            request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");

            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode) return null;

            await using var stream = await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cts.Token).ConfigureAwait(false);
            return ParseRelease(document.RootElement);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException or IOException or InvalidOperationException or ObjectDisposedException)
        {
            return null;
        }
    }

    public async Task<string> DownloadAsync(UpdateInfo info, IProgress<double>? progress, CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        Directory.CreateDirectory(DownloadDirectory);
        string safeTag = new string(info.Tag.Where(c => char.IsLetterOrDigit(c) || c == '.' || c == '-').ToArray());
        string target = Path.Combine(DownloadDirectory, $"DiscordShieldSetup-{safeTag}.exe");
        string partial = target + ".part";

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
            cts.CancelAfter(TimeSpan.FromMinutes(5));

            using var response = await _client.GetAsync(info.DownloadUrl, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();

            long total = response.Content.Headers.ContentLength ?? info.Size;
            long received = 0;

            await using (var source = await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false))
            {
                await using var file = new FileStream(partial, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
                byte[] buffer = new byte[81920];
                int read;
                while ((read = await source.ReadAsync(buffer.AsMemory(), cts.Token).ConfigureAwait(false)) > 0)
                {
                    await file.WriteAsync(buffer.AsMemory(0, read), cts.Token).ConfigureAwait(false);
                    received += read;
                    if (total > 0) progress?.Report(Math.Min(1.0, (double)received / total));
                }
            }

            if (info.Size > 0 && received != info.Size)
            {
                throw new IOException("Downloaded installer size does not match the release asset.");
            }

            if (!HasExecutableHeader(partial))
            {
                throw new IOException("Downloaded file is not a Windows executable.");
            }

            File.Move(partial, target, overwrite: true);
            progress?.Report(1.0);
            return target;
        }
        catch
        {
            TryDeleteFile(partial);
            throw;
        }
    }

    public static void CleanupStaleDownloads(TimeSpan minAge)
    {
        try
        {
            if (!Directory.Exists(DownloadDirectory)) return;

            foreach (string file in Directory.EnumerateFiles(DownloadDirectory))
            {
                try
                {
                    if (minAge > TimeSpan.Zero && DateTime.UtcNow - File.GetLastWriteTimeUtc(file) < minAge) continue;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                TryDeleteFile(file);
            }

            if (!Directory.EnumerateFileSystemEntries(DownloadDirectory).Any())
            {
                Directory.Delete(DownloadDirectory);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    public static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    public static Version? ParseVersion(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;

        string text = value.Trim().TrimStart('v', 'V');
        int cut = text.IndexOfAny(new[] { '-', '+', ' ' });
        if (cut >= 0) text = text[..cut];
        if (!text.Contains('.')) text += ".0";

        if (!Version.TryParse(text, out var parsed)) return null;
        return new Version(parsed.Major, parsed.Minor, Math.Max(parsed.Build, 0));
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _client.Dispose();
    }

    private UpdateInfo? ParseRelease(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        if (IsTrue(root, "draft") || IsTrue(root, "prerelease")) return null;

        string tag = GetString(root, "tag_name");
        Version? version = ParseVersion(tag);
        if (version == null || version <= _currentVersion) return null;

        if (!root.TryGetProperty("assets", out var assets) || assets.ValueKind != JsonValueKind.Array) return null;

        string? url = null;
        long size = 0;
        foreach (var asset in assets.EnumerateArray())
        {
            string name = GetString(asset, "name");
            string candidate = GetString(asset, "browser_download_url");
            if (!candidate.StartsWith(TrustedDownloadPrefix, StringComparison.OrdinalIgnoreCase)) continue;
            if (!name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;

            bool preferred = name.Equals(PreferredAssetName, StringComparison.OrdinalIgnoreCase);
            if (url == null || preferred)
            {
                url = candidate;
                size = GetInt64(asset, "size");
            }

            if (preferred) break;
        }

        if (url == null) return null;
        return new UpdateInfo(version, tag, url, size, SummarizeNotes(GetString(root, "body")));
    }

    private static string SummarizeNotes(string body)
    {
        if (string.IsNullOrWhiteSpace(body)) return string.Empty;

        var lines = new List<string>();
        foreach (string raw in body.Replace("\r", string.Empty).Split('\n'))
        {
            string trimmed = raw.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#') || trimmed.All(c => c == '-' || c == '=' || c == ' ')) continue;
            string line = trimmed.TrimStart('*', '-', '>', ' ').Replace("**", string.Empty).Replace("`", string.Empty).Trim();
            if (line.Length == 0) continue;

            lines.Add("\u2022 " + line);
            if (lines.Count >= MaxNoteLines) break;
        }

        string joined = string.Join("\n", lines);
        return joined.Length <= MaxNoteLength ? joined : joined[..MaxNoteLength].TrimEnd() + "\u2026";
    }

    private static async ValueTask<Stream> ConnectPreferringIpv4Async(SocketsHttpConnectionContext context, CancellationToken token)
    {
        IPAddress[] addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, token).ConfigureAwait(false);
        IPAddress[] ordered = addresses
            .OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
            .ToArray();

        Exception? lastError = null;
        foreach (IPAddress address in ordered)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                attemptCts.CancelAfter(TimeSpan.FromSeconds(2.5));
                await socket.ConnectAsync(address, context.DnsEndPoint.Port, attemptCts.Token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException)
            {
                socket.Dispose();
                if (token.IsCancellationRequested) throw;
                lastError = ex;
            }
        }

        throw lastError ?? new SocketException((int)SocketError.HostNotFound);
    }

    private static bool HasExecutableHeader(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return stream.ReadByte() == 'M' && stream.ReadByte() == 'Z';
    }

    private static bool IsTrue(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.True;

    private static string GetString(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? string.Empty : string.Empty;

    private static long GetInt64(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out long result) ? result : 0;
}
