namespace DiscordTunnel.Services;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

public sealed class TelegramMtProxyService : IDisposable
{
    public const uint ModeAbridged = 0xEFEFEFEFu;
    public const uint ModeIntermediate = 0xEEEEEEEEu;
    public const uint ModePadded = 0xDDDDDDDDu;
    private const uint ReqPqMulti = 0xBE7E8EF1u;
    private const uint ResPq = 0x05162463u;
    private const byte AbridgedMarker = 0xEF;
    private const string FeedUrl = "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt";
    private const int MaxCandidates = 256;
    private const int MaxFeedBytes = 1_048_576;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromHours(24);

    private static readonly Dictionary<IPAddress, short> DataCenters = new()
    {
        [IPAddress.Parse("149.154.175.50")] = 1,
        [IPAddress.Parse("149.154.175.51")] = 1,
        [IPAddress.Parse("149.154.175.52")] = -1,
        [IPAddress.Parse("149.154.175.53")] = 1,
        [IPAddress.Parse("149.154.175.54")] = 1,
        [IPAddress.Parse("149.154.175.58")] = 1,
        [IPAddress.Parse("149.154.167.41")] = 2,
        [IPAddress.Parse("149.154.167.50")] = 2,
        [IPAddress.Parse("149.154.167.51")] = 2,
        [IPAddress.Parse("149.154.167.151")] = -2,
        [IPAddress.Parse("149.154.167.220")] = 2,
        [IPAddress.Parse("149.154.167.222")] = -2,
        [IPAddress.Parse("149.154.167.223")] = -2,
        [IPAddress.Parse("149.154.162.123")] = -2,
        [IPAddress.Parse("149.154.175.100")] = 3,
        [IPAddress.Parse("149.154.175.101")] = 3,
        [IPAddress.Parse("149.154.175.102")] = -3,
        [IPAddress.Parse("149.154.164.250")] = -4,
        [IPAddress.Parse("149.154.165.111")] = -4,
        [IPAddress.Parse("149.154.166.120")] = -4,
        [IPAddress.Parse("149.154.166.121")] = -4,
        [IPAddress.Parse("149.154.167.91")] = 4,
        [IPAddress.Parse("149.154.167.92")] = 4,
        [IPAddress.Parse("149.154.167.118")] = -4,
        [IPAddress.Parse("149.154.171.5")] = 5,
        [IPAddress.Parse("91.108.56.100")] = 5,
        [IPAddress.Parse("91.108.56.101")] = 5,
        [IPAddress.Parse("91.108.56.102")] = -5,
        [IPAddress.Parse("91.108.56.116")] = 5,
        [IPAddress.Parse("91.108.56.126")] = 5,
        [IPAddress.Parse("91.108.56.128")] = -5,
        [IPAddress.Parse("91.108.56.130")] = 5,
        [IPAddress.Parse("91.108.56.151")] = -5,
        [IPAddress.Parse("91.108.56.156")] = 5,
        [IPAddress.Parse("2001:b28:f23d:f001::a")] = 1,
        [IPAddress.Parse("2001:67c:4e8:f002::a")] = 2,
        [IPAddress.Parse("2001:b28:f23d:f003::a")] = 3,
        [IPAddress.Parse("2001:67c:4e8:f004::a")] = 4,
        [IPAddress.Parse("2001:b28:f23f:f005::a")] = 5
    };

    private static readonly Regex SecretRegex = new("^[0-9a-f]{32}$", RegexOptions.Compiled);

    private readonly object _lock = new();
    private readonly string _cachePath;
    private readonly Action<string>? _statusCallback;
    private List<MtProxyEntry> _proxies = new();
    private MtProxyEntry? _primary;
    private MtProxyEntry? _standby;
    private int _nextIndex;
    private bool _directBlocked;
    private bool _active;
    private CancellationTokenSource? _cts;
    private bool _disposed;

    public TelegramMtProxyService(Action<string>? statusCallback = null)
    {
        _statusCallback = statusCallback;
        string baseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DiscordShield");
        _cachePath = Path.Combine(baseDir, "mtproxy_cache.json");
    }

    public bool ShouldProxyDirect => Volatile.Read(ref _active) && Volatile.Read(ref _directBlocked);

    public static short DcForAddress(IPAddress? ip)
    {
        if (ip == null) return 0;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return DataCenters.TryGetValue(ip, out short dc) ? dc : (short)0;
    }

    public static bool IsTelegramPort(int port) => port is 443 or 80 or 5222 or 4927;

    public static bool IsTelegramTarget(IPAddress? ip, int port) =>
        IsTelegramPort(port) && DcForAddress(ip) != 0;

    public void StartBackgroundProbe(int localRelayPort)
    {
        Stop();
        lock (_lock)
        {
            if (_disposed) return;
            _cts = new CancellationTokenSource();
            _active = true;
            _directBlocked = false;
            var token = _cts.Token;
            _ = Task.Run(() => RunProbeAndSelectAsync(localRelayPort, token), token);
        }
    }

    public void Stop()
    {
        CancellationTokenSource? cts;
        lock (_lock)
        {
            _active = false;
            _directBlocked = false;
            cts = _cts;
            _cts = null;
            _primary = null;
            _standby = null;
        }
        if (cts != null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed) return;
            _disposed = true;
        }
        Stop();
    }

    private async Task RunProbeAndSelectAsync(int localRelayPort, CancellationToken token)
    {
        try
        {
            bool directOk = await ProbeDirectAnyAsync(token).ConfigureAwait(false);
            if (token.IsCancellationRequested) return;

            if (directOk)
            {
                Volatile.Write(ref _directBlocked, false);
                _statusCallback?.Invoke("direct=ok");
                return;
            }

            Volatile.Write(ref _directBlocked, true);
            _statusCallback?.Invoke("direct=blocked, selecting");

            var list = LoadCachedList();
            if (list.Count == 0)
            {
                list = await FetchListAsync(localRelayPort, token).ConfigureAwait(false);
                if (list.Count > 0) SaveCachedList(list);
            }
            if (list.Count == 0 || token.IsCancellationRequested)
            {
                _statusCallback?.Invoke("direct=blocked, candidates=0");
                return;
            }

            lock (_lock)
            {
                _proxies = list;
                _nextIndex = 0;
            }

            await RefreshPoolAsync(dc: 2, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch { }
    }

    private async Task<bool> ProbeDirectAnyAsync(CancellationToken token)
    {
        using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(token);
        probeCts.CancelAfter(2400);
        var t1 = ProbeDirectDcAsync("149.154.167.51", 2200, probeCts.Token);
        var t2 = ProbeDirectDcAsync("149.154.167.91", 2200, probeCts.Token);
        var tasks = new List<Task<bool>> { t1, t2 };
        while (tasks.Count > 0)
        {
            var finished = await Task.WhenAny(tasks).ConfigureAwait(false);
            tasks.Remove(finished);
            if (finished.IsCompletedSuccessfully && finished.Result)
            {
                try { probeCts.Cancel(); } catch { }
                return true;
            }
        }
        return false;
    }

    private static async Task<bool> ProbeDirectDcAsync(string ip, int timeoutMs, CancellationToken token)
    {
        try
        {
            using var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
            cts.CancelAfter(timeoutMs);
            await client.ConnectAsync(ip, 443, cts.Token).ConfigureAwait(false);
            var stream = client.GetStream();
            byte[] req = BuildReqPqPacket(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), includeMarker: true);
            await stream.WriteAsync(req, cts.Token).ConfigureAwait(false);
            await stream.FlushAsync(cts.Token).ConfigureAwait(false);
            byte[]? payload = await ReadAbridgedAsync(stream, cts.Token).ConfigureAwait(false);
            return payload != null && IsResPq(payload);
        }
        catch
        {
            return false;
        }
    }

    private async Task RefreshPoolAsync(short dc, CancellationToken token)
    {
        List<MtProxyEntry> batch;
        lock (_lock)
        {
            if (_proxies.Count == 0) return;
            batch = new List<MtProxyEntry>(Math.Min(18, _proxies.Count));
            for (int i = 0; i < Math.Min(18, _proxies.Count); i++)
            {
                batch.Add(_proxies[(_nextIndex + i) % _proxies.Count]);
            }
            _nextIndex = (_nextIndex + batch.Count) % _proxies.Count;
        }

        using var sem = new SemaphoreSlim(6, 6);
        var found = new List<MtProxyEntry>();
        var foundLock = new object();

        var tasks = batch.Select(async entry =>
        {
            await sem.WaitAsync(token).ConfigureAwait(false);
            try
            {
                if (token.IsCancellationRequested) return;
                lock (foundLock)
                {
                    if (found.Count >= 2) return;
                }
                if (await ProbeCandidateAsync(entry, dc, token).ConfigureAwait(false))
                {
                    lock (foundLock)
                    {
                        if (found.Count < 2) found.Add(entry);
                    }
                }
            }
            finally
            {
                sem.Release();
            }
        });

        await Task.WhenAll(tasks).ConfigureAwait(false);
        lock (_lock)
        {
            if (found.Count > 0) _primary = found[0];
            if (found.Count > 1) _standby = found[1];
            _statusCallback?.Invoke(found.Count > 0 ? $"ready=true, pool={_proxies.Count}" : $"ready=false, pool={_proxies.Count}");
        }
    }

    private static async Task<bool> ProbeCandidateAsync(MtProxyEntry entry, short dc, CancellationToken token)
    {
        try
        {
            byte[] secret = Convert.FromHexString(entry.Secret);
            using var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
            cts.CancelAfter(2600);
            await client.ConnectAsync(entry.Server, entry.Port, cts.Token).ConfigureAwait(false);
            var stream = client.GetStream();
            var (tx, rx) = await BeginAsync(stream, dc, ModeAbridged, secret, cts.Token).ConfigureAwait(false);
            byte[] req = BuildReqPqPacket(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), includeMarker: false);
            tx.Transform(req);
            await stream.WriteAsync(req, cts.Token).ConfigureAwait(false);
            await stream.FlushAsync(cts.Token).ConfigureAwait(false);

            byte[]? reply = await ReadAbridgedEncryptedAsync(stream, rx, cts.Token).ConfigureAwait(false);
            return reply != null && IsResPq(reply);
        }
        catch
        {
            return false;
        }
    }

    public async Task<bool> HandleClientStreamAsync(
        NetworkStream clientStream,
        IPAddress targetIp,
        int targetPort,
        CancellationToken token)
    {
        short dc = DcForAddress(targetIp);
        if (dc == 0) return false;

        ClientHeader header;
        using (var hdrCts = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            hdrCts.CancelAfter(4000);
            header = await ReadClientHeaderAsync(clientStream, hdrCts.Token).ConfigureAwait(false);
        }

        if (header.Eof) return true;

        if (header.Mode != 0)
        {
            MtProxyEntry? chosen = GetCurrentProxy();
            if (chosen != null)
            {
                try
                {
                    using var upstream = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
                    using var dialCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    dialCts.CancelAfter(2500);
                    await upstream.ConnectAsync(chosen.Server, chosen.Port, dialCts.Token).ConfigureAwait(false);
                    var upStream = upstream.GetStream();
                    byte[] secret = Convert.FromHexString(chosen.Secret);
                    var (tx, rx) = await BeginAsync(upStream, dc, header.Mode, secret, dialCts.Token).ConfigureAwait(false);
                    await RelayTranslatedAsync(clientStream, upStream, header.Incoming, header.Outgoing, tx, rx, chosen, dc, token).ConfigureAwait(false);
                    return true;
                }
                catch
                {
                    RejectProxy(chosen, dc);
                }
            }
        }

        using var direct = new TcpClient(targetIp.AddressFamily) { NoDelay = true };
        try
        {
            using var directCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            directCts.CancelAfter(4000);
            await direct.ConnectAsync(targetIp, targetPort, directCts.Token).ConfigureAwait(false);
            var directStream = direct.GetStream();
            if (header.Prefix.Length > 0)
            {
                await directStream.WriteAsync(header.Prefix, directCts.Token).ConfigureAwait(false);
                await directStream.FlushAsync(directCts.Token).ConfigureAwait(false);
            }
            await RelayRawAsync(clientStream, directStream, token).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private MtProxyEntry? GetCurrentProxy()
    {
        lock (_lock)
        {
            return _primary ?? _standby;
        }
    }

    private void RejectProxy(MtProxyEntry bad, short dc)
    {
        CancellationToken token;
        lock (_lock)
        {
            if (_primary != null && _primary.Server == bad.Server && _primary.Port == bad.Port)
            {
                _primary = _standby;
                _standby = null;
            }
            else if (_standby != null && _standby.Server == bad.Server && _standby.Port == bad.Port)
            {
                _standby = null;
            }
            if (_cts == null || _cts.IsCancellationRequested) return;
            token = _cts.Token;
        }
        _ = Task.Run(() => RefreshPoolAsync(dc, token), token);
    }

    private async Task RelayTranslatedAsync(
        NetworkStream client,
        NetworkStream remote,
        AesCtrTransform? incoming,
        AesCtrTransform? outgoing,
        AesCtrTransform tx,
        AesCtrTransform rx,
        MtProxyEntry chosen,
        short dc,
        CancellationToken token)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
        int delivered = 0;

        var c2r = Task.Run(async () =>
        {
            byte[] buf = new byte[16384];
            try
            {
                while (!cts.Token.IsCancellationRequested)
                {
                    int n = await client.ReadAsync(buf, cts.Token).ConfigureAwait(false);
                    if (n <= 0) break;
                    incoming?.Transform(buf, 0, n);
                    tx.Transform(buf, 0, n);
                    await remote.WriteAsync(buf.AsMemory(0, n), cts.Token).ConfigureAwait(false);
                }
            }
            catch { }
            finally { try { cts.Cancel(); } catch { } }
        }, CancellationToken.None);

        var r2c = Task.Run(async () =>
        {
            byte[] buf = new byte[16384];
            bool checkedInitial = false;
            try
            {
                while (!cts.Token.IsCancellationRequested)
                {
                    int n;
                    if (!checkedInitial)
                    {
                        using var firstCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
                        firstCts.CancelAfter(8000);
                        n = await remote.ReadAsync(buf, firstCts.Token).ConfigureAwait(false);
                    }
                    else
                    {
                        n = await remote.ReadAsync(buf, cts.Token).ConfigureAwait(false);
                    }
                    if (n <= 0) break;
                    rx.Transform(buf, 0, n);
                    outgoing?.Transform(buf, 0, n);
                    await client.WriteAsync(buf.AsMemory(0, n), cts.Token).ConfigureAwait(false);
                    delivered += n;
                    if (!checkedInitial && delivered >= 64) checkedInitial = true;
                }
            }
            catch { }
            finally
            {
                if (delivered < 64 && !token.IsCancellationRequested)
                {
                    RejectProxy(chosen, dc);
                }
                try { cts.Cancel(); } catch { }
            }
        }, CancellationToken.None);

        await Task.WhenAll(c2r, r2c).ConfigureAwait(false);
    }

    private static async Task RelayRawAsync(NetworkStream a, NetworkStream b, CancellationToken token)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
        var t1 = a.CopyToAsync(b, cts.Token);
        var t2 = b.CopyToAsync(a, cts.Token);
        try { await Task.WhenAny(t1, t2).ConfigureAwait(false); } catch { }
        try { cts.Cancel(); } catch { }
    }

    public static async Task<ClientHeader> ReadClientHeaderAsync(Stream src, CancellationToken token)
    {
        byte[] buf = new byte[64];
        if (!await ReadExactAsync(src, buf, 0, 1, token).ConfigureAwait(false))
        {
            return new ClientHeader(Array.Empty<byte>(), 0, null, null, Eof: true);
        }

        if (buf[0] == AbridgedMarker)
        {
            return new ClientHeader(new[] { buf[0] }, ModeAbridged, null, null, Eof: false);
        }

        if (!await ReadExactAsync(src, buf, 1, 3, token).ConfigureAwait(false))
        {
            return new ClientHeader(buf[..1], 0, null, null, Eof: true);
        }

        if ((buf[0] == 0x16 && buf[1] == 0x03) || IsHttpPrefix(buf))
        {
            return new ClientHeader(buf[..4], 0, null, null, Eof: false);
        }

        uint tag = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(0, 4));
        if (tag is ModeIntermediate or ModePadded)
        {
            return new ClientHeader(buf[..4], tag, null, null, Eof: false);
        }

        if (!await ReadExactAsync(src, buf, 4, 60, token).ConfigureAwait(false))
        {
            return new ClientHeader(buf[..4], 0, null, null, Eof: true);
        }

        var (incoming, outgoing) = CreateStreams(buf, null);
        byte[] decoded = (byte[])buf.Clone();
        incoming.Transform(decoded, 0, decoded.Length);
        tag = BinaryPrimitives.ReadUInt32LittleEndian(decoded.AsSpan(56, 4));
        if (tag is ModeAbridged or ModeIntermediate or ModePadded)
        {
            return new ClientHeader(buf, tag, incoming, outgoing, Eof: false);
        }

        return new ClientHeader(buf, 0, null, null, Eof: false);
    }

    public static async Task<(AesCtrTransform Tx, AesCtrTransform Rx)> BeginAsync(
        Stream dst,
        short dc,
        uint mode,
        byte[] secret,
        CancellationToken token)
    {
        byte[] header = BuildBeginHeader(dc, mode, secret, out var tx, out var rx);
        await dst.WriteAsync(header, token).ConfigureAwait(false);
        await dst.FlushAsync(token).ConfigureAwait(false);
        return (tx, rx);
    }

    public static byte[] BuildBeginHeader(
        short dc,
        uint mode,
        byte[] secret,
        out AesCtrTransform tx,
        out AesCtrTransform rx)
    {
        byte[] header = new byte[64];
        while (true)
        {
            RandomNumberGenerator.Fill(header);
            if (header[0] == AbridgedMarker) continue;
            if (BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(4, 4)) == 0) continue;
            if (IsForbiddenStart(header)) continue;
            break;
        }

        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(56, 4), mode);
        BinaryPrimitives.WriteInt16LittleEndian(header.AsSpan(60, 2), dc);
        (tx, rx) = CreateStreams(header, secret);
        byte[] encoded = (byte[])header.Clone();
        tx.Transform(encoded, 0, encoded.Length);
        Buffer.BlockCopy(encoded, 56, header, 56, 8);
        return header;
    }

    private static (AesCtrTransform Tx, AesCtrTransform Rx) CreateStreams(byte[] header, byte[]? secret)
    {
        byte[] forward = new byte[48];
        Buffer.BlockCopy(header, 8, forward, 0, 48);
        byte[] reverse = new byte[48];
        for (int i = 0; i < 48; i++)
        {
            reverse[i] = header[55 - i];
        }
        return (CreateSingleStream(forward, secret), CreateSingleStream(reverse, secret));
    }

    private static AesCtrTransform CreateSingleStream(byte[] seed, byte[]? secret)
    {
        byte[] key = new byte[32];
        if (secret is { Length: > 0 })
        {
            byte[] material = new byte[32 + secret.Length];
            Buffer.BlockCopy(seed, 0, material, 0, 32);
            Buffer.BlockCopy(secret, 0, material, 32, secret.Length);
            key = SHA256.HashData(material);
        }
        else
        {
            Buffer.BlockCopy(seed, 0, key, 0, 32);
        }

        byte[] iv = new byte[16];
        Buffer.BlockCopy(seed, 32, iv, 0, 16);
        return new AesCtrTransform(key, iv);
    }

    private static bool IsHttpPrefix(byte[] b)
    {
        string s = Encoding.ASCII.GetString(b, 0, 4);
        return s is "GET " or "POST" or "HEAD" or "OPTI" or "PUT ";
    }

    private static bool IsForbiddenStart(byte[] b)
    {
        string s = Encoding.ASCII.GetString(b, 0, 4);
        if (s is "HEAD" or "POST" or "GET " or "OPTI") return true;
        uint v = BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(0, 4));
        if (v is ModeIntermediate or ModePadded) return true;
        return b[0] == 0x16 && b[1] == 0x03 && b[2] == 0x01 && b[3] == 0x02;
    }

    public static byte[] BuildReqPqPacket(long nowMs, bool includeMarker)
    {
        byte[] body = new byte[40];
        long msgId = ((nowMs / 1000L) << 32) | (((nowMs % 1000L) * 4_000_000L) & 0xFFFFFFFCL);
        BinaryPrimitives.WriteInt64LittleEndian(body.AsSpan(0, 8), 0);
        BinaryPrimitives.WriteInt64LittleEndian(body.AsSpan(8, 8), msgId);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(16, 4), 20);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(20, 4), ReqPqMulti);
        RandomNumberGenerator.Fill(body.AsSpan(24, 16));

        int prefixLen = includeMarker ? 2 : 1;
        byte[] outBuf = new byte[prefixLen + body.Length];
        int p = 0;
        if (includeMarker) outBuf[p++] = AbridgedMarker;
        outBuf[p++] = (byte)(body.Length / 4);
        Buffer.BlockCopy(body, 0, outBuf, p, body.Length);
        return outBuf;
    }

    public static bool IsResPq(byte[] payload) =>
        payload.Length >= 24 && BinaryPrimitives.ReadUInt32LittleEndian(payload.AsSpan(20, 4)) == ResPq;

    private static async Task<byte[]?> ReadAbridgedAsync(Stream stream, CancellationToken token)
    {
        byte[] b = new byte[3];
        if (!await ReadExactAsync(stream, b, 0, 1, token).ConfigureAwait(false)) return null;
        int words = b[0];
        if (words == 0x7F)
        {
            if (!await ReadExactAsync(stream, b, 0, 3, token).ConfigureAwait(false)) return null;
            words = b[0] | (b[1] << 8) | (b[2] << 16);
        }
        int len = words * 4;
        if (len <= 0 || len > 4096) return null;
        byte[] payload = new byte[len];
        return await ReadExactAsync(stream, payload, 0, len, token).ConfigureAwait(false) ? payload : null;
    }

    private static async Task<byte[]?> ReadAbridgedEncryptedAsync(Stream stream, AesCtrTransform rx, CancellationToken token)
    {
        byte[] b = new byte[3];
        if (!await ReadExactAsync(stream, b, 0, 1, token).ConfigureAwait(false)) return null;
        rx.Transform(b, 0, 1);
        int words = b[0];
        if (words == 0x7F)
        {
            if (!await ReadExactAsync(stream, b, 0, 3, token).ConfigureAwait(false)) return null;
            rx.Transform(b, 0, 3);
            words = b[0] | (b[1] << 8) | (b[2] << 16);
        }
        int len = words * 4;
        if (len <= 0 || len > 4096) return null;
        byte[] payload = new byte[len];
        if (!await ReadExactAsync(stream, payload, 0, len, token).ConfigureAwait(false)) return null;
        rx.Transform(payload, 0, len);
        return payload;
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buf, int offset, int count, CancellationToken token)
    {
        int read = 0;
        while (read < count)
        {
            int n = await stream.ReadAsync(buf.AsMemory(offset + read, count - read), token).ConfigureAwait(false);
            if (n <= 0) return false;
            read += n;
        }
        return true;
    }

    public static List<MtProxyEntry> ParseList(string text)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<MtProxyEntry>();
        foreach (string rawLine in text.TrimStart('\uFEFF').Split('\n'))
        {
            var entry = ParseLine(rawLine.Trim());
            if (entry == null) continue;
            if (seen.Add(entry.Server))
            {
                list.Add(entry);
                if (list.Count >= MaxCandidates) break;
            }
        }
        return list;
    }

    public static MtProxyEntry? ParseLine(string line)
    {
        if (string.IsNullOrWhiteSpace(line) || line.Length > 1024 || line.Contains('#')) return null;
        int qIdx = -1;
        if (line.StartsWith("tg://proxy?", StringComparison.OrdinalIgnoreCase)
            || line.StartsWith("https://t.me/proxy?", StringComparison.OrdinalIgnoreCase))
        {
            qIdx = line.IndexOf('?');
        }
        if (qIdx < 0) return null;

        string? server = null;
        int port = 0;
        string? secret = null;
        int count = 0;

        foreach (string pair in line[(qIdx + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            if (eq <= 0) return null;
            string k = pair[..eq].ToLowerInvariant();
            string v = pair[(eq + 1)..].Trim();
            count++;
            switch (k)
            {
                case "server": server = v.ToLowerInvariant(); break;
                case "port":
                    if (!int.TryParse(v, out port) || port is < 1 or > 65535) return null;
                    break;
                case "secret": secret = v.ToLowerInvariant(); break;
                default: return null;
            }
        }

        if (count != 3 || server == null || secret == null || port == 0) return null;
        if (!SecretRegex.IsMatch(secret)) return null;
        if (!IsValidPublicIpv4(server)) return null;
        if (IPAddress.TryParse(server, out var parsed) && DcForAddress(parsed) != 0) return null;
        return new MtProxyEntry(server, port, secret);
    }

    private static bool IsValidPublicIpv4(string host)
    {
        string[] parts = host.Split('.');
        if (parts.Length != 4) return false;
        byte[] oct = new byte[4];
        for (int i = 0; i < 4; i++)
        {
            if (!byte.TryParse(parts[i], out oct[i]) || oct[i].ToString() != parts[i]) return false;
        }
        if (oct[0] is 0 or 10 or 127 || oct[0] >= 224) return false;
        if (oct[0] == 100 && oct[1] >= 64 && oct[1] <= 127) return false;
        if (oct[0] == 169 && oct[1] == 254) return false;
        if (oct[0] == 172 && oct[1] >= 16 && oct[1] <= 31) return false;
        if (oct[0] == 192 && oct[1] == 168) return false;
        return true;
    }

    private async Task<List<MtProxyEntry>> FetchListAsync(int localRelayPort, CancellationToken token)
    {
        string? body = await TryDownloadFeedAsync(localRelayPort, token).ConfigureAwait(false);
        if (string.IsNullOrEmpty(body))
        {
            body = await TryDownloadFeedAsync(0, token).ConfigureAwait(false);
        }
        if (string.IsNullOrEmpty(body)) return new List<MtProxyEntry>();
        var list = ParseList(body);
        for (int i = list.Count - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (list[i], list[j]) = (list[j], list[i]);
        }
        return list;
    }

    private static async Task<string?> TryDownloadFeedAsync(int socksPort, CancellationToken token)
    {
        try
        {
            var handler = new SocketsHttpHandler
            {
                ConnectTimeout = TimeSpan.FromSeconds(5),
                UseProxy = socksPort > 0,
                Proxy = socksPort > 0 ? new WebProxy($"socks5://127.0.0.1:{socksPort}") : null
            };
            using var client = new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(10) };
            using var resp = await client.GetAsync(FeedUrl, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return null;
            if (resp.Content.Headers.ContentLength is > MaxFeedBytes) return null;
            byte[] bytes = await resp.Content.ReadAsByteArrayAsync(token).ConfigureAwait(false);
            return bytes.Length <= MaxFeedBytes ? Encoding.UTF8.GetString(bytes) : null;
        }
        catch
        {
            return null;
        }
    }

    private List<MtProxyEntry> LoadCachedList()
    {
        try
        {
            if (!File.Exists(_cachePath)) return new List<MtProxyEntry>();
            var doc = JsonSerializer.Deserialize<CachedFeed>(File.ReadAllText(_cachePath));
            if (doc == null || doc.Items == null || doc.Items.Count == 0) return new List<MtProxyEntry>();
            if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - doc.SavedAtMs > (long)CacheTtl.TotalMilliseconds)
            {
                return new List<MtProxyEntry>();
            }
            return doc.Items;
        }
        catch
        {
            return new List<MtProxyEntry>();
        }
    }

    private void SaveCachedList(List<MtProxyEntry> items)
    {
        try
        {
            string? dir = Path.GetDirectoryName(_cachePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var payload = new CachedFeed
            {
                SavedAtMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                Items = items
            };
            File.WriteAllText(_cachePath, JsonSerializer.Serialize(payload));
        }
        catch { }
    }

    public sealed record MtProxyEntry(string Server, int Port, string Secret);

    public sealed record ClientHeader(
        byte[] Prefix,
        uint Mode,
        AesCtrTransform? Incoming,
        AesCtrTransform? Outgoing,
        bool Eof);

    private sealed class CachedFeed
    {
        public long SavedAtMs { get; set; }
        public List<MtProxyEntry>? Items { get; set; }
    }

    public sealed class AesCtrTransform
    {
        private readonly ICryptoTransform _ecb;
        private readonly byte[] _counter = new byte[16];
        private readonly byte[] _keystream = new byte[16];
        private int _ksOffset = 16;

        public AesCtrTransform(byte[] key, byte[] iv)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            _ecb = aes.CreateEncryptor();
            Buffer.BlockCopy(iv, 0, _counter, 0, Math.Min(16, iv.Length));
        }

        public void Transform(byte[] buffer) => Transform(buffer, 0, buffer.Length);

        public void Transform(byte[] buffer, int offset, int count)
        {
            for (int i = 0; i < count; i++)
            {
                if (_ksOffset >= 16)
                {
                    _ecb.TransformBlock(_counter, 0, 16, _keystream, 0);
                    IncrementCounter();
                    _ksOffset = 0;
                }
                buffer[offset + i] ^= _keystream[_ksOffset++];
            }
        }

        private void IncrementCounter()
        {
            for (int i = 15; i >= 0; i--)
            {
                if (++_counter[i] != 0) break;
            }
        }
    }
}
