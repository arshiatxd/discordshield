namespace DiscordTunnel.Services;

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

using DiscordTunnel.Models;

public sealed class SocksRelayService : IDisposable
{
    public enum UpstreamMode
    {
        LocalByeDpi,
        LocalTimedFragment,
        CustomSocks5,
        CustomHttp
    }

    private readonly object _syncRoot = new();
    private readonly CleanDnsService _dnsService;
    private readonly TelegramMtProxyService? _telegramProxy;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private UpstreamMode _upstreamMode = UpstreamMode.LocalByeDpi;
    private TlsFragmentMode _fragmentMode = TlsFragmentMode.None;
    private string _upstreamHost = "127.0.0.1";
    private int _backendPort;
    private string? _upstreamUsername;
    private string? _upstreamPassword;
    private long _totalConnections;
    private long _failedConnections;
    private bool _isListening;
    private bool _disposed;
    private const int BackendAttemptTimeoutMs = 2600;
    private const int MaxCandidateAttempts = 4;

    public SocksRelayService(CleanDnsService dnsService, int listenPort = 1080, TelegramMtProxyService? telegramProxy = null)
    {
        _dnsService = dnsService ?? throw new ArgumentNullException(nameof(dnsService));
        _telegramProxy = telegramProxy;
        if (listenPort is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(listenPort), "Listen port must be between 1 and 65535.");
        }

        ListenPort = listenPort;
    }

    public int ListenPort { get; }

    public int BackendPort
    {
        get => Volatile.Read(ref _backendPort);
        set
        {
            lock (_syncRoot)
            {
                _upstreamMode = UpstreamMode.LocalByeDpi;
                _fragmentMode = TlsFragmentMode.None;
                _upstreamHost = "127.0.0.1";
                _upstreamUsername = null;
                _upstreamPassword = null;
                Volatile.Write(ref _backendPort, value);
            }
        }
    }

    public void ConfigureTimedFragment(TlsFragmentMode mode)
    {
        lock (_syncRoot)
        {
            _upstreamMode = UpstreamMode.LocalTimedFragment;
            _fragmentMode = mode;
            _upstreamHost = "127.0.0.1";
            _upstreamUsername = null;
            _upstreamPassword = null;
            Volatile.Write(ref _backendPort, 1);
        }
    }

    public void ConfigureUpstream(UpstreamMode mode, string host, int port, string? username = null, string? password = null)
    {
        lock (_syncRoot)
        {
            _upstreamMode = mode;
            _fragmentMode = TlsFragmentMode.None;
            _upstreamHost = string.IsNullOrWhiteSpace(host) ? "127.0.0.1" : host.Trim();
            Volatile.Write(ref _backendPort, port);
            _upstreamUsername = username;
            _upstreamPassword = password;
        }
    }

    private (UpstreamMode Mode, TlsFragmentMode FragmentMode, string Host, int Port, string? User, string? Pass) GetUpstreamSnapshot()
    {
        lock (_syncRoot)
        {
            return (_upstreamMode, _fragmentMode, _upstreamHost, Volatile.Read(ref _backendPort), _upstreamUsername, _upstreamPassword);
        }
    }

    public long TotalConnections => Interlocked.Read(ref _totalConnections);

    public long FailedConnections => Interlocked.Read(ref _failedConnections);

    public bool IsListening
    {
        get
        {
            lock (_syncRoot)
            {
                return _isListening;
            }
        }
    }

    public static int ReserveFreeLoopbackPort()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    public void Start()
    {
        lock (_syncRoot)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_isListening)
            {
                return;
            }

            try
            {
                var listener = new TcpListener(IPAddress.Loopback, ListenPort);
                listener.Start();
                _listener = listener;
            }
            catch (SocketException ex)
            {
                throw new InvalidOperationException($"Local port {ListenPort} is already in use.", ex);
            }

            _cts = new CancellationTokenSource();
            _isListening = true;
            _ = AcceptLoopAsync(_listener, _cts.Token);
        }
    }

    public void Stop()
    {
        lock (_syncRoot)
        {
            if (!_isListening)
            {
                return;
            }

            _isListening = false;

            try
            {
                _cts?.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            try
            {
                _listener?.Stop();
            }
            catch (Exception)
            {
            }

            _listener = null;

            _cts?.Dispose();
            _cts = null;
        }
    }

    public void Dispose()
    {
        lock (_syncRoot)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            Stop();
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }
            catch (Exception)
            {
                break;
            }

            _ = Task.Run(() => HandleClientAsync(client, token));
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken token)
    {
        TcpClient? upstream = null;
        try
        {
            client.NoDelay = true;
            var clientStream = client.GetStream();

            byte[] greetingHeader = new byte[2];
            await clientStream.ReadExactlyAsync(greetingHeader, token).ConfigureAwait(false);

            if (greetingHeader[0] == 0x05)
            {
                upstream = await HandleSocks5HandshakeAsync(clientStream, greetingHeader[1], token).ConfigureAwait(false);
            }
            else if (IsHttpMethodStart(greetingHeader[0]))
            {
                upstream = await HandleHttpHandshakeAsync(clientStream, greetingHeader, token).ConfigureAwait(false);
            }

            if (upstream is null)
            {
                return;
            }

            using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            var clientToUpstream = PumpAsync(client, upstream, relayCts, relayCts.Token);
            var upstreamToClient = PumpAsync(upstream, client, relayCts, relayCts.Token);
            await Task.WhenAll(clientToUpstream, upstreamToClient).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
        finally
        {
            try
            {
                upstream?.Dispose();
            }
            catch (Exception)
            {
            }

            try
            {
                client.Dispose();
            }
            catch (Exception)
            {
            }
        }
    }

    private async Task<TcpClient?> HandleSocks5HandshakeAsync(NetworkStream clientStream, byte nmethods, CancellationToken token)
    {
        if (nmethods == 0)
        {
            return null;
        }

        byte[] methods = new byte[nmethods];
        await clientStream.ReadExactlyAsync(methods, token).ConfigureAwait(false);

        bool supportsNoAuth = false;
        for (int i = 0; i < methods.Length; i++)
        {
            if (methods[i] == 0x00)
            {
                supportsNoAuth = true;
                break;
            }
        }

        if (!supportsNoAuth)
        {
            byte[] noAcceptable = new byte[] { 0x05, 0xFF };
            await clientStream.WriteAsync(noAcceptable, token).ConfigureAwait(false);
            await clientStream.FlushAsync(token).ConfigureAwait(false);
            return null;
        }

        byte[] authChoice = new byte[] { 0x05, 0x00 };
        await clientStream.WriteAsync(authChoice, token).ConfigureAwait(false);
        await clientStream.FlushAsync(token).ConfigureAwait(false);

        byte[] requestHeader = new byte[4];
        await clientStream.ReadExactlyAsync(requestHeader, token).ConfigureAwait(false);
        byte reqVer = requestHeader[0];
        byte cmd = requestHeader[1];
        byte rsv = requestHeader[2];
        byte atyp = requestHeader[3];

        if (reqVer != 5)
        {
            byte[] unsupportedReply = new byte[] { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
            await clientStream.WriteAsync(unsupportedReply, token).ConfigureAwait(false);
            await clientStream.FlushAsync(token).ConfigureAwait(false);
            return null;
        }

        byte[] addrAndPort;
        string? domain = null;
        byte portHi;
        byte portLo;

        if (atyp == 0x01)
        {
            addrAndPort = new byte[6];
            await clientStream.ReadExactlyAsync(addrAndPort, token).ConfigureAwait(false);
            portHi = addrAndPort[4];
            portLo = addrAndPort[5];
        }
        else if (atyp == 0x04)
        {
            addrAndPort = new byte[18];
            await clientStream.ReadExactlyAsync(addrAndPort, token).ConfigureAwait(false);
            portHi = addrAndPort[16];
            portLo = addrAndPort[17];
        }
        else if (atyp == 0x03)
        {
            byte[] lenBuf = new byte[1];
            await clientStream.ReadExactlyAsync(lenBuf, token).ConfigureAwait(false);
            byte domainLen = lenBuf[0];
            if (domainLen == 0)
            {
                byte[] unsupportedReply = new byte[] { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                await clientStream.WriteAsync(unsupportedReply, token).ConfigureAwait(false);
                await clientStream.FlushAsync(token).ConfigureAwait(false);
                return null;
            }

            addrAndPort = new byte[domainLen + 2];
            await clientStream.ReadExactlyAsync(addrAndPort, token).ConfigureAwait(false);
            domain = Encoding.ASCII.GetString(addrAndPort, 0, domainLen);
            portHi = addrAndPort[domainLen];
            portLo = addrAndPort[domainLen + 1];
        }
        else
        {
            byte[] unsupportedReply = new byte[] { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
            await clientStream.WriteAsync(unsupportedReply, token).ConfigureAwait(false);
            await clientStream.FlushAsync(token).ConfigureAwait(false);
            return null;
        }

        var upCfg = GetUpstreamSnapshot();
        int backendPort = upCfg.Port;
        if (backendPort <= 0)
        {
            byte[] failReply = new byte[] { 0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
            await clientStream.WriteAsync(failReply, token).ConfigureAwait(false);
            await clientStream.FlushAsync(token).ConfigureAwait(false);
            return null;
        }

        Interlocked.Increment(ref _totalConnections);

        if (upCfg.Mode != UpstreamMode.LocalByeDpi && upCfg.Mode != UpstreamMode.LocalTimedFragment && cmd == 0x01)
        {
            string targetHost = atyp == 0x03 && domain is not null
                ? domain
                : atyp == 0x01
                    ? new IPAddress(addrAndPort.AsSpan(0, 4)).ToString()
                    : new IPAddress(addrAndPort.AsSpan(0, 16)).ToString();
            ushort targetPort = (ushort)((portHi << 8) | portLo);

            try
            {
                TcpClient? customUp = upCfg.Mode == UpstreamMode.CustomSocks5
                    ? await ConnectToCustomSocks5Async(upCfg.Host, upCfg.Port, upCfg.User, upCfg.Pass, BuildCustomTargetRequest(atyp, domain, addrAndPort, portHi, portLo), token).ConfigureAwait(false)
                    : await ConnectToCustomHttpAsync(upCfg.Host, upCfg.Port, upCfg.User, upCfg.Pass, targetHost, targetPort, token).ConfigureAwait(false);

                if (customUp is not null)
                {
                    byte[] okReply = new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                    await clientStream.WriteAsync(okReply, token).ConfigureAwait(false);
                    await clientStream.FlushAsync(token).ConfigureAwait(false);
                    return customUp;
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                throw;
            }
            catch { }

            await WriteSocks5ErrorAsync(clientStream, 0x05, token).ConfigureAwait(false);
            return null;
        }

        if (upCfg.Mode == UpstreamMode.LocalTimedFragment && cmd == 0x01)
        {
            ushort targetPort = (ushort)((portHi << 8) | portLo);
            if (atyp == 0x01)
            {
                var rawIpv4 = new IPAddress(addrAndPort.AsSpan(0, 4));
                if (CleanDnsService.IsKnownIspBlockIp(rawIpv4))
                {
                    await WriteSocks5ErrorAsync(clientStream, 0x04, token).ConfigureAwait(false);
                    return null;
                }
                if (_telegramProxy is { ShouldProxyDirect: true } && TelegramMtProxyService.IsTelegramTarget(rawIpv4, targetPort))
                {
                    await clientStream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, token).ConfigureAwait(false);
                    await clientStream.FlushAsync(token).ConfigureAwait(false);
                    await _telegramProxy.HandleClientStreamAsync(clientStream, rawIpv4, targetPort, token).ConfigureAwait(false);
                    return null;
                }
                return await ConnectTimedFragmentIpAsync(clientStream, rawIpv4, targetPort, upCfg.FragmentMode, token).ConfigureAwait(false);
            }
            if (atyp == 0x04)
            {
                var rawIpv6 = new IPAddress(addrAndPort.AsSpan(0, 16));
                if (CleanDnsService.IsKnownIspBlockIp(rawIpv6))
                {
                    await WriteSocks5ErrorAsync(clientStream, 0x04, token).ConfigureAwait(false);
                    return null;
                }
                if (_telegramProxy is { ShouldProxyDirect: true } && TelegramMtProxyService.IsTelegramTarget(rawIpv6, targetPort))
                {
                    await clientStream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, token).ConfigureAwait(false);
                    await clientStream.FlushAsync(token).ConfigureAwait(false);
                    await _telegramProxy.HandleClientStreamAsync(clientStream, rawIpv6, targetPort, token).ConfigureAwait(false);
                    return null;
                }
                return await ConnectTimedFragmentIpAsync(clientStream, rawIpv6, targetPort, upCfg.FragmentMode, token).ConfigureAwait(false);
            }
            if (atyp == 0x03 && domain is not null)
            {
                return await ConnectTimedFragmentDomainAsync(clientStream, domain, targetPort, upCfg.FragmentMode, isSocks5: true, token).ConfigureAwait(false);
            }
            await WriteSocks5ErrorAsync(clientStream, 0x08, token).ConfigureAwait(false);
            return null;
        }

        if (cmd == 0x01 && atyp == 0x03 && domain is not null)
        {
            try
            {
                (TcpClient? upstream, byte[]? socksReply) = await ConnectBackendWithFailoverAsync(
                    domain,
                    (ushort)((portHi << 8) | portLo),
                    cmd,
                    rsv,
                    backendPort,
                    token).ConfigureAwait(false);

                if (upstream is not null && socksReply is not null)
                {
                    await clientStream.WriteAsync(socksReply, token).ConfigureAwait(false);
                    await clientStream.FlushAsync(token).ConfigureAwait(false);
                    return upstream;
                }

                if (clientStream.CanWrite)
                {
                    byte[] failureReply = socksReply is { Length: >= 4 }
                        ? socksReply
                        : new byte[] { 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                    await clientStream.WriteAsync(failureReply, token).ConfigureAwait(false);
                    await clientStream.FlushAsync(token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
            }
            catch (Exception)
            {
            }

            return null;
        }

        byte[] forwardedRequest;
        if (atyp == 0x01)
        {
            var rawIpv4 = new IPAddress(addrAndPort.AsSpan(0, 4));
            if (cmd == 0x01 && CleanDnsService.IsKnownIspBlockIp(rawIpv4))
            {
                await WriteSocks5ErrorAsync(clientStream, 0x04, token).ConfigureAwait(false);
                return null;
            }

            ushort rawPort = (ushort)((portHi << 8) | portLo);
            if (cmd == 0x01 && upCfg.Mode == UpstreamMode.LocalByeDpi && _telegramProxy is { ShouldProxyDirect: true } && TelegramMtProxyService.IsTelegramTarget(rawIpv4, rawPort))
            {
                byte[] okReply = new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                await clientStream.WriteAsync(okReply, token).ConfigureAwait(false);
                await clientStream.FlushAsync(token).ConfigureAwait(false);
                await _telegramProxy.HandleClientStreamAsync(clientStream, rawIpv4, rawPort, token).ConfigureAwait(false);
                return null;
            }

            forwardedRequest = new byte[4 + 6];
            forwardedRequest[0] = 0x05;
            forwardedRequest[1] = cmd;
            forwardedRequest[2] = rsv;
            forwardedRequest[3] = 0x01;
            Buffer.BlockCopy(addrAndPort, 0, forwardedRequest, 4, 6);
        }
        else if (atyp == 0x04)
        {
            var rawIpv6 = new IPAddress(addrAndPort.AsSpan(0, 16));
            if (cmd == 0x01 && CleanDnsService.IsKnownIspBlockIp(rawIpv6))
            {
                await WriteSocks5ErrorAsync(clientStream, 0x04, token).ConfigureAwait(false);
                return null;
            }

            ushort rawPort = (ushort)((portHi << 8) | portLo);
            if (cmd == 0x01 && upCfg.Mode == UpstreamMode.LocalByeDpi && _telegramProxy is { ShouldProxyDirect: true } && TelegramMtProxyService.IsTelegramTarget(rawIpv6, rawPort))
            {
                byte[] okReply = new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                await clientStream.WriteAsync(okReply, token).ConfigureAwait(false);
                await clientStream.FlushAsync(token).ConfigureAwait(false);
                await _telegramProxy.HandleClientStreamAsync(clientStream, rawIpv6, rawPort, token).ConfigureAwait(false);
                return null;
            }

            forwardedRequest = new byte[4 + 18];
            forwardedRequest[0] = 0x05;
            forwardedRequest[1] = cmd;
            forwardedRequest[2] = rsv;
            forwardedRequest[3] = 0x04;
            Buffer.BlockCopy(addrAndPort, 0, forwardedRequest, 4, 18);
        }
        else
        {
            forwardedRequest = new byte[4 + 1 + addrAndPort.Length];
            forwardedRequest[0] = 0x05;
            forwardedRequest[1] = cmd;
            forwardedRequest[2] = rsv;
            forwardedRequest[3] = 0x03;
            forwardedRequest[4] = (byte)(addrAndPort.Length - 2);
            Buffer.BlockCopy(addrAndPort, 0, forwardedRequest, 5, addrAndPort.Length);
        }

        try
        {
            return await ConnectToBackendSocksAsync(backendPort, forwardedRequest, token).ConfigureAwait(false);
        }
        catch (Exception)
        {
            try
            {
                if (clientStream.CanWrite)
                {
                    byte[] connRefused = new byte[] { 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                    await clientStream.WriteAsync(connRefused, token).ConfigureAwait(false);
                    await clientStream.FlushAsync(token).ConfigureAwait(false);
                }
            }
            catch (Exception)
            {
            }

            return null;
        }
    }

    private static bool IsHttpMethodStart(byte firstByte) =>
        firstByte is (byte)'C' or (byte)'G' or (byte)'H' or (byte)'P' or (byte)'D' or (byte)'O';

    private async Task<TcpClient?> HandleHttpHandshakeAsync(NetworkStream clientStream, byte[] initialTwoBytes, CancellationToken token)
    {
        byte[] headerBuffer = new byte[16384];
        headerBuffer[0] = initialTwoBytes[0];
        headerBuffer[1] = initialTwoBytes[1];
        int totalLen = 2;
        int terminatorIdx = -1;

        while (totalLen < headerBuffer.Length)
        {
            int read = await clientStream.ReadAsync(headerBuffer.AsMemory(totalLen, headerBuffer.Length - totalLen), token).ConfigureAwait(false);
            if (read == 0)
            {
                return null;
            }

            totalLen += read;
            terminatorIdx = headerBuffer.AsSpan(0, totalLen).IndexOf("\r\n\r\n"u8);
            if (terminatorIdx >= 0)
            {
                break;
            }
        }

        if (terminatorIdx < 0)
        {
            await WriteHttpErrorAsync(clientStream, "431 Request Header Fields Too Large", token).ConfigureAwait(false);
            return null;
        }

        int headerEnd = terminatorIdx + 4;
        string headerText = Encoding.ASCII.GetString(headerBuffer, 0, terminatorIdx);
        int lineEnd = headerText.IndexOf("\r\n", StringComparison.Ordinal);
        string requestLine = lineEnd >= 0 ? headerText[..lineEnd] : headerText;
        string[] parts = requestLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3)
        {
            await WriteHttpErrorAsync(clientStream, "400 Bad Request", token).ConfigureAwait(false);
            return null;
        }

        string method = parts[0].ToUpperInvariant();
        string target = parts[1];
        string httpVersion = parts[2];
        bool isConnect = method == "CONNECT";

        string host;
        ushort port;
        string? rewrittenRequest = null;

        if (isConnect)
        {
            if (!TryParseHostPort(target, out host, out port))
            {
                await WriteHttpErrorAsync(clientStream, "400 Bad Request", token).ConfigureAwait(false);
                return null;
            }
        }
        else if (TryBuildForwardHttpRequest(method, target, httpVersion, lineEnd >= 0 ? headerText[(lineEnd + 2)..] : string.Empty, out host, out port, out rewrittenRequest))
        {
        }
        else
        {
            await WriteHttpErrorAsync(clientStream, "400 Bad Request", token).ConfigureAwait(false);
            return null;
        }

        var upCfg = GetUpstreamSnapshot();
        int backendPort = upCfg.Port;
        if (backendPort <= 0)
        {
            await WriteHttpErrorAsync(clientStream, "502 Bad Gateway", token).ConfigureAwait(false);
            return null;
        }

        Interlocked.Increment(ref _totalConnections);

        TcpClient? upstream = null;
        try
        {
            if (upCfg.Mode == UpstreamMode.LocalTimedFragment)
            {
                if (isConnect && IPAddress.TryParse(host, out var literalFrag) && _telegramProxy is { ShouldProxyDirect: true } && TelegramMtProxyService.IsTelegramTarget(literalFrag, port))
                {
                    byte[] establishedTg = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                    await clientStream.WriteAsync(establishedTg, token).ConfigureAwait(false);
                    await clientStream.FlushAsync(token).ConfigureAwait(false);
                    await _telegramProxy.HandleClientStreamAsync(clientStream, literalFrag, port, token).ConfigureAwait(false);
                    return null;
                }

                upstream = await ConnectDirectWithFailoverAsync(host, port, token).ConfigureAwait(false);
                if (upstream is null)
                {
                    await WriteHttpErrorAsync(clientStream, "502 Bad Gateway", token).ConfigureAwait(false);
                    return null;
                }

                var fragStream = upstream.GetStream();
                if (isConnect)
                {
                    byte[] established = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                    await clientStream.WriteAsync(established, token).ConfigureAwait(false);
                    await clientStream.FlushAsync(token).ConfigureAwait(false);
                    if (totalLen > headerEnd)
                    {
                        await TimedTlsFragmenter.WriteInitialPayloadAsync(fragStream, headerBuffer[headerEnd..totalLen], upCfg.FragmentMode, token).ConfigureAwait(false);
                    }
                    else
                    {
                        byte[]? first = await ReadInitialChunkAsync(clientStream, token).ConfigureAwait(false);
                        if (first is { Length: > 0 })
                        {
                            await TimedTlsFragmenter.WriteInitialPayloadAsync(fragStream, first, upCfg.FragmentMode, token).ConfigureAwait(false);
                        }
                    }
                }
                else if (rewrittenRequest is not null)
                {
                    byte[] forwardHeaderBytes = Encoding.ASCII.GetBytes(rewrittenRequest);
                    await TimedTlsFragmenter.WriteInitialPayloadAsync(fragStream, forwardHeaderBytes, upCfg.FragmentMode, token).ConfigureAwait(false);
                    if (totalLen > headerEnd)
                    {
                        await fragStream.WriteAsync(headerBuffer.AsMemory(headerEnd, totalLen - headerEnd), token).ConfigureAwait(false);
                        await fragStream.FlushAsync(token).ConfigureAwait(false);
                    }
                }
                return upstream;
            }

            if (upCfg.Mode == UpstreamMode.CustomSocks5)
            {
                byte[] domReq = BuildSocks5DomainRequest(0x01, 0x00, host, (byte)(port >> 8), (byte)(port & 0xFF));
                upstream = await ConnectToCustomSocks5Async(upCfg.Host, upCfg.Port, upCfg.User, upCfg.Pass, domReq, token).ConfigureAwait(false);
            }
            else if (upCfg.Mode == UpstreamMode.CustomHttp)
            {
                upstream = await ConnectToCustomHttpAsync(upCfg.Host, upCfg.Port, upCfg.User, upCfg.Pass, host, port, token).ConfigureAwait(false);
            }
            else
            {
                if (isConnect && IPAddress.TryParse(host, out var literalTarget) && _telegramProxy is { ShouldProxyDirect: true } && TelegramMtProxyService.IsTelegramTarget(literalTarget, port))
                {
                    byte[] establishedTg = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                    await clientStream.WriteAsync(establishedTg, token).ConfigureAwait(false);
                    await clientStream.FlushAsync(token).ConfigureAwait(false);
                    await _telegramProxy.HandleClientStreamAsync(clientStream, literalTarget, port, token).ConfigureAwait(false);
                    return null;
                }
                (upstream, _) = await ConnectBackendWithFailoverAsync(host, port, 0x01, 0x00, backendPort, token).ConfigureAwait(false);
            }
            if (upstream is null)
            {
                await WriteHttpErrorAsync(clientStream, "502 Bad Gateway", token).ConfigureAwait(false);
                return null;
            }

            var upstreamStream = upstream.GetStream();

            if (isConnect)
            {
                byte[] established = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                await clientStream.WriteAsync(established, token).ConfigureAwait(false);
                await clientStream.FlushAsync(token).ConfigureAwait(false);
            }
            else if (rewrittenRequest is not null)
            {
                byte[] forwardHeaderBytes = Encoding.ASCII.GetBytes(rewrittenRequest);
                await upstreamStream.WriteAsync(forwardHeaderBytes, token).ConfigureAwait(false);
            }

            if (totalLen > headerEnd)
            {
                await upstreamStream.WriteAsync(headerBuffer.AsMemory(headerEnd, totalLen - headerEnd), token).ConfigureAwait(false);
            }

            if (!isConnect || totalLen > headerEnd)
            {
                await upstreamStream.FlushAsync(token).ConfigureAwait(false);
            }

            return upstream;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            upstream?.Dispose();
            return null;
        }
        catch (Exception)
        {
            upstream?.Dispose();
            try
            {
                if (clientStream.CanWrite)
                {
                    await WriteHttpErrorAsync(clientStream, "502 Bad Gateway", token).ConfigureAwait(false);
                }
            }
            catch (Exception)
            {
            }

            return null;
        }
    }

    private static bool TryBuildForwardHttpRequest(
        string method,
        string target,
        string httpVersion,
        string rawHeaders,
        out string host,
        out ushort port,
        out string rewrittenRequest)
    {
        host = string.Empty;
        port = 80;
        rewrittenRequest = string.Empty;

        if (method is not ("GET" or "HEAD" or "POST" or "PUT" or "DELETE" or "OPTIONS" or "PATCH"))
        {
            return false;
        }

        string relativePath = "/";
        if (Uri.TryCreate(target, UriKind.Absolute, out var uri) && uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
        {
            host = uri.Host;
            port = uri.Port > 0 ? (ushort)uri.Port : (ushort)80;
            relativePath = string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery;
        }
        else if (target.StartsWith('/'))
        {
            relativePath = target;
        }
        else
        {
            return false;
        }

        var sb = new StringBuilder();
        sb.Append(method).Append(' ').Append(relativePath).Append(' ').Append(httpVersion).Append("\r\n");

        string? hostHeaderAuthority = null;
        if (!string.IsNullOrEmpty(rawHeaders))
        {
            foreach (string line in rawHeaders.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
            {
                int colon = line.IndexOf(':');
                if (colon <= 0) continue;

                string name = line[..colon].Trim();
                string value = line[(colon + 1)..].Trim();

                if (name.Equals("Host", StringComparison.OrdinalIgnoreCase))
                {
                    hostHeaderAuthority = value;
                }

                if (name.Equals("Proxy-Connection", StringComparison.OrdinalIgnoreCase))
                {
                    sb.Append("Connection: close\r\n");
                    continue;
                }

                sb.Append(line).Append("\r\n");
            }
        }

        if (string.IsNullOrEmpty(host))
        {
            if (string.IsNullOrWhiteSpace(hostHeaderAuthority))
            {
                return false;
            }

            if (TryParseHostPort(hostHeaderAuthority, out string parsedHost, out ushort parsedPort))
            {
                host = parsedHost;
                port = parsedPort;
            }
            else
            {
                host = hostHeaderAuthority.Trim();
                port = 80;
            }
        }

        sb.Append("\r\n");
        rewrittenRequest = sb.ToString();
        return !string.IsNullOrEmpty(host);
    }

    private async Task<TcpClient?> ConnectTimedFragmentDomainAsync(
        NetworkStream clientStream,
        string host,
        ushort port,
        TlsFragmentMode mode,
        bool isSocks5,
        CancellationToken token)
    {
        TcpClient? upstream = await ConnectDirectWithFailoverAsync(host, port, token).ConfigureAwait(false);
        if (upstream is null)
        {
            if (isSocks5)
            {
                await WriteSocks5ErrorAsync(clientStream, 0x05, token).ConfigureAwait(false);
            }
            return null;
        }

        try
        {
            await clientStream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, token).ConfigureAwait(false);
            await clientStream.FlushAsync(token).ConfigureAwait(false);
            byte[]? first = await ReadInitialChunkAsync(clientStream, token).ConfigureAwait(false);
            if (first is { Length: > 0 })
            {
                await TimedTlsFragmenter.WriteInitialPayloadAsync(upstream.GetStream(), first, mode, token).ConfigureAwait(false);
            }
            return upstream;
        }
        catch
        {
            upstream.Dispose();
            return null;
        }
    }

    private async Task<TcpClient?> ConnectTimedFragmentIpAsync(
        NetworkStream clientStream,
        IPAddress targetIp,
        ushort port,
        TlsFragmentMode mode,
        CancellationToken token)
    {
        var upstream = new TcpClient(targetIp.AddressFamily) { NoDelay = true };
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
            cts.CancelAfter(BackendAttemptTimeoutMs);
            await upstream.ConnectAsync(targetIp, port, cts.Token).ConfigureAwait(false);
            await clientStream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, token).ConfigureAwait(false);
            await clientStream.FlushAsync(token).ConfigureAwait(false);
            byte[]? first = await ReadInitialChunkAsync(clientStream, token).ConfigureAwait(false);
            if (first is { Length: > 0 })
            {
                await TimedTlsFragmenter.WriteInitialPayloadAsync(upstream.GetStream(), first, mode, token).ConfigureAwait(false);
            }
            return upstream;
        }
        catch
        {
            upstream.Dispose();
            Interlocked.Increment(ref _failedConnections);
            DiagnosticTracker.RecordRelayError($"frag-ip {targetIp}:{port} failed");
            await WriteSocks5ErrorAsync(clientStream, 0x05, token).ConfigureAwait(false);
            return null;
        }
    }

    private async Task<TcpClient?> ConnectDirectWithFailoverAsync(string host, ushort port, CancellationToken token)
    {
        IPAddress[] candidates = Array.Empty<IPAddress>();
        if (IPAddress.TryParse(host, out var literalIp))
        {
            candidates = new[] { literalIp };
        }
        else
        {
            try
            {
                candidates = await _dnsService.ResolveIPv4CandidatesAsync(host, 0, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                throw;
            }
            catch { }
        }

        int tries = Math.Min(candidates.Length, MaxCandidateAttempts);
        for (int i = 0; i < tries; i++)
        {
            var ip = candidates[i];
            if (ip.AddressFamily == AddressFamily.InterNetwork && CleanDnsService.IsPoisonedOrInvalidIPv4(ip)) continue;
            var client = new TcpClient(ip.AddressFamily) { NoDelay = true };
            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            attemptCts.CancelAfter(BackendAttemptTimeoutMs);
            try
            {
                await client.ConnectAsync(ip, port, attemptCts.Token).ConfigureAwait(false);
                return client;
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                client.Dispose();
                throw;
            }
            catch (Exception ex)
            {
                client.Dispose();
                Interlocked.Increment(ref _failedConnections);
                DiagnosticTracker.RecordRelayError($"frag {host}:{port} -> {ip}: {ex.GetType().Name}");
                _dnsService.ReportIpFailure(host, ip);
            }
        }

        if (candidates.Length == 0)
        {
            var fallback = new TcpClient { NoDelay = true };
            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            attemptCts.CancelAfter(BackendAttemptTimeoutMs);
            try
            {
                await fallback.ConnectAsync(host, port, attemptCts.Token).ConfigureAwait(false);
                return fallback;
            }
            catch
            {
                fallback.Dispose();
                Interlocked.Increment(ref _failedConnections);
            }
        }

        return null;
    }

    private static async Task<byte[]?> ReadInitialChunkAsync(NetworkStream stream, CancellationToken token)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
        cts.CancelAfter(2000);
        try
        {
            byte[] buf = new byte[4096];
            int n = await stream.ReadAsync(buf, cts.Token).ConfigureAwait(false);
            return n > 0 ? buf[..n] : null;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private async Task<(TcpClient? Upstream, byte[]? Socks5Reply)> ConnectBackendWithFailoverAsync(
        string host,
        ushort port,
        byte cmd,
        byte rsv,
        int backendPort,
        CancellationToken token)
    {
        byte portHi = (byte)(port >> 8);
        byte portLo = (byte)(port & 0xFF);
        bool isDirectIpv4 = IPAddress.TryParse(host, out var directIp) && directIp.AddressFamily == AddressFamily.InterNetwork;

        IPAddress[] candidates = await _dnsService.ResolveIPv4CandidatesAsync(host, backendPort, token).ConfigureAwait(false);
        var attempts = new List<(IPAddress? Ip, byte[] Request)>(MaxCandidateAttempts + 1);

        int count = Math.Min(candidates.Length, MaxCandidateAttempts);
        for (int i = 0; i < count; i++)
        {
            IPAddress ip = candidates[i];
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                attempts.Add((ip, BuildSocks5IpRequest(cmd, rsv, ip, portHi, portLo)));
            }
        }

        if (!isDirectIpv4)
        {
            attempts.Add((null, BuildSocks5DomainRequest(cmd, rsv, host, portHi, portLo)));
        }

        byte[]? lastReply = null;
        for (int i = 0; i < attempts.Count; i++)
        {
            token.ThrowIfCancellationRequested();
            var (candidateIp, requestBytes) = attempts[i];
            TcpClient? upstream = null;
            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            attemptCts.CancelAfter(BackendAttemptTimeoutMs);

            try
            {
                upstream = await ConnectToBackendSocksAsync(backendPort, requestBytes, attemptCts.Token).ConfigureAwait(false);
                byte[]? replyBytes = await ReadSocks5ConnectReplyBytesAsync(upstream.GetStream(), attemptCts.Token).ConfigureAwait(false);
                if (replyBytes is { Length: >= 4 } && replyBytes[0] == 0x05 && replyBytes[1] == 0x00)
                {
                    return (upstream, replyBytes);
                }

                lastReply = replyBytes;
                upstream.Dispose();
                if (candidateIp is not null)
                {
                    _dnsService.ReportIpFailure(host, candidateIp);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                upstream?.Dispose();
                throw;
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException or InvalidOperationException)
            {
                upstream?.Dispose();
                Interlocked.Increment(ref _failedConnections);
                DiagnosticTracker.RecordRelayError($"backend {host}:{port} -> {ex.GetType().Name}: {ex.Message}");
                if (candidateIp is not null)
                {
                    _dnsService.ReportIpFailure(host, candidateIp);
                }
            }
        }

        return (null, lastReply);
    }

    private static byte[] BuildSocks5IpRequest(byte cmd, byte rsv, IPAddress ip, byte portHi, byte portLo)
    {
        Span<byte> ipBytes = stackalloc byte[4];
        ip.TryWriteBytes(ipBytes, out _);
        return new byte[]
        {
            0x05,
            cmd,
            rsv,
            0x01,
            ipBytes[0],
            ipBytes[1],
            ipBytes[2],
            ipBytes[3],
            portHi,
            portLo
        };
    }

    private static byte[] BuildSocks5DomainRequest(byte cmd, byte rsv, string host, byte portHi, byte portLo)
    {
        byte[] hostBytes = Encoding.ASCII.GetBytes(host);
        int hostLen = Math.Min(hostBytes.Length, 255);
        byte[] request = new byte[4 + 1 + hostLen + 2];
        request[0] = 0x05;
        request[1] = cmd;
        request[2] = rsv;
        request[3] = 0x03;
        request[4] = (byte)hostLen;
        Buffer.BlockCopy(hostBytes, 0, request, 5, hostLen);
        request[5 + hostLen] = portHi;
        request[6 + hostLen] = portLo;
        return request;
    }

    private static byte[] BuildCustomTargetRequest(byte atyp, string? domain, byte[] addrAndPort, byte portHi, byte portLo)
    {
        if (atyp == 0x03 && domain is not null)
        {
            return BuildSocks5DomainRequest(0x01, 0x00, domain, portHi, portLo);
        }
        byte[] req = new byte[4 + addrAndPort.Length];
        req[0] = 0x05;
        req[1] = 0x01;
        req[2] = 0x00;
        req[3] = atyp;
        Buffer.BlockCopy(addrAndPort, 0, req, 4, addrAndPort.Length);
        return req;
    }

    private static async Task<TcpClient?> ConnectToCustomSocks5Async(
        string proxyHost,
        int proxyPort,
        string? username,
        string? password,
        byte[] targetRequest,
        CancellationToken token)
    {
        var upstream = new TcpClient { NoDelay = true };
        try
        {
            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            attemptCts.CancelAfter(BackendAttemptTimeoutMs);
            var ct = attemptCts.Token;

            await upstream.ConnectAsync(proxyHost, proxyPort, ct).ConfigureAwait(false);
            var stream = upstream.GetStream();

            bool hasCreds = !string.IsNullOrEmpty(username);
            byte[] greeting = hasCreds ? new byte[] { 0x05, 0x02, 0x00, 0x02 } : new byte[] { 0x05, 0x01, 0x00 };
            await stream.WriteAsync(greeting, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);

            byte[] choice = new byte[2];
            await stream.ReadExactlyAsync(choice, ct).ConfigureAwait(false);
            if (choice[0] != 0x05)
            {
                upstream.Dispose();
                return null;
            }

            if (choice[1] == 0x02 && hasCreds)
            {
                byte[] uBytes = Encoding.UTF8.GetBytes(username!);
                byte[] pBytes = Encoding.UTF8.GetBytes(password ?? string.Empty);
                if (uBytes.Length > 255 || pBytes.Length > 255)
                {
                    upstream.Dispose();
                    return null;
                }
                byte[] auth = new byte[3 + uBytes.Length + pBytes.Length];
                auth[0] = 0x01;
                auth[1] = (byte)uBytes.Length;
                Buffer.BlockCopy(uBytes, 0, auth, 2, uBytes.Length);
                auth[2 + uBytes.Length] = (byte)pBytes.Length;
                Buffer.BlockCopy(pBytes, 0, auth, 3 + uBytes.Length, pBytes.Length);
                await stream.WriteAsync(auth, ct).ConfigureAwait(false);
                await stream.FlushAsync(ct).ConfigureAwait(false);

                byte[] authResp = new byte[2];
                await stream.ReadExactlyAsync(authResp, ct).ConfigureAwait(false);
                if (authResp[0] != 0x01 || authResp[1] != 0x00)
                {
                    upstream.Dispose();
                    return null;
                }
            }
            else if (choice[1] != 0x00)
            {
                upstream.Dispose();
                return null;
            }

            await stream.WriteAsync(targetRequest, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);

            byte[]? reply = await ReadSocks5ConnectReplyBytesAsync(stream, ct).ConfigureAwait(false);
            if (reply is { Length: >= 4 } && reply[0] == 0x05 && reply[1] == 0x00)
            {
                return upstream;
            }

            upstream.Dispose();
            return null;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            upstream.Dispose();
            throw;
        }
        catch
        {
            upstream.Dispose();
            return null;
        }
    }

    private static async Task<TcpClient?> ConnectToCustomHttpAsync(
        string proxyHost,
        int proxyPort,
        string? username,
        string? password,
        string targetHost,
        ushort targetPort,
        CancellationToken token)
    {
        var upstream = new TcpClient { NoDelay = true };
        try
        {
            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            attemptCts.CancelAfter(BackendAttemptTimeoutMs);
            var ct = attemptCts.Token;

            await upstream.ConnectAsync(proxyHost, proxyPort, ct).ConfigureAwait(false);
            var stream = upstream.GetStream();

            string authority = targetHost.Contains(':') && !targetHost.StartsWith('[')
                ? $"[{targetHost}]:{targetPort}"
                : $"{targetHost}:{targetPort}";
            var sb = new StringBuilder();
            sb.Append($"CONNECT {authority} HTTP/1.1\r\n");
            sb.Append($"Host: {authority}\r\n");
            if (!string.IsNullOrEmpty(username))
            {
                string raw = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{username}:{password ?? string.Empty}"));
                sb.Append($"Proxy-Authorization: Basic {raw}\r\n");
            }
            sb.Append("\r\n");

            byte[] reqBytes = Encoding.ASCII.GetBytes(sb.ToString());
            await stream.WriteAsync(reqBytes, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);

            byte[] buf = new byte[4096];
            int total = 0;
            while (total < buf.Length)
            {
                int n = await stream.ReadAsync(buf.AsMemory(total, 1), ct).ConfigureAwait(false);
                if (n == 0)
                {
                    upstream.Dispose();
                    return null;
                }
                total++;
                if (total >= 4 && buf[total - 4] == '\r' && buf[total - 3] == '\n' && buf[total - 2] == '\r' && buf[total - 1] == '\n')
                {
                    break;
                }
            }

            string statusLine = Encoding.ASCII.GetString(buf, 0, total).Split("\r\n", 2)[0];
            string[] parts = statusLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 && int.TryParse(parts[1], out int code) && code is >= 200 and <= 299)
            {
                return upstream;
            }

            upstream.Dispose();
            return null;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            upstream.Dispose();
            throw;
        }
        catch
        {
            upstream.Dispose();
            return null;
        }
    }

    private static async Task<TcpClient> ConnectToBackendSocksAsync(int backendPort, byte[] forwardedRequest, CancellationToken token)
    {
        var upstream = new TcpClient { NoDelay = true };
        try
        {
            await upstream.ConnectAsync(IPAddress.Loopback, backendPort, token).ConfigureAwait(false);
            var upstreamStream = upstream.GetStream();

            byte[] upstreamGreeting = new byte[] { 0x05, 0x01, 0x00 };
            await upstreamStream.WriteAsync(upstreamGreeting, token).ConfigureAwait(false);
            await upstreamStream.FlushAsync(token).ConfigureAwait(false);

            byte[] upstreamChoice = new byte[2];
            await upstreamStream.ReadExactlyAsync(upstreamChoice, token).ConfigureAwait(false);
            if (upstreamChoice[0] != 0x05 || upstreamChoice[1] != 0x00)
            {
                throw new InvalidOperationException("Upstream SOCKS5 handshake rejected.");
            }

            await upstreamStream.WriteAsync(forwardedRequest, token).ConfigureAwait(false);
            await upstreamStream.FlushAsync(token).ConfigureAwait(false);
            return upstream;
        }
        catch
        {
            upstream.Dispose();
            throw;
        }
    }

    private static async Task<byte[]?> ReadSocks5ConnectReplyBytesAsync(NetworkStream upstreamStream, CancellationToken token)
    {
        byte[] replyHeader = new byte[4];
        await upstreamStream.ReadExactlyAsync(replyHeader, token).ConfigureAwait(false);
        byte atyp = replyHeader[3];

        if (atyp == 0x01)
        {
            byte[] full = new byte[4 + 6];
            Buffer.BlockCopy(replyHeader, 0, full, 0, 4);
            await upstreamStream.ReadExactlyAsync(full.AsMemory(4, 6), token).ConfigureAwait(false);
            return full;
        }

        if (atyp == 0x04)
        {
            byte[] full = new byte[4 + 18];
            Buffer.BlockCopy(replyHeader, 0, full, 0, 4);
            await upstreamStream.ReadExactlyAsync(full.AsMemory(4, 18), token).ConfigureAwait(false);
            return full;
        }

        if (atyp == 0x03)
        {
            byte[] lenBuf = new byte[1];
            await upstreamStream.ReadExactlyAsync(lenBuf, token).ConfigureAwait(false);
            int restLen = lenBuf[0] + 2;
            byte[] full = new byte[4 + 1 + restLen];
            Buffer.BlockCopy(replyHeader, 0, full, 0, 4);
            full[4] = lenBuf[0];
            await upstreamStream.ReadExactlyAsync(full.AsMemory(5, restLen), token).ConfigureAwait(false);
            return full;
        }

        return null;
    }

    private static bool TryParseHostPort(string authority, out string host, out ushort port)
    {
        host = string.Empty;
        port = 0;

        if (string.IsNullOrWhiteSpace(authority))
        {
            return false;
        }

        if (authority.StartsWith('['))
        {
            int closeIdx = authority.IndexOf(']');
            if (closeIdx <= 1)
            {
                return false;
            }

            host = authority[1..closeIdx];
            if (closeIdx + 1 >= authority.Length)
            {
                port = 443;
                return true;
            }

            if (authority[closeIdx + 1] != ':')
            {
                return false;
            }

            return ushort.TryParse(authority[(closeIdx + 2)..], out port) && port > 0;
        }

        int colonIdx = authority.LastIndexOf(':');
        if (colonIdx <= 0 || colonIdx == authority.Length - 1)
        {
            return false;
        }

        host = authority[..colonIdx].Trim();
        if (string.IsNullOrEmpty(host))
        {
            return false;
        }

        return ushort.TryParse(authority[(colonIdx + 1)..], out port) && port > 0;
    }

    private static async Task WriteSocks5ErrorAsync(NetworkStream clientStream, byte replyCode, CancellationToken token)
    {
        try
        {
            if (clientStream.CanWrite)
            {
                byte[] reply = new byte[] { 0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                await clientStream.WriteAsync(reply, token).ConfigureAwait(false);
                await clientStream.FlushAsync(token).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
        }
    }

    private static async Task WriteHttpErrorAsync(NetworkStream clientStream, string statusLine, CancellationToken token)
    {
        byte[] bytes = Encoding.ASCII.GetBytes($"HTTP/1.1 {statusLine}\r\nConnection: close\r\n\r\n");
        await clientStream.WriteAsync(bytes, token).ConfigureAwait(false);
        await clientStream.FlushAsync(token).ConfigureAwait(false);
    }

    private static async Task PumpAsync(TcpClient src, TcpClient dst, CancellationTokenSource relayCts, CancellationToken token)
    {
        bool normalEof = false;
        try
        {
            await src.GetStream().CopyToAsync(dst.GetStream(), token).ConfigureAwait(false);
            normalEof = true;
        }
        catch (Exception)
        {
        }
        finally
        {
            try
            {
                if (dst.Connected)
                {
                    dst.Client.Shutdown(SocketShutdown.Send);
                }
            }
            catch (Exception)
            {
            }

            if (!normalEof)
            {
                try
                {
                    relayCts.Cancel();
                }
                catch (Exception)
                {
                }
            }
        }
    }
}
