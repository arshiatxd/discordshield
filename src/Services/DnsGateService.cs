namespace DiscordTunnel.Services;

using System;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

public sealed class DnsGateService : IDisposable
{
    private const string CaptureFilter =
        "outbound and !impostor and !loopback and (ip or ipv6) and udp and udp.DstPort == 53";

    private const int WinDivertLayerNetwork = 0;
    private const int WinDivertShutdownBoth = 3;
    private const int PacketBufferSize = 4096;
    private const int AddressBufferSize = 80;
    private const int MaxConcurrentLookups = 64;
    private const byte AddrFlagOutbound = 0x02;
    private const byte AddrFlagsChecksums = 0xE0;

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate IntPtr WinDivertOpenDelegate(
        [MarshalAs(UnmanagedType.LPStr)] string filter,
        int layer,
        short priority,
        ulong flags);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private delegate bool WinDivertRecvDelegate(
        IntPtr handle,
        IntPtr pPacket,
        uint packetLen,
        out uint pRecvLen,
        IntPtr pAddr);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private delegate bool WinDivertSendDelegate(
        IntPtr handle,
        IntPtr pPacket,
        uint packetLen,
        out uint pSendLen,
        IntPtr pAddr);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate uint WinDivertHelperCalcChecksumsDelegate(
        IntPtr pPacket,
        uint packetLen,
        IntPtr pAddr,
        ulong flags);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private delegate bool WinDivertShutdownDelegate(IntPtr handle, int how);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private delegate bool WinDivertCloseDelegate(IntPtr handle);

    private readonly CleanDnsService _dnsService;
    private readonly object _syncRoot = new();
    private readonly object _sendLock = new();
    private readonly SemaphoreSlim _lookupGate = new(MaxConcurrentLookups, MaxConcurrentLookups);

    private IntPtr _moduleHandle;
    private WinDivertOpenDelegate? _winDivertOpen;
    private WinDivertRecvDelegate? _winDivertRecv;
    private WinDivertSendDelegate? _winDivertSend;
    private WinDivertHelperCalcChecksumsDelegate? _winDivertCalcChecksums;
    private WinDivertShutdownDelegate? _winDivertShutdown;
    private WinDivertCloseDelegate? _winDivertClose;

    private IntPtr _divertHandle = new(-1);
    private CancellationTokenSource? _cts;
    private Thread? _workerThread;
    private int _backendSocksPort;
    private long _interceptedQueries;
    private long _answeredQueries;
    private int _lastErrorCode;
    private bool _isActive;
    private bool _disposed;

    public DnsGateService(CleanDnsService dnsService)
    {
        _dnsService = dnsService ?? throw new ArgumentNullException(nameof(dnsService));
    }

    public bool IsActive => Volatile.Read(ref _isActive);

    public long InterceptedQueries => Interlocked.Read(ref _interceptedQueries);

    public long AnsweredQueries => Interlocked.Read(ref _answeredQueries);

    public int LastErrorCode => Volatile.Read(ref _lastErrorCode);

    public int BackendSocksPort
    {
        get => Volatile.Read(ref _backendSocksPort);
        set => Volatile.Write(ref _backendSocksPort, value);
    }

    public bool Start(string coreDir, int backendSocksPort)
    {
        lock (_syncRoot)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            StopCore();
            Volatile.Write(ref _lastErrorCode, 0);
            Volatile.Write(ref _backendSocksPort, backendSocksPort);

            if (!EnsureNativeLoaded(coreDir))
            {
                return false;
            }

            Interlocked.Exchange(ref _interceptedQueries, 0);
            Interlocked.Exchange(ref _answeredQueries, 0);

            IntPtr opened = OpenHandle(out int lastError);
            if (!IsValidHandle(opened))
            {
                Volatile.Write(ref _lastErrorCode, lastError);
                return false;
            }

            _divertHandle = opened;
            _cts = new CancellationTokenSource();
            var token = _cts.Token;

            _workerThread = new Thread(() => WorkerLoop(opened, token))
            {
                IsBackground = true,
                Priority = ThreadPriority.AboveNormal,
                Name = "DiscordShield-DnsGate"
            };

            Volatile.Write(ref _isActive, true);
            _workerThread.Start();
            return true;
        }
    }

    public void Stop()
    {
        lock (_syncRoot)
        {
            StopCore();
        }
    }

    public void Dispose()
    {
        lock (_syncRoot)
        {
            if (_disposed) return;
            _disposed = true;
            StopCore();
        }

        _lookupGate.Dispose();
    }

    private void StopCore()
    {
        Volatile.Write(ref _isActive, false);

        var cts = _cts;
        _cts = null;
        if (cts != null)
        {
            try { cts.Cancel(); }
            catch (ObjectDisposedException) { }
        }

        IntPtr handle = _divertHandle;
        _divertHandle = new IntPtr(-1);
        if (IsValidHandle(handle))
        {
            try { _winDivertShutdown?.Invoke(handle, WinDivertShutdownBoth); }
            catch { }

            try { _winDivertClose?.Invoke(handle); }
            catch { }
        }

        var thread = _workerThread;
        _workerThread = null;
        if (thread != null && thread != Thread.CurrentThread && thread.IsAlive)
        {
            thread.Join(1500);
        }

        cts?.Dispose();
    }

    private IntPtr OpenHandle(out int lastError)
    {
        lastError = 0;
        if (_winDivertOpen == null)
        {
            return new IntPtr(-1);
        }

        for (short priority = 530; priority <= 545; priority++)
        {
            IntPtr handle = _winDivertOpen(CaptureFilter, WinDivertLayerNetwork, priority, 0);
            if (IsValidHandle(handle))
            {
                lastError = 0;
                return handle;
            }

            int err = Marshal.GetLastWin32Error();
            if (err != 0)
            {
                lastError = err;
            }
        }

        return new IntPtr(-1);
    }

    private bool EnsureNativeLoaded(string coreDir)
    {
        if (_moduleHandle != IntPtr.Zero && _winDivertOpen != null)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(coreDir))
        {
            return false;
        }

        string dllPath = Path.Combine(coreDir, "WinDivert.dll");
        if (!File.Exists(dllPath))
        {
            return false;
        }

        if (!NativeLibrary.TryLoad(dllPath, out IntPtr handle))
        {
            return false;
        }

        if (!TryBindExport(handle, "WinDivertOpen", out _winDivertOpen)
            || !TryBindExport(handle, "WinDivertRecv", out _winDivertRecv)
            || !TryBindExport(handle, "WinDivertSend", out _winDivertSend)
            || !TryBindExport(handle, "WinDivertHelperCalcChecksums", out _winDivertCalcChecksums)
            || !TryBindExport(handle, "WinDivertShutdown", out _winDivertShutdown)
            || !TryBindExport(handle, "WinDivertClose", out _winDivertClose))
        {
            return false;
        }

        _moduleHandle = handle;
        return true;
    }

    private static bool TryBindExport<TDelegate>(IntPtr moduleHandle, string exportName, out TDelegate? del)
        where TDelegate : Delegate
    {
        del = null;
        if (!NativeLibrary.TryGetExport(moduleHandle, exportName, out IntPtr proc))
        {
            return false;
        }

        del = Marshal.GetDelegateForFunctionPointer<TDelegate>(proc);
        return true;
    }

    private static bool IsValidHandle(IntPtr handle) => handle != IntPtr.Zero && handle != new IntPtr(-1);

    private void WorkerLoop(IntPtr handle, CancellationToken token)
    {
        var recv = _winDivertRecv;
        var send = _winDivertSend;
        if (recv == null || send == null)
        {
            Volatile.Write(ref _isActive, false);
            return;
        }

        IntPtr packetBuf = IntPtr.Zero;
        IntPtr addrBuf = IntPtr.Zero;
        byte[] packet = new byte[PacketBufferSize];
        byte[] addr = new byte[AddressBufferSize];

        try
        {
            packetBuf = Marshal.AllocHGlobal(PacketBufferSize);
            addrBuf = Marshal.AllocHGlobal(AddressBufferSize);

            while (!token.IsCancellationRequested)
            {
                if (!recv(handle, packetBuf, PacketBufferSize, out uint recvLen, addrBuf))
                {
                    break;
                }

                if (recvLen == 0 || recvLen > PacketBufferSize)
                {
                    continue;
                }

                Marshal.Copy(packetBuf, packet, 0, (int)recvLen);
                Marshal.Copy(addrBuf, addr, 0, AddressBufferSize);

                if (TryParseDnsPacket(packet, (int)recvLen, out bool isIpv6, out int ipHeaderLen, out string qname, out ushort qtype, out ushort qclass, out byte[] queryPayload)
                    && qclass == 1
                    && CleanDnsService.IsDiscordManagedDomain(qname))
                {
                    Interlocked.Increment(ref _interceptedQueries);
                    byte[] headerCopy = new byte[ipHeaderLen + 8];
                    Buffer.BlockCopy(packet, 0, headerCopy, 0, headerCopy.Length);
                    byte[] addrCopy = new byte[AddressBufferSize];
                    Buffer.BlockCopy(addr, 0, addrCopy, 0, AddressBufferSize);

                    if (_lookupGate.Wait(0))
                    {
                        _ = HandleDiscordQueryAsync(handle, headerCopy, isIpv6, ipHeaderLen, qname, qtype, queryPayload, addrCopy, token);
                    }
                    else
                    {
                        SendRawPacket(handle, packet, (int)recvLen, addr);
                    }
                    continue;
                }

                SendRawPacket(handle, packet, (int)recvLen, addr);
            }
        }
        catch { }
        finally
        {
            Volatile.Write(ref _isActive, false);
            if (packetBuf != IntPtr.Zero) Marshal.FreeHGlobal(packetBuf);
            if (addrBuf != IntPtr.Zero) Marshal.FreeHGlobal(addrBuf);
        }
    }

    private async Task HandleDiscordQueryAsync(
        IntPtr handle,
        byte[] origHeaders,
        bool isIpv6,
        int ipHeaderLen,
        string qname,
        ushort qtype,
        byte[] queryPayload,
        byte[] addrCopy,
        CancellationToken token)
    {
        try
        {
            byte[]? responsePayload;
            if (qtype == 1)
            {
                int backendPort = Volatile.Read(ref _backendSocksPort);
                IPAddress[] ips = await _dnsService.ResolveIPv4CandidatesAsync(qname, backendPort, token).ConfigureAwait(false);
                if (ips.Length == 0)
                {
                    return;
                }
                responsePayload = CleanDnsService.BuildDnsResponse(queryPayload, ips, emptyNoError: false);
            }
            else if (qtype == 28 || qtype == 65)
            {
                responsePayload = CleanDnsService.BuildDnsResponse(queryPayload, Array.Empty<IPAddress>(), emptyNoError: true);
            }
            else
            {
                responsePayload = CleanDnsService.BuildDnsResponse(queryPayload, Array.Empty<IPAddress>(), emptyNoError: true);
            }

            if (responsePayload == null || token.IsCancellationRequested)
            {
                return;
            }

            byte[] frame = BuildInboundReplyFrame(origHeaders, isIpv6, ipHeaderLen, responsePayload);
            addrCopy[10] &= unchecked((byte)~AddrFlagOutbound);
            addrCopy[10] &= unchecked((byte)~AddrFlagsChecksums);

            if (SendCalculatedPacket(handle, frame, addrCopy))
            {
                Interlocked.Increment(ref _answeredQueries);
            }
        }
        catch (OperationCanceledException) { }
        catch { }
        finally
        {
            try { _lookupGate.Release(); }
            catch (ObjectDisposedException) { }
        }
    }

    private void SendRawPacket(IntPtr handle, byte[] packet, int length, byte[] addr)
    {
        var send = _winDivertSend;
        if (send == null || !IsValidHandle(handle))
        {
            return;
        }

        IntPtr pBuf = IntPtr.Zero;
        IntPtr aBuf = IntPtr.Zero;
        try
        {
            pBuf = Marshal.AllocHGlobal(length);
            aBuf = Marshal.AllocHGlobal(AddressBufferSize);
            Marshal.Copy(packet, 0, pBuf, length);
            Marshal.Copy(addr, 0, aBuf, AddressBufferSize);
            lock (_sendLock)
            {
                if (Volatile.Read(ref _isActive))
                {
                    send(handle, pBuf, (uint)length, out _, aBuf);
                }
            }
        }
        catch { }
        finally
        {
            if (pBuf != IntPtr.Zero) Marshal.FreeHGlobal(pBuf);
            if (aBuf != IntPtr.Zero) Marshal.FreeHGlobal(aBuf);
        }
    }

    private bool SendCalculatedPacket(IntPtr handle, byte[] packet, byte[] addr)
    {
        var send = _winDivertSend;
        var calc = _winDivertCalcChecksums;
        if (send == null || calc == null || !IsValidHandle(handle))
        {
            return false;
        }

        IntPtr pBuf = IntPtr.Zero;
        IntPtr aBuf = IntPtr.Zero;
        try
        {
            pBuf = Marshal.AllocHGlobal(packet.Length);
            aBuf = Marshal.AllocHGlobal(AddressBufferSize);
            Marshal.Copy(packet, 0, pBuf, packet.Length);
            Marshal.Copy(addr, 0, aBuf, AddressBufferSize);
            lock (_sendLock)
            {
                if (!Volatile.Read(ref _isActive))
                {
                    return false;
                }
                calc(pBuf, (uint)packet.Length, aBuf, 0);
                return send(handle, pBuf, (uint)packet.Length, out _, aBuf);
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            if (pBuf != IntPtr.Zero) Marshal.FreeHGlobal(pBuf);
            if (aBuf != IntPtr.Zero) Marshal.FreeHGlobal(aBuf);
        }
    }

    private static bool TryParseDnsPacket(
        byte[] packet,
        int packetLen,
        out bool isIpv6,
        out int ipHeaderLen,
        out string qname,
        out ushort qtype,
        out ushort qclass,
        out byte[] queryPayload)
    {
        isIpv6 = false;
        ipHeaderLen = 0;
        qname = string.Empty;
        qtype = 0;
        qclass = 0;
        queryPayload = Array.Empty<byte>();

        if (packetLen < 40)
        {
            return false;
        }

        int version = (packet[0] >> 4) & 0x0F;
        if (version == 4)
        {
            if (packet[9] != 17) return false;
            ipHeaderLen = (packet[0] & 0x0F) * 4;
            if (ipHeaderLen < 20) return false;
        }
        else if (version == 6)
        {
            if (packetLen < 60 || packet[6] != 17) return false;
            isIpv6 = true;
            ipHeaderLen = 40;
        }
        else
        {
            return false;
        }

        int udpOffset = ipHeaderLen;
        int payloadOffset = udpOffset + 8;
        if (payloadOffset + 12 > packetLen)
        {
            return false;
        }

        int udpLen = (packet[udpOffset + 4] << 8) | packet[udpOffset + 5];
        int dnsLen = udpLen >= 8 ? Math.Min(udpLen - 8, packetLen - payloadOffset) : (packetLen - payloadOffset);
        if (dnsLen < 12)
        {
            return false;
        }

        byte[] payload = new byte[dnsLen];
        Buffer.BlockCopy(packet, payloadOffset, payload, 0, dnsLen);
        if (!CleanDnsService.TryExtractDnsQuestion(payload, out _, out qname, out qtype, out qclass, out _))
        {
            return false;
        }

        queryPayload = payload;
        return true;
    }

    private static byte[] BuildInboundReplyFrame(byte[] origHeaders, bool isIpv6, int ipHeaderLen, byte[] dnsResponse)
    {
        int outIpLen = isIpv6 ? 40 : 20;
        int totalLen = outIpLen + 8 + dnsResponse.Length;
        byte[] frame = new byte[totalLen];
        ushort udpLen = (ushort)(8 + dnsResponse.Length);

        if (!isIpv6)
        {
            frame[0] = 0x45;
            frame[1] = 0x00;
            frame[2] = (byte)(totalLen >> 8);
            frame[3] = (byte)totalLen;
            frame[4] = origHeaders[4];
            frame[5] = origHeaders[5];
            frame[6] = 0x00;
            frame[7] = 0x00;
            frame[8] = 64;
            frame[9] = 17;
            Buffer.BlockCopy(origHeaders, 16, frame, 12, 4);
            Buffer.BlockCopy(origHeaders, 12, frame, 16, 4);
        }
        else
        {
            frame[0] = 0x60;
            frame[4] = (byte)(udpLen >> 8);
            frame[5] = (byte)udpLen;
            frame[6] = 17;
            frame[7] = 64;
            Buffer.BlockCopy(origHeaders, 24, frame, 8, 16);
            Buffer.BlockCopy(origHeaders, 8, frame, 24, 16);
        }

        frame[outIpLen] = origHeaders[ipHeaderLen + 2];
        frame[outIpLen + 1] = origHeaders[ipHeaderLen + 3];
        frame[outIpLen + 2] = origHeaders[ipHeaderLen];
        frame[outIpLen + 3] = origHeaders[ipHeaderLen + 1];
        frame[outIpLen + 4] = (byte)(udpLen >> 8);
        frame[outIpLen + 5] = (byte)udpLen;
        frame[outIpLen + 6] = 0;
        frame[outIpLen + 7] = 0;

        Buffer.BlockCopy(dnsResponse, 0, frame, outIpLen + 8, dnsResponse.Length);
        return frame;
    }
}
