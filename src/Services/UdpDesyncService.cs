namespace DiscordTunnel.Services;

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

public sealed class UdpDesyncService : IDisposable
{
    private const string VoiceCaptureFilter =
        "outbound and !impostor and !loopback and (ip or ipv6) and udp and (udp.DstPort == 443 or udp.DstPort == 3478 or udp.DstPort == 3479 or udp.DstPort == 19302 or udp.PayloadLength == 74 or (udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 49152 and udp.DstPort <= 65535))";

    private const int WinDivertLayerNetwork = 0;
    private const int WinDivertShutdownBoth = 3;
    private const int PacketBufferSize = 65536;
    private const int DecoyBufferSize = 2048;
    private const int AddressBufferSize = 80;
    private const int HeaderPeekSize = 160;
    private const int UltraLowDecoyTtl = 4;
    private const int LowDecoyTtl = 6;
    private const long DiscoveryCooldownMs = 400;
    private const long StunKeepaliveCooldownMs = 1500;
    private const long DtlsCooldownMs = 2000;
    private const long FlowTimeoutMs = 180000;

    private static readonly byte[] StunDecoyPayload = Convert.FromHexString(
        "000100502112a4425a4b4b7568477865706e64300006000951427a503a746e576b000000c0570004000003e7802a0008b6bcef7bb3f7289800250000002400046e001eff00080014aa4f94f91ff5cebedfec9e66add3dd9bb795ed6e802800042b1fb635");
    private static readonly byte[] StunDecoyPayload2 = Convert.FromHexString(
        "000100642112a442d38a71c52e94b60f43e91da80006000c724d39586151326b5037566380220010437573746f6d5354554e2f312e303031002400046abc91e3802a000817c49b62d835aef1000800144e9327dab1650cf87942de16ac578339e60b74cd002500008055000431f78c4a80280004962de173");
    private static readonly byte[] ZeroControlPayload = new byte[] { 0x00 };
    private static readonly byte[] OneControlPayload = new byte[] { 0x01 };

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

    private readonly object _syncRoot = new();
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
    private byte[] _quicDecoyPayload = BuildFallbackQuicPayload();
    private byte[] _dtlsDecoyPayload = Array.Empty<byte>();
    private byte[] _stunDecoyPayload = StunDecoyPayload;
    private long _desyncedPackets;
    private long _discoveryPackets;
    private long _stunPackets;
    private long _dtlsPackets;
    private long _ipv6Packets;
    private long _quicDroppedPackets;
    private int _lastErrorCode;
    private bool _dtlsOnly;
    private bool _isActive;
    private bool _disposed;

    public bool IsActive => Volatile.Read(ref _isActive);

    public bool DtlsOnlyMode => Volatile.Read(ref _dtlsOnly);

    public long DesyncedPackets => Interlocked.Read(ref _desyncedPackets);

    public long DiscoveryPackets => Interlocked.Read(ref _discoveryPackets);

    public long StunPackets => Interlocked.Read(ref _stunPackets);

    public long DtlsPackets => Interlocked.Read(ref _dtlsPackets);

    public long Ipv6Packets => Interlocked.Read(ref _ipv6Packets);

    public long QuicDroppedPackets => Interlocked.Read(ref _quicDroppedPackets);

    public int LastErrorCode => Volatile.Read(ref _lastErrorCode);

    public bool Start(string coreDir, bool dtlsOnly = false, string regionCode = "GL")
    {
        lock (_syncRoot)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            StopCore();
            Volatile.Write(ref _lastErrorCode, 0);
            Volatile.Write(ref _dtlsOnly, dtlsOnly);

            if (!EnsureNativeLoaded(coreDir))
            {
                return false;
            }

            byte[]? builtQuic = null;
            byte[]? builtStun = null;
            try
            {
                builtQuic = VoiceDecoyBuilder.BuildQuicInitial(VoiceDecoyBuilder.PickSniForRegion(regionCode));
                if (builtQuic.Length != 1200) builtQuic = null;
            }
            catch { }

            try
            {
                builtStun = VoiceDecoyBuilder.BuildStunBindingRequest();
                if (builtStun.Length < 20 || builtStun.Length > 512) builtStun = null;
            }
            catch { }

            _quicDecoyPayload = builtQuic ?? LoadPayload(coreDir, "drover-packet.bin", 64, 1400) ?? BuildFallbackQuicPayload();
            _dtlsDecoyPayload = LoadPayload(coreDir, "dtls_clienthello_w3_org.bin", 48, 1400) ?? Array.Empty<byte>();
            _stunDecoyPayload = builtStun ?? LoadPayload(coreDir, "stun.bin", 20, 512) ?? StunDecoyPayload;

            Interlocked.Exchange(ref _desyncedPackets, 0);
            Interlocked.Exchange(ref _discoveryPackets, 0);
            Interlocked.Exchange(ref _stunPackets, 0);
            Interlocked.Exchange(ref _dtlsPackets, 0);
            Interlocked.Exchange(ref _ipv6Packets, 0);
            Interlocked.Exchange(ref _quicDroppedPackets, 0);

            IntPtr opened = OpenHandle(VoiceCaptureFilter, 510, 525, out int lastError);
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
                Name = "DiscordShield-UdpDesync"
            };

            Volatile.Write(ref _isActive, true);
            _workerThread.Start();
            return true;
        }
    }

    public void SetDtlsOnly(bool dtlsOnly) => Volatile.Write(ref _dtlsOnly, dtlsOnly);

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

    private IntPtr OpenHandle(string filter, short startPriority, short endPriority, out int lastError)
    {
        lastError = 0;
        if (_winDivertOpen == null)
        {
            return new IntPtr(-1);
        }

        for (short priority = startPriority; priority <= endPriority; priority++)
        {
            IntPtr handle = _winDivertOpen(filter, WinDivertLayerNetwork, priority, 0);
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

    private static byte[]? LoadPayload(string coreDir, string fileName, int minLen, int maxLen)
    {
        try
        {
            string path = Path.Combine(coreDir, fileName);
            if (File.Exists(path))
            {
                byte[] bytes = File.ReadAllBytes(path);
                if (bytes.Length >= minLen && bytes.Length <= maxLen)
                {
                    return bytes;
                }
            }
        }
        catch { }

        return null;
    }

    private static byte[] BuildFallbackQuicPayload()
    {
        byte[] payload = new byte[1200];
        payload[0] = 0xC5;
        payload[4] = 0x01;
        payload[5] = 0x08;
        Random.Shared.NextBytes(payload.AsSpan(6));
        return payload;
    }

    private void WorkerLoop(IntPtr handle, CancellationToken token)
    {
        var recv = _winDivertRecv;
        var send = _winDivertSend;
        var calcChecksums = _winDivertCalcChecksums;
        if (recv == null || send == null || calcChecksums == null)
        {
            Volatile.Write(ref _isActive, false);
            return;
        }

        IntPtr packetBuf = IntPtr.Zero;
        IntPtr decoyBuf = IntPtr.Zero;
        IntPtr addrBuf = IntPtr.Zero;
        IntPtr decoyAddrBuf = IntPtr.Zero;

        byte[] headerPeek = new byte[HeaderPeekSize];
        byte[] addrScratch = new byte[AddressBufferSize];
        byte[] quicPayload = _quicDecoyPayload;
        byte[] stunPayload = _stunDecoyPayload;
        byte[] dtlsPayload = _dtlsDecoyPayload.Length > 0 ? _dtlsDecoyPayload : quicPayload;

        byte[] quicFrameV4 = new byte[28 + quicPayload.Length];
        byte[] stunFrameV4 = new byte[28 + stunPayload.Length];
        byte[] stun2FrameV4 = new byte[28 + StunDecoyPayload2.Length];
        byte[] dtlsFrameV4 = new byte[28 + dtlsPayload.Length];
        byte[] controlFrameV4 = new byte[28 + 1];

        byte[] quicFrameV6 = new byte[48 + quicPayload.Length];
        byte[] stunFrameV6 = new byte[48 + stunPayload.Length];
        byte[] stun2FrameV6 = new byte[48 + StunDecoyPayload2.Length];
        byte[] dtlsFrameV6 = new byte[48 + dtlsPayload.Length];
        byte[] controlFrameV6 = new byte[48 + 1];

        var activeFlows = new Dictionary<VoiceFlowKey, FlowState>();

        try
        {
            packetBuf = Marshal.AllocHGlobal(PacketBufferSize);
            decoyBuf = Marshal.AllocHGlobal(DecoyBufferSize);
            addrBuf = Marshal.AllocHGlobal(AddressBufferSize);
            decoyAddrBuf = Marshal.AllocHGlobal(AddressBufferSize);

            while (!token.IsCancellationRequested)
            {
                if (!recv(handle, packetBuf, PacketBufferSize, out uint recvLen, addrBuf))
                {
                    break;
                }

                if (recvLen == 0)
                {
                    continue;
                }

                int peekLen = Math.Min((int)recvLen, HeaderPeekSize);
                if (peekLen >= 28)
                {
                    Marshal.Copy(packetBuf, headerPeek, 0, peekLen);
                    if (ShouldDropDiscordQuic(headerPeek, peekLen, (int)recvLen))
                    {
                        Interlocked.Increment(ref _quicDroppedPackets);
                        continue;
                    }
                    TryDesyncVoicePacket(
                        handle,
                        send,
                        calcChecksums,
                        headerPeek,
                        peekLen,
                        (int)recvLen,
                        addrBuf,
                        decoyAddrBuf,
                        decoyBuf,
                        addrScratch,
                        quicPayload,
                        stunPayload,
                        dtlsPayload,
                        quicFrameV4,
                        stunFrameV4,
                        stun2FrameV4,
                        dtlsFrameV4,
                        controlFrameV4,
                        quicFrameV6,
                        stunFrameV6,
                        stun2FrameV6,
                        dtlsFrameV6,
                        controlFrameV6,
                        activeFlows);
                }

                send(handle, packetBuf, recvLen, out _, addrBuf);
            }
        }
        catch { }
        finally
        {
            Volatile.Write(ref _isActive, false);

            if (packetBuf != IntPtr.Zero) Marshal.FreeHGlobal(packetBuf);
            if (decoyBuf != IntPtr.Zero) Marshal.FreeHGlobal(decoyBuf);
            if (addrBuf != IntPtr.Zero) Marshal.FreeHGlobal(addrBuf);
            if (decoyAddrBuf != IntPtr.Zero) Marshal.FreeHGlobal(decoyAddrBuf);
        }
    }

    private void TryDesyncVoicePacket(
        IntPtr handle,
        WinDivertSendDelegate send,
        WinDivertHelperCalcChecksumsDelegate calcChecksums,
        byte[] headerPeek,
        int peekLen,
        int recvLen,
        IntPtr addrBuf,
        IntPtr decoyAddrBuf,
        IntPtr decoyBuf,
        byte[] addrScratch,
        byte[] quicPayload,
        byte[] stunPayload,
        byte[] dtlsPayload,
        byte[] quicFrameV4,
        byte[] stunFrameV4,
        byte[] stun2FrameV4,
        byte[] dtlsFrameV4,
        byte[] controlFrameV4,
        byte[] quicFrameV6,
        byte[] stunFrameV6,
        byte[] stun2FrameV6,
        byte[] dtlsFrameV6,
        byte[] controlFrameV6,
        Dictionary<VoiceFlowKey, FlowState> activeFlows)
    {
        int ipVersion = (headerPeek[0] >> 4) & 0x0F;
        bool isIpv6;
        int ipHeaderLen;
        ulong dstHi;
        ulong dstLo;
        ushort baseIpId;

        if (ipVersion == 4)
        {
            if (headerPeek[9] != 17) return;
            ipHeaderLen = (headerPeek[0] & 0x0F) * 4;
            if (ipHeaderLen < 20 || ipHeaderLen + 8 > peekLen || ipHeaderLen + 8 > recvLen) return;
            isIpv6 = false;
            dstHi = 0;
            dstLo = ReadUInt32Be(headerPeek, 16);
            baseIpId = ReadUInt16Be(headerPeek, 4);
        }
        else if (ipVersion == 6)
        {
            if (peekLen < 48 || recvLen < 48 || headerPeek[6] != 17) return;
            ipHeaderLen = 40;
            isIpv6 = true;
            dstHi = ReadUInt64Be(headerPeek, 24);
            dstLo = ReadUInt64Be(headerPeek, 32);
            baseIpId = (ushort)(Environment.TickCount & 0xFFFF);
        }
        else
        {
            return;
        }

        int payloadOffset = ipHeaderLen + 8;
        int udpPayloadLen = recvLen - payloadOffset;
        int availablePayload = peekLen - payloadOffset;
        if (udpPayloadLen <= 0 || availablePayload <= 0)
        {
            return;
        }

        ushort srcPort = ReadUInt16Be(headerPeek, ipHeaderLen);
        ushort dstPort = ReadUInt16Be(headerPeek, ipHeaderLen + 2);
        bool dtlsOnly = Volatile.Read(ref _dtlsOnly);

        bool isDiscordDiscovery = udpPayloadLen >= 70
            && udpPayloadLen <= 80
            && availablePayload >= 4
            && headerPeek[payloadOffset] == 0x00
            && headerPeek[payloadOffset + 1] == 0x01
            && ((headerPeek[payloadOffset + 2] == 0x00 && headerPeek[payloadOffset + 3] == 0x46) || udpPayloadLen == 74);

        bool isStun = udpPayloadLen >= 20
            && availablePayload >= 8
            && (headerPeek[payloadOffset] & 0xC0) == 0x00
            && headerPeek[payloadOffset + 4] == 0x21
            && headerPeek[payloadOffset + 5] == 0x12
            && headerPeek[payloadOffset + 6] == 0xA4
            && headerPeek[payloadOffset + 7] == 0x42;

        long nowMs = Environment.TickCount64;
        var flowKey = new VoiceFlowKey(dstHi, dstLo, srcPort, dstPort, isIpv6);

        if ((isDiscordDiscovery || isStun) && (!dtlsOnly || isIpv6))
        {
            bool shouldDesync;
            if (activeFlows.TryGetValue(flowKey, out var state))
            {
                long cooldown = isDiscordDiscovery || state.StunCount < 3
                    ? DiscoveryCooldownMs
                    : StunKeepaliveCooldownMs;
                bool firstStunAfterDiscovery = !isDiscordDiscovery && state.StunCount == 0;
                shouldDesync = firstStunAfterDiscovery || (nowMs - state.LastDesyncMs) >= cooldown;
                if (shouldDesync)
                {
                    state.LastDesyncMs = nowMs;
                    if (!isDiscordDiscovery && state.StunCount < 1000)
                    {
                        state.StunCount++;
                    }
                }
                state.ExpiresAtMs = nowMs + FlowTimeoutMs;
            }
            else
            {
                PruneExpiredFlows(activeFlows, nowMs);
                activeFlows[flowKey] = new FlowState
                {
                    LastDesyncMs = nowMs,
                    ExpiresAtMs = nowMs + FlowTimeoutMs,
                    StunCount = isDiscordDiscovery ? 0 : 1
                };
                shouldDesync = true;
            }

            if (!shouldDesync)
            {
                return;
            }

            if (isDiscordDiscovery) Interlocked.Increment(ref _discoveryPackets);
            else Interlocked.Increment(ref _stunPackets);
            if (isIpv6) Interlocked.Increment(ref _ipv6Packets);

            Marshal.Copy(addrBuf, addrScratch, 0, AddressBufferSize);

            if (isDiscordDiscovery)
            {
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, ZeroControlPayload, controlFrameV4, controlFrameV6, 1, baseIpId, 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, OneControlPayload, controlFrameV4, controlFrameV6, 1, (ushort)(baseIpId + 1), 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, quicPayload, quicFrameV4, quicFrameV6, 1, (ushort)(baseIpId + 2), UltraLowDecoyTtl);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, quicPayload, quicFrameV4, quicFrameV6, 2, (ushort)(baseIpId + 3), LowDecoyTtl);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, quicPayload, quicFrameV4, quicFrameV6, 1, (ushort)(baseIpId + 5), 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, stunPayload, stunFrameV4, stunFrameV6, 1, (ushort)(baseIpId + 6), UltraLowDecoyTtl);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, stunPayload, stunFrameV4, stunFrameV6, 1, (ushort)(baseIpId + 7), 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, StunDecoyPayload2, stun2FrameV4, stun2FrameV6, 1, (ushort)(baseIpId + 8), 0);
            }
            else
            {
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, ZeroControlPayload, controlFrameV4, controlFrameV6, 1, baseIpId, 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, OneControlPayload, controlFrameV4, controlFrameV6, 1, (ushort)(baseIpId + 1), 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, stunPayload, stunFrameV4, stunFrameV6, 1, (ushort)(baseIpId + 2), UltraLowDecoyTtl);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, stunPayload, stunFrameV4, stunFrameV6, 1, (ushort)(baseIpId + 3), LowDecoyTtl);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, stunPayload, stunFrameV4, stunFrameV6, 1, (ushort)(baseIpId + 4), 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, StunDecoyPayload2, stun2FrameV4, stun2FrameV6, 1, (ushort)(baseIpId + 5), 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, quicPayload, quicFrameV4, quicFrameV6, 1, (ushort)(baseIpId + 6), LowDecoyTtl);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, quicPayload, quicFrameV4, quicFrameV6, 1, (ushort)(baseIpId + 7), 0);
            }

            return;
        }

        bool isVoicePort = dstPort >= 49152
            || (dstPort >= 19294 && dstPort <= 19344)
            || dstPort == 3478
            || dstPort == 3479
            || dstPort == 19302;

        if (isVoicePort
            && udpPayloadLen >= 13
            && availablePayload >= 2
            && headerPeek[payloadOffset] == 0x16
            && headerPeek[payloadOffset + 1] == 0xFE)
        {
            bool hasFlow = activeFlows.TryGetValue(flowKey, out var activeState);
            bool cooldownElapsed = hasFlow && (nowMs - activeState!.LastDesyncMs) >= DtlsCooldownMs;
            if (!hasFlow || !activeState!.DtlsDesynced || nowMs >= activeState.ExpiresAtMs || cooldownElapsed)
            {
                if (!hasFlow)
                {
                    PruneExpiredFlows(activeFlows, nowMs);
                    activeState = new FlowState
                    {
                        LastDesyncMs = nowMs,
                        ExpiresAtMs = nowMs + FlowTimeoutMs,
                        DtlsDesynced = true
                    };
                    activeFlows[flowKey] = activeState;
                }
                else
                {
                    activeState!.DtlsDesynced = true;
                    activeState.LastDesyncMs = nowMs;
                    activeState.ExpiresAtMs = nowMs + FlowTimeoutMs;
                }

                Interlocked.Increment(ref _dtlsPackets);
                if (isIpv6) Interlocked.Increment(ref _ipv6Packets);

                Marshal.Copy(addrBuf, addrScratch, 0, AddressBufferSize);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, ZeroControlPayload, controlFrameV4, controlFrameV6, 1, baseIpId, 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, OneControlPayload, controlFrameV4, controlFrameV6, 1, (ushort)(baseIpId + 1), 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, dtlsPayload, dtlsFrameV4, dtlsFrameV6, 1, (ushort)(baseIpId + 2), UltraLowDecoyTtl);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, dtlsPayload, dtlsFrameV4, dtlsFrameV6, 1, (ushort)(baseIpId + 3), LowDecoyTtl);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, dtlsPayload, dtlsFrameV4, dtlsFrameV6, 1, (ushort)(baseIpId + 4), 0);
                SendDecoy(isIpv6, handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, quicPayload, quicFrameV4, quicFrameV6, 1, (ushort)(baseIpId + 5), LowDecoyTtl);
            }
        }
    }

    private static bool ShouldDropDiscordQuic(byte[] headerPeek, int peekLen, int recvLen)
    {
        if (((headerPeek[0] >> 4) & 0x0F) != 4 || headerPeek[9] != 17) return false;
        int ihl = (headerPeek[0] & 0x0F) * 4;
        int payloadOffset = ihl + 8;
        if (ihl < 20 || payloadOffset + 1 > peekLen) return false;
        int udpPayloadLen = recvLen - payloadOffset;
        if (udpPayloadLen < 1200) return false;
        ushort dstPort = ReadUInt16Be(headerPeek, ihl + 2);
        if (dstPort != 443) return false;
        if ((headerPeek[payloadOffset] & 0xC0) != 0xC0) return false;
        var dstIp = new System.Net.IPAddress(headerPeek.AsSpan(16, 4));
        return CleanDnsService.IsKnownDiscordEdgeIp(dstIp);
    }

    private void SendDecoy(
        bool isIpv6,
        IntPtr handle,
        WinDivertSendDelegate send,
        WinDivertHelperCalcChecksumsDelegate calcChecksums,
        byte[] headerPeek,
        int ipHeaderLen,
        IntPtr decoyBuf,
        IntPtr decoyAddrBuf,
        byte[] addrScratch,
        byte[] payload,
        byte[] frameV4,
        byte[] frameV6,
        int count,
        ushort startIpId,
        byte ttlOverride)
    {
        if (isIpv6)
        {
            SendDecoyBurstV6(handle, send, calcChecksums, headerPeek, decoyBuf, decoyAddrBuf, addrScratch, payload, frameV6, count, startIpId, ttlOverride);
        }
        else
        {
            SendDecoyBurstV4(handle, send, calcChecksums, headerPeek, ipHeaderLen, decoyBuf, decoyAddrBuf, addrScratch, payload, frameV4, count, startIpId, ttlOverride);
        }
    }

    private void SendDecoyBurstV4(
        IntPtr handle,
        WinDivertSendDelegate send,
        WinDivertHelperCalcChecksumsDelegate calcChecksums,
        byte[] headerPeek,
        int ihl,
        IntPtr decoyBuf,
        IntPtr decoyAddrBuf,
        byte[] addrScratch,
        byte[] payload,
        byte[] frame,
        int count,
        ushort startIpId,
        byte ttlOverride)
    {
        int totalLen = 28 + payload.Length;
        if (totalLen > DecoyBufferSize)
        {
            return;
        }

        Buffer.BlockCopy(headerPeek, 0, frame, 0, 20);
        frame[0] = 0x45;
        frame[2] = (byte)(totalLen >> 8);
        frame[3] = (byte)totalLen;
        frame[6] = 0x00;
        frame[7] = 0x00;
        if (ttlOverride > 0)
        {
            frame[8] = ttlOverride;
        }
        else if (frame[8] == 0)
        {
            frame[8] = 64;
        }
        frame[9] = 17;

        frame[20] = headerPeek[ihl];
        frame[21] = headerPeek[ihl + 1];
        frame[22] = headerPeek[ihl + 2];
        frame[23] = headerPeek[ihl + 3];

        ushort udpLen = (ushort)(8 + payload.Length);
        frame[24] = (byte)(udpLen >> 8);
        frame[25] = (byte)udpLen;

        Buffer.BlockCopy(payload, 0, frame, 28, payload.Length);

        for (int i = 0; i < count; i++)
        {
            ushort ipId = unchecked((ushort)(startIpId + 1 + i));
            frame[4] = (byte)(ipId >> 8);
            frame[5] = (byte)ipId;
            frame[10] = 0;
            frame[11] = 0;
            frame[26] = 0;
            frame[27] = 0;

            Marshal.Copy(addrScratch, 0, decoyAddrBuf, AddressBufferSize);
            Marshal.Copy(frame, 0, decoyBuf, totalLen);
            calcChecksums(decoyBuf, (uint)totalLen, decoyAddrBuf, 0);
            if (send(handle, decoyBuf, (uint)totalLen, out _, decoyAddrBuf))
            {
                Interlocked.Increment(ref _desyncedPackets);
            }
        }
    }

    private void SendDecoyBurstV6(
        IntPtr handle,
        WinDivertSendDelegate send,
        WinDivertHelperCalcChecksumsDelegate calcChecksums,
        byte[] headerPeek,
        IntPtr decoyBuf,
        IntPtr decoyAddrBuf,
        byte[] addrScratch,
        byte[] payload,
        byte[] frame,
        int count,
        ushort startFlowHint,
        byte hopLimitOverride)
    {
        int totalLen = 48 + payload.Length;
        if (totalLen > DecoyBufferSize)
        {
            return;
        }

        Buffer.BlockCopy(headerPeek, 0, frame, 0, 40);
        ushort udpLen = (ushort)(8 + payload.Length);
        frame[4] = (byte)(udpLen >> 8);
        frame[5] = (byte)udpLen;
        frame[6] = 17;
        if (hopLimitOverride > 0)
        {
            frame[7] = hopLimitOverride;
        }
        else if (frame[7] == 0)
        {
            frame[7] = 64;
        }

        frame[40] = headerPeek[40];
        frame[41] = headerPeek[41];
        frame[42] = headerPeek[42];
        frame[43] = headerPeek[43];
        frame[44] = (byte)(udpLen >> 8);
        frame[45] = (byte)udpLen;

        Buffer.BlockCopy(payload, 0, frame, 48, payload.Length);

        for (int i = 0; i < count; i++)
        {
            ushort flowId = unchecked((ushort)(startFlowHint + 1 + i));
            frame[2] = (byte)(flowId >> 8);
            frame[3] = (byte)flowId;
            frame[46] = 0;
            frame[47] = 0;

            Marshal.Copy(addrScratch, 0, decoyAddrBuf, AddressBufferSize);
            Marshal.Copy(frame, 0, decoyBuf, totalLen);
            calcChecksums(decoyBuf, (uint)totalLen, decoyAddrBuf, 0);
            if (send(handle, decoyBuf, (uint)totalLen, out _, decoyAddrBuf))
            {
                Interlocked.Increment(ref _desyncedPackets);
            }
        }
    }

    private static uint ReadUInt32Be(byte[] buffer, int offset) =>
        ((uint)buffer[offset] << 24)
        | ((uint)buffer[offset + 1] << 16)
        | ((uint)buffer[offset + 2] << 8)
        | buffer[offset + 3];

    private static ulong ReadUInt64Be(byte[] buffer, int offset) =>
        ((ulong)ReadUInt32Be(buffer, offset) << 32) | ReadUInt32Be(buffer, offset + 4);

    private static ushort ReadUInt16Be(byte[] buffer, int offset) =>
        (ushort)((buffer[offset] << 8) | buffer[offset + 1]);

    private static void PruneExpiredFlows(Dictionary<VoiceFlowKey, FlowState> activeFlows, long nowMs)
    {
        if (activeFlows.Count < 256)
        {
            return;
        }

        var stale = new List<VoiceFlowKey>();
        foreach (var kvp in activeFlows)
        {
            if (nowMs >= kvp.Value.ExpiresAtMs)
            {
                stale.Add(kvp.Key);
            }
        }

        for (int i = 0; i < stale.Count; i++)
        {
            activeFlows.Remove(stale[i]);
        }

        if (activeFlows.Count >= 512)
        {
            activeFlows.Clear();
        }
    }

    private readonly record struct VoiceFlowKey(ulong DstHi, ulong DstLo, ushort SrcPort, ushort DstPort, bool IsIpv6);

    private sealed class FlowState
    {
        public long LastDesyncMs;
        public long ExpiresAtMs;
        public bool DtlsDesynced;
        public int StunCount;
    }
}
