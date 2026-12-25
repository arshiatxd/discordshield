namespace DiscordTunnel.Services;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using DiscordTunnel.Models;

public static class TimedTlsFragmenter
{
    public static int FindSniOffset(ReadOnlySpan<byte> handshakePayload)
    {
        if (handshakePayload.Length < 43 || handshakePayload[0] != 0x01)
        {
            return -1;
        }

        int pos = 4 + 2 + 32;
        if (pos >= handshakePayload.Length) return -1;
        int sessionIdLen = handshakePayload[pos];
        pos += 1 + sessionIdLen;

        if (pos + 2 > handshakePayload.Length) return -1;
        int cipherSuitesLen = (handshakePayload[pos] << 8) | handshakePayload[pos + 1];
        pos += 2 + cipherSuitesLen;

        if (pos + 1 > handshakePayload.Length) return -1;
        int compressionLen = handshakePayload[pos];
        pos += 1 + compressionLen;

        if (pos + 2 > handshakePayload.Length) return -1;
        int extensionsLen = (handshakePayload[pos] << 8) | handshakePayload[pos + 1];
        pos += 2;
        int extEnd = Math.Min(handshakePayload.Length, pos + extensionsLen);

        while (pos + 4 <= extEnd)
        {
            int extType = (handshakePayload[pos] << 8) | handshakePayload[pos + 1];
            int extLen = (handshakePayload[pos + 2] << 8) | handshakePayload[pos + 3];
            pos += 4;
            if (pos + extLen > extEnd) return -1;
            if (extType == 0x0000 && extLen >= 5)
            {
                int listLen = (handshakePayload[pos] << 8) | handshakePayload[pos + 1];
                int entryPos = pos + 2;
                int listEnd = Math.Min(pos + extLen, entryPos + listLen);
                while (entryPos + 3 <= listEnd)
                {
                    int nameType = handshakePayload[entryPos];
                    int nameLen = (handshakePayload[entryPos + 1] << 8) | handshakePayload[entryPos + 2];
                    entryPos += 3;
                    if (entryPos + nameLen > listEnd) return -1;
                    if (nameType == 0 && nameLen > 0)
                    {
                        return entryPos;
                    }
                    entryPos += nameLen;
                }
                return -1;
            }
            pos += extLen;
        }

        return -1;
    }

    public static List<byte[]> BuildTlsFragments(byte[] data, TlsFragmentMode mode)
    {
        if (data == null || data.Length == 0 || mode == TlsFragmentMode.None)
        {
            return data is { Length: > 0 } ? new List<byte[]> { data } : new List<byte[]>();
        }

        if (data.Length < 6 || data[0] != 0x16 || data[1] != 0x03)
        {
            return BuildHttpFragments(data);
        }

        int recordLen = (data[3] << 8) | data[4];
        if (recordLen < 4 || data.Length < 5 + recordLen)
        {
            return new List<byte[]> { data };
        }

        byte major = data[1];
        byte minor = data[2];
        byte[] payload = new byte[recordLen];
        Buffer.BlockCopy(data, 5, payload, 0, recordLen);
        int trailingLen = data.Length - (5 + recordLen);
        byte[]? trailing = trailingLen > 0 ? new byte[trailingLen] : null;
        if (trailing != null)
        {
            Buffer.BlockCopy(data, 5 + recordLen, trailing, 0, trailingLen);
        }

        var result = new List<byte[]>();

        if (mode == TlsFragmentMode.SniTimedSplit)
        {
            int sniOffset = FindSniOffset(payload);
            int primaryCut = sniOffset >= 0 ? sniOffset + 2 : recordLen / 2;
            primaryCut = Math.Clamp(primaryCut, 2, recordLen - 2);

            int c1 = Math.Clamp(primaryCut / 2, 1, primaryCut - 1);
            int c2 = primaryCut;
            int c3 = Math.Clamp(primaryCut + 4, c2 + 1, recordLen);

            AddRecord(result, major, minor, payload, 0, c1, null);
            AddRecord(result, major, minor, payload, c1, c2 - c1, null);
            if (c3 < recordLen)
            {
                AddRecord(result, major, minor, payload, c2, c3 - c2, null);
                AddRecord(result, major, minor, payload, c3, recordLen - c3, trailing);
            }
            else
            {
                AddRecord(result, major, minor, payload, c2, recordLen - c2, trailing);
            }

            return result;
        }

        int microLimit = Math.Min(recordLen, 256);
        int offset = 0;
        int maxMicroRecords = 31;

        while (offset < microLimit && result.Count < maxMicroRecords)
        {
            int remainingMicro = microLimit - offset;
            int chunk = RandomNumberGenerator.GetInt32(3, 8);
            int recordsLeft = maxMicroRecords - result.Count;
            int minForCap = (remainingMicro + recordsLeft - 1) / recordsLeft;
            if (chunk < minForCap) chunk = minForCap;
            if (chunk > remainingMicro) chunk = remainingMicro;

            bool isFinal = (offset + chunk) >= recordLen;
            AddRecord(result, major, minor, payload, offset, chunk, isFinal ? trailing : null);
            offset += chunk;
        }

        if (offset < recordLen)
        {
            AddRecord(result, major, minor, payload, offset, recordLen - offset, trailing);
        }

        return result;
    }

    public static async Task WriteInitialPayloadAsync(Stream upstream, byte[] data, TlsFragmentMode mode, CancellationToken token)
    {
        var fragments = BuildTlsFragments(data, mode);
        if (fragments.Count == 0) return;

        int minDelay = mode == TlsFragmentMode.MicroTimedFragment ? 5 : 4;
        int maxDelay = mode == TlsFragmentMode.MicroTimedFragment ? 11 : 9;

        for (int i = 0; i < fragments.Count; i++)
        {
            token.ThrowIfCancellationRequested();
            await upstream.WriteAsync(fragments[i], token).ConfigureAwait(false);
            await upstream.FlushAsync(token).ConfigureAwait(false);
            if (i + 1 < fragments.Count)
            {
                int delayMs = RandomNumberGenerator.GetInt32(minDelay, maxDelay);
                await Task.Delay(delayMs, token).ConfigureAwait(false);
            }
        }
    }

    private static List<byte[]> BuildHttpFragments(byte[] data)
    {
        if (data.Length < 12) return new List<byte[]> { data };
        string prefix = Encoding.ASCII.GetString(data, 0, 4);
        bool isHttp = prefix is "GET " or "POST" or "HEAD" or "PUT " or "OPTI" or "CONN" or "DELE" or "PATC";
        if (!isHttp) return new List<byte[]> { data };

        string text = Encoding.ASCII.GetString(data);
        int hostIdx = text.IndexOf("\r\nHost:", StringComparison.OrdinalIgnoreCase);
        int cut1;
        int cut2;
        if (hostIdx >= 0 && hostIdx + 10 < data.Length)
        {
            cut1 = hostIdx + 6;
            cut2 = Math.Min(data.Length - 1, hostIdx + 10);
        }
        else
        {
            cut1 = Math.Min(data.Length - 2, 16);
            cut2 = Math.Min(data.Length - 1, cut1 + 4);
        }

        if (cut1 <= 0 || cut2 <= cut1 || cut2 >= data.Length)
        {
            return new List<byte[]> { data };
        }

        return new List<byte[]>
        {
            data[..cut1],
            data[cut1..cut2],
            data[cut2..]
        };
    }

    private static void AddRecord(List<byte[]> target, byte major, byte minor, byte[] payload, int offset, int length, byte[]? trailing)
    {
        if (length <= 0) return;
        int extra = trailing?.Length ?? 0;
        byte[] frame = new byte[5 + length + extra];
        frame[0] = 0x16;
        frame[1] = major;
        frame[2] = minor;
        frame[3] = (byte)((length >> 8) & 0xFF);
        frame[4] = (byte)(length & 0xFF);
        Buffer.BlockCopy(payload, offset, frame, 5, length);
        if (trailing != null && extra > 0)
        {
            Buffer.BlockCopy(trailing, 0, frame, 5 + length, extra);
        }
        target.Add(frame);
    }
}
