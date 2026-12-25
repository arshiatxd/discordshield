namespace DiscordTunnel.Services;

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

public static class VoiceDecoyBuilder
{
    private const int InitialPacketSize = 1200;
    private const int TagLength = 16;
    private const int PacketNumberLength = 4;

    private static readonly byte[] QuicV1InitialSalt = Convert.FromHexString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");

    private static readonly string[] IranSnis =
    {
        "www.digikala.com",
        "www.aparat.com",
        "divar.ir",
        "snapp.ir",
        "torob.com",
        "www.arvancloud.ir"
    };

    private static readonly string[] CisSnis =
    {
        "yandex.ru",
        "vk.com",
        "ozon.ru",
        "mail.ru",
        "rutube.ru"
    };

    private static readonly string[] GlobalSnis =
    {
        "www.google.com",
        "www.cloudflare.com",
        "cdn.jsdelivr.net"
    };

    public static string PickSniForRegion(string? regionCode)
    {
        string code = (regionCode ?? "GL").Trim().ToUpperInvariant();
        string[] pool = code switch
        {
            "IR" => IranSnis,
            "RU" or "BY" => CisSnis,
            _ => GlobalSnis
        };
        return pool[RandomNumberGenerator.GetInt32(pool.Length)];
    }

    public static byte[] BuildQuicInitial(string sni)
    {
        string safeSni = string.IsNullOrWhiteSpace(sni) ? "www.google.com" : sni.Trim();
        byte[] dcid = new byte[8];
        byte[] scid = new byte[8];
        RandomNumberGenerator.Fill(dcid);
        RandomNumberGenerator.Fill(scid);

        byte[] initialSecret = HmacSha256(QuicV1InitialSalt, dcid);
        byte[] clientSecret = ExpandLabel(initialSecret, "client in", 32);
        byte[] key = ExpandLabel(clientSecret, "quic key", 16);
        byte[] iv = ExpandLabel(clientSecret, "quic iv", 12);
        byte[] hp = ExpandLabel(clientSecret, "quic hp", 16);

        byte[] cryptoData = BuildClientHello(safeSni);
        byte[] cryptoFrame = BuildCryptoFrame(cryptoData);

        const int headerLength = 1 + 4 + 1 + 8 + 1 + 8 + 1 + 2 + PacketNumberLength;
        const int payloadLength = InitialPacketSize - headerLength - TagLength;
        byte[] payload = new byte[payloadLength];
        int copyLen = Math.Min(cryptoFrame.Length, payloadLength);
        Buffer.BlockCopy(cryptoFrame, 0, payload, 0, copyLen);

        int lengthField = PacketNumberLength + payloadLength + TagLength;
        byte[] header = new byte[headerLength];
        int pos = 0;
        header[pos++] = (byte)(0xC0 | (PacketNumberLength - 1));
        header[pos++] = 0x00;
        header[pos++] = 0x00;
        header[pos++] = 0x00;
        header[pos++] = 0x01;
        header[pos++] = 8;
        Buffer.BlockCopy(dcid, 0, header, pos, 8);
        pos += 8;
        header[pos++] = 8;
        Buffer.BlockCopy(scid, 0, header, pos, 8);
        pos += 8;
        header[pos++] = 0;
        header[pos++] = (byte)(0x40 | ((lengthField >> 8) & 0x3F));
        header[pos++] = (byte)(lengthField & 0xFF);
        int pnOffset = pos;
        header[pos++] = 0;
        header[pos++] = 0;
        header[pos++] = 0;
        header[pos++] = 0;

        byte[] nonce = (byte[])iv.Clone();
        for (int i = 0; i < PacketNumberLength; i++)
        {
            nonce[nonce.Length - PacketNumberLength + i] ^= header[pnOffset + i];
        }

        byte[] ciphertext = new byte[payloadLength];
        byte[] tag = new byte[TagLength];
        using (var gcm = new AesGcm(key, TagLength))
        {
            gcm.Encrypt(nonce, payload, ciphertext, tag, header);
        }

        byte[] sample = new byte[16];
        Buffer.BlockCopy(ciphertext, 0, sample, 0, 16);
        byte[] mask = AesEcbEncryptBlock(hp, sample);
        header[0] ^= (byte)(mask[0] & 0x0F);
        for (int i = 0; i < PacketNumberLength; i++)
        {
            header[pnOffset + i] ^= mask[1 + i];
        }

        byte[] packet = new byte[InitialPacketSize];
        Buffer.BlockCopy(header, 0, packet, 0, header.Length);
        Buffer.BlockCopy(ciphertext, 0, packet, header.Length, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, packet, header.Length + ciphertext.Length, tag.Length);
        return packet;
    }

    public static byte[] BuildStunBindingRequest()
    {
        byte[] txId = new byte[12];
        RandomNumberGenerator.Fill(txId);

        using var attrs = new MemoryStream(128);
        WriteStunAttribute(attrs, 0x0006, Encoding.ASCII.GetBytes($"{RandomToken(4)}:{RandomToken(4)}"));
        byte[] tieBreaker = new byte[8];
        RandomNumberGenerator.Fill(tieBreaker);
        WriteStunAttribute(attrs, 0x802A, tieBreaker);
        int priority = 0x6E7F00FF - RandomNumberGenerator.GetInt32(0x100);
        WriteStunAttribute(attrs, 0x0024, U32Be((uint)priority));

        byte[] beforeIntegrity = attrs.ToArray();
        byte[] integrityInput = Concat(BuildStunHeader(beforeIntegrity.Length + 24, txId), beforeIntegrity);
        byte[] hmacKey = Encoding.ASCII.GetBytes(RandomToken(22));
        byte[] integrity = HMACSHA1.HashData(hmacKey, integrityInput);
        WriteStunAttribute(attrs, 0x0008, integrity);

        byte[] beforeFingerprint = attrs.ToArray();
        byte[] fingerprintInput = Concat(BuildStunHeader(beforeFingerprint.Length + 8, txId), beforeFingerprint);
        uint crc = ComputeCrc32(fingerprintInput) ^ 0x5354554Eu;
        WriteStunAttribute(attrs, 0x8028, U32Be(crc));

        byte[] body = attrs.ToArray();
        return Concat(BuildStunHeader(body.Length, txId), body);
    }

    private static byte[] BuildStunHeader(int bodyLength, byte[] txId)
    {
        byte[] header = new byte[20];
        header[0] = 0x00;
        header[1] = 0x01;
        header[2] = (byte)(bodyLength >> 8);
        header[3] = (byte)(bodyLength & 0xFF);
        header[4] = 0x21;
        header[5] = 0x12;
        header[6] = 0xA4;
        header[7] = 0x42;
        Buffer.BlockCopy(txId, 0, header, 8, 12);
        return header;
    }

    private static void WriteStunAttribute(MemoryStream target, ushort type, byte[] value)
    {
        target.WriteByte((byte)(type >> 8));
        target.WriteByte((byte)(type & 0xFF));
        target.WriteByte((byte)(value.Length >> 8));
        target.WriteByte((byte)(value.Length & 0xFF));
        target.Write(value, 0, value.Length);
        int pad = (4 - (value.Length % 4)) % 4;
        for (int i = 0; i < pad; i++) target.WriteByte(0);
    }

    private static byte[] BuildCryptoFrame(byte[] data)
    {
        byte[] lenVarint = EncodeVarint(data.Length);
        byte[] frame = new byte[2 + lenVarint.Length + data.Length];
        frame[0] = 0x06;
        frame[1] = 0x00;
        Buffer.BlockCopy(lenVarint, 0, frame, 2, lenVarint.Length);
        Buffer.BlockCopy(data, 0, frame, 2 + lenVarint.Length, data.Length);
        return frame;
    }

    private static byte[] BuildClientHello(string sni)
    {
        using var exts = new MemoryStream(256);
        byte[] sniBytes = Encoding.ASCII.GetBytes(sni);
        WriteExtension(exts, 0x0000, Concat(U16Be(sniBytes.Length + 3), new byte[] { 0x00 }, U16Be(sniBytes.Length), sniBytes));
        WriteExtension(exts, 0x000A, Concat(U16Be(6), U16Be(0x001D), U16Be(0x0017), U16Be(0x0018)));
        WriteExtension(exts, 0x000D, Concat(
            U16Be(16),
            U16Be(0x0403), U16Be(0x0804), U16Be(0x0401), U16Be(0x0503),
            U16Be(0x0805), U16Be(0x0501), U16Be(0x0806), U16Be(0x0601)));
        WriteExtension(exts, 0x0010, new byte[] { 0x00, 0x03, 0x02, (byte)'h', (byte)'3' });
        WriteExtension(exts, 0x002B, new byte[] { 0x02, 0x03, 0x04 });
        WriteExtension(exts, 0x002D, new byte[] { 0x01, 0x01 });
        byte[] keyShare = new byte[32];
        RandomNumberGenerator.Fill(keyShare);
        WriteExtension(exts, 0x0033, Concat(U16Be(36), U16Be(0x001D), U16Be(32), keyShare));
        WriteExtension(exts, 0x0039, BuildTransportParameters());

        byte[] extBytes = exts.ToArray();
        using var body = new MemoryStream(320);
        body.Write(U16Be(0x0303));
        byte[] random = new byte[32];
        RandomNumberGenerator.Fill(random);
        body.Write(random);
        body.WriteByte(0x00);
        body.Write(U16Be(6));
        body.Write(U16Be(0x1301));
        body.Write(U16Be(0x1302));
        body.Write(U16Be(0x1303));
        body.WriteByte(0x01);
        body.WriteByte(0x00);
        body.Write(U16Be(extBytes.Length));
        body.Write(extBytes);

        byte[] bodyBytes = body.ToArray();
        byte[] msg = new byte[4 + bodyBytes.Length];
        msg[0] = 0x01;
        msg[1] = (byte)((bodyBytes.Length >> 16) & 0xFF);
        msg[2] = (byte)((bodyBytes.Length >> 8) & 0xFF);
        msg[3] = (byte)(bodyBytes.Length & 0xFF);
        Buffer.BlockCopy(bodyBytes, 0, msg, 4, bodyBytes.Length);
        return msg;
    }

    private static byte[] BuildTransportParameters()
    {
        using var ms = new MemoryStream(64);
        WriteTp(ms, 0x01, 30000);
        WriteTp(ms, 0x03, 1472);
        WriteTp(ms, 0x04, 15728640);
        WriteTp(ms, 0x05, 6291456);
        WriteTp(ms, 0x06, 6291456);
        WriteTp(ms, 0x07, 6291456);
        WriteTp(ms, 0x08, 100);
        WriteTp(ms, 0x09, 103);
        ms.WriteByte(0x0F);
        ms.WriteByte(0x00);
        return ms.ToArray();
    }

    private static void WriteTp(MemoryStream ms, long id, long value)
    {
        byte[] idBytes = EncodeVarint(id);
        byte[] valBytes = EncodeVarint(value);
        byte[] lenBytes = EncodeVarint(valBytes.Length);
        ms.Write(idBytes);
        ms.Write(lenBytes);
        ms.Write(valBytes);
    }

    private static void WriteExtension(MemoryStream ms, int type, byte[] data)
    {
        ms.Write(U16Be(type));
        ms.Write(U16Be(data.Length));
        ms.Write(data);
    }

    private static byte[] EncodeVarint(long value)
    {
        if (value < 0x40) return new[] { (byte)value };
        if (value < 0x4000) return new[] { (byte)(0x40 | (value >> 8)), (byte)(value & 0xFF) };
        if (value < 0x40000000)
        {
            return new[]
            {
                (byte)(0x80 | (value >> 24)),
                (byte)((value >> 16) & 0xFF),
                (byte)((value >> 8) & 0xFF),
                (byte)(value & 0xFF)
            };
        }
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) b[i] = (byte)(value >> (8 * (7 - i)));
        b[0] |= 0xC0;
        return b;
    }

    private static byte[] ExpandLabel(byte[] secret, string label, int length)
    {
        byte[] fullLabel = Encoding.ASCII.GetBytes("tls13 " + label);
        byte[] info = new byte[4 + fullLabel.Length + 1];
        info[0] = (byte)(length >> 8);
        info[1] = (byte)(length & 0xFF);
        info[2] = (byte)fullLabel.Length;
        Buffer.BlockCopy(fullLabel, 0, info, 3, fullLabel.Length);
        info[3 + fullLabel.Length] = 0;
        info[4 + fullLabel.Length] = 1;
        byte[] block = HmacSha256(secret, info);
        byte[] result = new byte[length];
        Buffer.BlockCopy(block, 0, result, 0, length);
        return result;
    }

    private static byte[] HmacSha256(byte[] key, byte[] data) => HMACSHA256.HashData(key, data);

    private static byte[] AesEcbEncryptBlock(byte[] key, byte[] sample)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var enc = aes.CreateEncryptor();
        byte[] output = new byte[16];
        enc.TransformBlock(sample, 0, 16, output, 0);
        return output;
    }

    private static uint ComputeCrc32(byte[] data)
    {
        uint crc = 0xFFFFFFFFu;
        foreach (byte b in data)
        {
            crc ^= b;
            for (int i = 0; i < 8; i++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
            }
        }
        return ~crc;
    }

    private static string RandomToken(int length)
    {
        const string alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
        char[] chars = new char[length];
        for (int i = 0; i < length; i++)
        {
            chars[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        }
        return new string(chars);
    }

    private static byte[] U16Be(int value) => new[] { (byte)(value >> 8), (byte)(value & 0xFF) };

    private static byte[] U32Be(uint value) => new[]
    {
        (byte)(value >> 24),
        (byte)((value >> 16) & 0xFF),
        (byte)((value >> 8) & 0xFF),
        (byte)(value & 0xFF)
    };

    private static byte[] Concat(params byte[][] parts)
    {
        int total = 0;
        foreach (var p in parts) total += p.Length;
        byte[] output = new byte[total];
        int offset = 0;
        foreach (var p in parts)
        {
            Buffer.BlockCopy(p, 0, output, offset, p.Length);
            offset += p.Length;
        }
        return output;
    }
}
