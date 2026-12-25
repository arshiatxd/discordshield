namespace DiscordTunnel.Services;

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

public sealed record ImportedProxyEntry(string Label, string ProtocolLabel, string UriOrJson);

public sealed record ImportedProxyResult(IReadOnlyList<ImportedProxyEntry> Entries, string SourceName);

public static class ProxyFileImporter
{
    public const int MaxFileBytes = 2 * 1024 * 1024;

    private const string NpvtLockedMessage =
        "Encrypted .npvt files are locked to NapsternetV and cannot be read by other apps. Export or import an unlocked .json, .txt, .yaml, .sub file, or a vless:// / vmess:// / trojan:// / ss:// link.";

    private const string LockedTunnelMessage =
        "Encrypted tunnel config files are locked to their original app. Import an unlocked .json, .txt, .yaml, .sub file, or a proxy URI link.";

    private const string BinaryUnsupportedMessage =
        "Unsupported binary file. Import a plain-text proxy file (.json, .txt, .yaml, .yml, .conf, .sub) or URI link.";

    private const string NotFoundMessage =
        "No supported proxy config found. Use .json (Xray/Sing-box), .yaml/.yml (Clash), .txt/.sub/.conf (URIs or Base64), or a proxy URI link.";

    private static readonly HashSet<string> NpvtExtensions = new(StringComparer.OrdinalIgnoreCase) { ".npvt", ".npvs", ".npv4" };
    private static readonly HashSet<string> LockedExtensions = new(StringComparer.OrdinalIgnoreCase) { ".ehi", ".hc", ".hat", ".dark", ".sip" };
    private static readonly HashSet<string> SingboxProxyTypes = new(StringComparer.OrdinalIgnoreCase) { "vless", "vmess", "trojan", "shadowsocks", "socks", "http" };
    private static readonly HashSet<string> NonProxyXrayProtocols = new(StringComparer.OrdinalIgnoreCase) { "freedom", "blackhole", "dns", "loopback" };

    private static readonly Regex ProxyUriRegex = new(@"\b(?:vless|vmess|trojan|ss|socks5|socks)://[^\s<>""'`]+", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex HttpUriRegex = new(@"\bhttps?://[^\s<>""'`]+", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex Base64CharsRegex = new(@"^[A-Za-z0-9+/=_-]+$", RegexOptions.Compiled);
    private static readonly Regex ProxiesHeaderRegex = new(@"^\s*proxies\s*:", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled);

    public static bool TryImportFile(string filePath, out ImportedProxyResult? result, out string error)
    {
        result = null;
        error = string.Empty;

        try
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            {
                error = "File not found.";
                return false;
            }

            var info = new FileInfo(filePath);
            if (info.Length == 0)
            {
                error = "File is empty.";
                return false;
            }
            if (info.Length > MaxFileBytes)
            {
                error = "File is too large (max 2 MB).";
                return false;
            }

            byte[] bytes = File.ReadAllBytes(filePath);
            return TryImportBytes(bytes, info.Name, out result, out error);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = $"Could not read file: {ex.Message}";
            return false;
        }
    }

    public static string InspectHeaderHex(byte[] bytes, int maxBytes = 8)
    {
        if (bytes.Length == 0) return string.Empty;
        int count = Math.Min(bytes.Length, maxBytes);
        return Convert.ToHexString(bytes, 0, count);
    }

    public static bool TryImportBytes(byte[] bytes, string? fileName, out ImportedProxyResult? result, out string error)
    {
        result = null;
        error = string.Empty;
        string sourceLabel = string.IsNullOrWhiteSpace(fileName) ? "Imported file" : fileName.Trim();
        string ext = ExtractExtension(sourceLabel);

        if (bytes.Length == 0)
        {
            error = "File is empty.";
            return false;
        }
        if (bytes.Length > MaxFileBytes)
        {
            error = "File is too large (max 2 MB).";
            return false;
        }

        byte[] effectiveBytes = bytes;
        if (IsGzip(bytes))
        {
            if (!TryDecompressGzipLimited(bytes, MaxFileBytes, out byte[]? inflated, out string gzErr) || inflated == null)
            {
                error = gzErr;
                return false;
            }
            effectiveBytes = inflated;
        }

        if (IsLikelyBinary(effectiveBytes))
        {
            error = NpvtExtensions.Contains(ext)
                ? NpvtLockedMessage
                : LockedExtensions.Contains(ext)
                    ? LockedTunnelMessage
                    : BinaryUnsupportedMessage;
            return false;
        }

        string decoded = Encoding.UTF8.GetString(effectiveBytes).TrimStart('\uFEFF').Trim();
        return TryParseTextInternal(decoded, sourceLabel, ext, base64Depth: 2, out result, out error);
    }

    public static bool TryImportText(string? rawText, string sourceName, out ImportedProxyResult? result, out string error)
    {
        result = null;
        error = string.Empty;
        string sourceLabel = string.IsNullOrWhiteSpace(sourceName) ? "Shared text" : sourceName.Trim();
        string text = (rawText ?? string.Empty).TrimStart('\uFEFF').Trim();
        if (text.Length == 0)
        {
            error = "No proxy text found.";
            return false;
        }
        if (Encoding.UTF8.GetByteCount(text) > MaxFileBytes)
        {
            error = "Text is too large (max 2 MB).";
            return false;
        }
        return TryParseTextInternal(text, sourceLabel, ExtractExtension(sourceLabel), base64Depth: 2, out result, out error);
    }

    private static bool TryParseTextInternal(
        string text,
        string sourceLabel,
        string ext,
        int base64Depth,
        out ImportedProxyResult? result,
        out string error)
    {
        result = null;
        error = string.Empty;

        if (text.Length == 0)
        {
            error = "File is empty.";
            return false;
        }

        if (text.StartsWith('{') || text.StartsWith('['))
        {
            var jsonEntries = ParseJsonEntries(text);
            if (jsonEntries.Count > 0)
            {
                result = new ImportedProxyResult(jsonEntries, sourceLabel);
                return true;
            }
        }

        var directUris = ExtractUriEntries(text);
        if (directUris.Count > 0)
        {
            result = new ImportedProxyResult(directUris, sourceLabel);
            return true;
        }

        if (text.Contains("%3A%2F%2F", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                string urlDecoded = Uri.UnescapeDataString(text).Trim();
                if (urlDecoded.Length > 0 && !string.Equals(urlDecoded, text, StringComparison.Ordinal))
                {
                    var urlUris = ExtractUriEntries(urlDecoded);
                    if (urlUris.Count > 0)
                    {
                        result = new ImportedProxyResult(urlUris, sourceLabel);
                        return true;
                    }
                }
            }
            catch { }
        }

        if (string.Equals(ext, ".yaml", StringComparison.OrdinalIgnoreCase)
            || string.Equals(ext, ".yml", StringComparison.OrdinalIgnoreCase)
            || ProxiesHeaderRegex.IsMatch(text))
        {
            var yamlEntries = ParseClashYamlEntries(text);
            if (yamlEntries.Count > 0)
            {
                result = new ImportedProxyResult(yamlEntries, sourceLabel);
                return true;
            }
        }

        if (base64Depth > 0)
        {
            string compact = text.Replace("\r", "").Replace("\n", "").Replace(" ", "").Replace("\t", "");
            if (compact.Length >= 16 && Base64CharsRegex.IsMatch(compact))
            {
                byte[]? decodedBytes = TryDecodeBase64Flexible(compact);
                if (decodedBytes is { Length: > 0 })
                {
                    byte[] unwrapped = decodedBytes;
                    if (IsGzip(decodedBytes) && TryDecompressGzipLimited(decodedBytes, MaxFileBytes, out byte[]? inflated, out _) && inflated != null)
                    {
                        unwrapped = inflated;
                    }

                    if (IsLikelyBinary(unwrapped))
                    {
                        string headerAscii = Encoding.Latin1.GetString(unwrapped, 0, Math.Min(8, unwrapped.Length));
                        error = (NpvtExtensions.Contains(ext) || headerAscii.StartsWith("npvt", StringComparison.OrdinalIgnoreCase))
                            ? NpvtLockedMessage
                            : "Encrypted or binary payload detected. Import an unlocked .json, .txt, .yaml, .sub file, or a proxy URI link.";
                        return false;
                    }

                    string decodedText = Encoding.UTF8.GetString(unwrapped).TrimStart('\uFEFF').Trim();
                    if (decodedText.Length > 0 && !string.Equals(decodedText, text, StringComparison.Ordinal))
                    {
                        if (TryParseTextInternal(decodedText, sourceLabel, ext, base64Depth - 1, out result, out _))
                        {
                            return true;
                        }
                    }
                }
            }
        }

        error = NpvtExtensions.Contains(ext) ? NpvtLockedMessage : NotFoundMessage;
        return false;
    }

    private static List<ImportedProxyEntry> ParseJsonEntries(string text)
    {
        var entries = new List<ImportedProxyEntry>();
        JsonNode? root;
        try { root = JsonNode.Parse(text); }
        catch { return entries; }

        if (root is JsonArray arr)
        {
            foreach (var item in arr)
            {
                if (item is JsonValue val && val.TryGetValue<string>(out var uriStr))
                {
                    AddParsedEntry(entries, uriStr);
                }
                else if (item is JsonObject objItem)
                {
                    ParseSingleJsonObject(objItem, entries);
                }
            }
            return entries;
        }

        if (root is JsonObject obj)
        {
            if (obj["outbounds"] is JsonArray outbounds && outbounds.Count > 0)
            {
                bool looksLikeSingbox = false;
                foreach (var node in outbounds)
                {
                    if (node is not JsonObject ob) continue;
                    string type = GetStr(ob, "type");
                    if (!ob.ContainsKey("protocol") && SingboxProxyTypes.Contains(type))
                    {
                        looksLikeSingbox = true;
                        break;
                    }
                }

                if (looksLikeSingbox)
                {
                    foreach (var node in outbounds)
                    {
                        if (node is not JsonObject ob) continue;
                        string? uri = ConvertSingboxOutboundToUri(ob);
                        if (uri != null) AddParsedEntry(entries, uri);
                    }
                    if (entries.Count > 0) return entries;
                }

                if (ProxyUriParser.TryParse(text, out var parsed, out _) && parsed != null)
                {
                    string label = parsed.ProtocolLabel;
                    foreach (var node in outbounds)
                    {
                        if (node is not JsonObject ob) continue;
                        string proto = GetStr(ob, "protocol").ToLowerInvariant();
                        if (proto.Length > 0 && !NonProxyXrayProtocols.Contains(proto))
                        {
                            label = proto.ToUpperInvariant();
                            break;
                        }
                    }
                    entries.Add(new ImportedProxyEntry(parsed.DisplayName, label, text));
                    return entries;
                }
            }

            if (obj["servers"] is JsonArray servers && servers.Count > 0)
            {
                foreach (var node in servers)
                {
                    if (node is not JsonObject srv) continue;
                    string host = GetStr(srv, "server");
                    int port = GetInt(srv, "server_port");
                    string method = GetStr(srv, "method");
                    string password = GetStr(srv, "password");
                    if (host.Length == 0 || port is < 1 or > 65535 || method.Length == 0 || password.Length == 0) continue;
                    string remarks = GetStr(srv, "remarks");
                    if (remarks.Length == 0) remarks = $"{host}:{port}";
                    string creds = Base64UrlEncode(Encoding.UTF8.GetBytes($"{method}:{password}"));
                    AddParsedEntry(entries, $"ss://{creds}@{FormatHost(host)}:{port}#{UrlEncode(remarks)}");
                }
                if (entries.Count > 0) return entries;
            }

            ParseSingleJsonObject(obj, entries);
        }

        return entries;
    }

    private static void ParseSingleJsonObject(JsonObject obj, List<ImportedProxyEntry> target)
    {
        if (obj.ContainsKey("protocol"))
        {
            string raw = obj.ToJsonString();
            if (ProxyUriParser.TryParse(raw, out var parsed, out _) && parsed != null)
            {
                target.Add(new ImportedProxyEntry(parsed.DisplayName, parsed.ProtocolLabel, raw));
                return;
            }
        }

        string type = GetStr(obj, "type");
        if (SingboxProxyTypes.Contains(type))
        {
            string? uri = ConvertSingboxOutboundToUri(obj);
            if (uri != null)
            {
                AddParsedEntry(target, uri);
                return;
            }
        }

        if (obj.ContainsKey("add") && obj.ContainsKey("id") && obj.ContainsKey("port"))
        {
            string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(obj.ToJsonString()));
            AddParsedEntry(target, $"vmess://{b64}");
        }
    }

    private static string? ConvertSingboxOutboundToUri(JsonObject obj)
    {
        string type = GetStr(obj, "type").ToLowerInvariant();
        string server = GetStr(obj, "server");
        int port = GetInt(obj, "server_port");
        if (server.Length == 0 || port is < 1 or > 65535) return null;

        string tag = GetStr(obj, "tag");
        if (tag.Length == 0) tag = $"{server}:{port}";
        string hostFormatted = FormatHost(server);

        var tlsObj = obj["tls"] as JsonObject;
        bool tlsEnabled = GetBool(tlsObj, "enabled");
        string sni = GetStr(tlsObj, "server_name");
        bool insecure = GetBool(tlsObj, "insecure");
        string utlsFp = GetStr(tlsObj?["utls"] as JsonObject, "fingerprint");
        var alpnList = new List<string>();
        if (tlsObj?["alpn"] is JsonArray alpnArr)
        {
            foreach (var n in alpnArr)
            {
                string a = n?.ToString().Trim() ?? string.Empty;
                if (a.Length > 0) alpnList.Add(a);
            }
        }

        var realityObj = tlsObj?["reality"] as JsonObject;
        bool realityEnabled = GetBool(realityObj, "enabled");
        string pbk = GetStr(realityObj, "public_key");
        string sid = GetStr(realityObj, "short_id");

        var transportObj = obj["transport"] as JsonObject;
        string rawTransport = GetStr(transportObj, "type").ToLowerInvariant();
        string path = GetStr(transportObj, "path");
        string serviceName = GetStr(transportObj, "service_name");
        string transportHost = transportObj?["host"] switch
        {
            JsonValue v when v.TryGetValue<string>(out var hs) => hs.Trim(),
            JsonArray ha when ha.Count > 0 => ha[0]?.ToString().Trim() ?? string.Empty,
            _ => string.Empty
        };
        if (transportHost.Length == 0 && transportObj?["headers"] is JsonObject headers)
        {
            transportHost = GetHeaderIgnoreCase(headers, "host");
        }

        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (realityEnabled)
        {
            query["security"] = "reality";
            if (pbk.Length > 0) query["pbk"] = pbk;
            if (sid.Length > 0) query["sid"] = sid;
            if (sni.Length > 0) query["sni"] = sni;
            query["fp"] = utlsFp.Length > 0 ? utlsFp : "chrome";
        }
        else if (tlsEnabled)
        {
            query["security"] = "tls";
            if (sni.Length > 0) query["sni"] = sni;
            if (utlsFp.Length > 0) query["fp"] = utlsFp;
            if (alpnList.Count > 0) query["alpn"] = string.Join(",", alpnList);
            if (insecure) query["allowInsecure"] = "1";
        }
        else
        {
            query["security"] = "none";
        }

        switch (rawTransport)
        {
            case "ws":
                query["type"] = "ws";
                if (path.Length > 0) query["path"] = path;
                if (transportHost.Length > 0) query["host"] = transportHost;
                break;
            case "grpc":
                query["type"] = "grpc";
                if (serviceName.Length > 0) query["serviceName"] = serviceName;
                break;
            case "http":
            case "h2":
                query["type"] = "http";
                if (path.Length > 0) query["path"] = path;
                if (transportHost.Length > 0) query["host"] = transportHost;
                break;
            case "httpupgrade":
                query["type"] = "httpupgrade";
                if (path.Length > 0) query["path"] = path;
                if (transportHost.Length > 0) query["host"] = transportHost;
                break;
            default:
                query["type"] = "tcp";
                break;
        }

        switch (type)
        {
            case "vless":
            {
                string uuid = GetStr(obj, "uuid");
                if (uuid.Length == 0) return null;
                query["encryption"] = "none";
                string flow = GetStr(obj, "flow");
                if (flow.Length > 0) query["flow"] = flow;
                return $"vless://{UrlEncode(uuid)}@{hostFormatted}:{port}?{BuildQueryString(query)}#{UrlEncode(tag)}";
            }
            case "vmess":
            {
                string uuid = GetStr(obj, "uuid");
                if (uuid.Length == 0) return null;
                string net = rawTransport switch
                {
                    "ws" or "grpc" or "http" => rawTransport,
                    "h2" => "h2",
                    _ => "tcp"
                };
                string scy = GetStr(obj, "security");
                var vmessObj = new JsonObject
                {
                    ["v"] = "2",
                    ["ps"] = tag,
                    ["add"] = server,
                    ["port"] = port.ToString(),
                    ["id"] = uuid,
                    ["aid"] = GetInt(obj, "alter_id").ToString(),
                    ["scy"] = scy.Length > 0 ? scy : "auto",
                    ["net"] = net,
                    ["type"] = "none",
                    ["host"] = transportHost,
                    ["path"] = net == "grpc" ? serviceName : path,
                    ["tls"] = tlsEnabled ? "tls" : "",
                    ["sni"] = sni,
                    ["fp"] = utlsFp,
                    ["alpn"] = string.Join(",", alpnList)
                };
                string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(vmessObj.ToJsonString()));
                return $"vmess://{b64}";
            }
            case "trojan":
            {
                string password = GetStr(obj, "password");
                if (password.Length == 0) return null;
                return $"trojan://{UrlEncode(password)}@{hostFormatted}:{port}?{BuildQueryString(query)}#{UrlEncode(tag)}";
            }
            case "shadowsocks":
            {
                string method = GetStr(obj, "method");
                string password = GetStr(obj, "password");
                if (method.Length == 0 || password.Length == 0) return null;
                string creds = Base64UrlEncode(Encoding.UTF8.GetBytes($"{method}:{password}"));
                return $"ss://{creds}@{hostFormatted}:{port}#{UrlEncode(tag)}";
            }
            case "socks":
            {
                string auth = BuildAuthPrefix(GetStr(obj, "username"), GetStr(obj, "password"));
                return $"socks5://{auth}{hostFormatted}:{port}#{UrlEncode(tag)}";
            }
            case "http":
            {
                string auth = BuildAuthPrefix(GetStr(obj, "username"), GetStr(obj, "password"));
                string scheme = tlsEnabled ? "https" : "http";
                return $"{scheme}://{auth}{hostFormatted}:{port}#{UrlEncode(tag)}";
            }
            default:
                return null;
        }
    }

    private static List<ImportedProxyEntry> ExtractUriEntries(string text)
    {
        var entries = new List<ImportedProxyEntry>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (Match match in ProxyUriRegex.Matches(text))
        {
            string candidate = TrimTrailingPunctuation(match.Value);
            if (seen.Add(candidate)) AddParsedEntry(entries, candidate);
        }

        if (entries.Count > 0) return entries;

        foreach (Match match in HttpUriRegex.Matches(text))
        {
            string candidate = TrimTrailingPunctuation(match.Value);
            if (!IsExplicitProxyHttpUri(candidate)) continue;
            if (seen.Add(candidate)) AddParsedEntry(entries, candidate);
        }

        return entries;
    }

    private static bool IsExplicitProxyHttpUri(string uri)
    {
        int schemeEnd = uri.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0) return false;
        string rest = uri[(schemeEnd + 3)..];
        int pathEnd = rest.IndexOfAny(['/', '?', '#']);
        string authority = pathEnd >= 0 ? rest[..pathEnd] : rest;
        int at = authority.LastIndexOf('@');
        bool hasUserPass = at > 0 && authority[..at].Contains(':');
        string hostPort = at >= 0 ? authority[(at + 1)..] : authority;
        bool hasPort = hostPort.StartsWith('[')
            ? hostPort.Contains("]:", StringComparison.Ordinal)
            : hostPort.LastIndexOf(':') is > 0 and int idx && int.TryParse(hostPort[(idx + 1)..], out int p) && p is >= 1 and <= 65535;
        return hasPort || hasUserPass;
    }

    private static string TrimTrailingPunctuation(string raw)
    {
        string value = raw.Trim();
        while (value.Length > 0)
        {
            char last = value[^1];
            bool trim = last switch
            {
                ',' or ';' or '.' or '>' => true,
                ')' => value.Count(c => c == ')') > value.Count(c => c == '('),
                ']' => value.Count(c => c == ']') > value.Count(c => c == '['),
                _ => false
            };
            if (trim) value = value[..^1];
            else break;
        }
        return value;
    }

    private static List<ImportedProxyEntry> ParseClashYamlEntries(string text)
    {
        var entries = new List<ImportedProxyEntry>();
        var lines = text.Split(["\r\n", "\n", "\r"], StringSplitOptions.None);
        bool inProxies = false;
        int proxiesIndent = -1;
        int itemIndent = -1;
        var current = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string currentSection = string.Empty;
        string currentSubSection = string.Empty;

        void FlushCurrent()
        {
            if (current.Count == 0) return;
            string? uri = ConvertClashMapToUri(current);
            if (uri != null) AddParsedEntry(entries, uri);
            current.Clear();
            currentSection = string.Empty;
            currentSubSection = string.Empty;
        }

        foreach (string rawLine in lines)
        {
            string stripped = StripYamlComment(rawLine);
            if (string.IsNullOrWhiteSpace(stripped)) continue;
            int indent = 0;
            while (indent < stripped.Length && char.IsWhiteSpace(stripped[indent])) indent++;
            string content = stripped.Trim();

            if (!inProxies)
            {
                if (content == "proxies:" || content.StartsWith("proxies: ", StringComparison.Ordinal))
                {
                    inProxies = true;
                    proxiesIndent = indent;
                    continue;
                }
                if (content.StartsWith("- {", StringComparison.Ordinal) && content.EndsWith('}'))
                {
                    var map = ParseInlineYamlMap(content[2..].Trim());
                    string? uri = ConvertClashMapToUri(map);
                    if (uri != null) AddParsedEntry(entries, uri);
                }
                continue;
            }

            if (indent <= proxiesIndent && !content.StartsWith("- ", StringComparison.Ordinal))
            {
                FlushCurrent();
                inProxies = false;
                continue;
            }

            if (content.StartsWith("- ", StringComparison.Ordinal))
            {
                FlushCurrent();
                itemIndent = indent;
                string rest = content[2..].Trim();
                if (rest.StartsWith('{') && rest.EndsWith('}'))
                {
                    var map = ParseInlineYamlMap(rest);
                    string? uri = ConvertClashMapToUri(map);
                    if (uri != null) AddParsedEntry(entries, uri);
                }
                else if (TrySplitYamlKv(rest, out string k, out string v))
                {
                    current[k.ToLowerInvariant()] = UnquoteYaml(v);
                }
                continue;
            }

            if (itemIndent < 0 || indent <= itemIndent) continue;
            if (!TrySplitYamlKv(content, out string key, out string rawVal)) continue;
            key = key.ToLowerInvariant();
            rawVal = rawVal.Trim();

            if (rawVal.StartsWith('{') && rawVal.EndsWith('}'))
            {
                var nested = ParseInlineYamlMap(rawVal);
                string prefix = currentSection.Length > 0 && indent > itemIndent + 2 ? $"{currentSection}.{key}" : key;
                foreach (var kv in nested)
                {
                    current[$"{prefix}.{kv.Key.ToLowerInvariant()}"] = kv.Value;
                }
                continue;
            }

            if (rawVal.Length == 0)
            {
                if (indent <= itemIndent + 2)
                {
                    currentSection = key;
                    currentSubSection = string.Empty;
                }
                else
                {
                    currentSubSection = key;
                }
                continue;
            }

            string fullKey;
            if (indent <= itemIndent + 2)
            {
                currentSection = string.Empty;
                currentSubSection = string.Empty;
                fullKey = key;
            }
            else if (currentSubSection.Length > 0 && indent >= itemIndent + 6)
            {
                fullKey = $"{currentSection}.{currentSubSection}.{key}";
            }
            else if (currentSection.Length > 0)
            {
                fullKey = $"{currentSection}.{key}";
            }
            else
            {
                fullKey = key;
            }
            current[fullKey] = UnquoteYaml(rawVal);
        }

        FlushCurrent();
        return entries;
    }

    private static Dictionary<string, string> ParseInlineYamlMap(string raw)
    {
        string inner = raw.Trim();
        if (inner.StartsWith('{')) inner = inner[1..];
        if (inner.EndsWith('}')) inner = inner[..^1];

        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var parts = new List<string>();
        var buf = new StringBuilder();
        int braceDepth = 0;
        int bracketDepth = 0;
        char? quote = null;

        foreach (char ch in inner)
        {
            if (quote.HasValue)
            {
                buf.Append(ch);
                if (ch == quote.Value) quote = null;
                continue;
            }
            switch (ch)
            {
                case '"' or '\'':
                    quote = ch;
                    buf.Append(ch);
                    break;
                case '{':
                    braceDepth++;
                    buf.Append(ch);
                    break;
                case '}':
                    braceDepth--;
                    buf.Append(ch);
                    break;
                case '[':
                    bracketDepth++;
                    buf.Append(ch);
                    break;
                case ']':
                    bracketDepth--;
                    buf.Append(ch);
                    break;
                case ',' when braceDepth == 0 && bracketDepth == 0:
                    parts.Add(buf.ToString());
                    buf.Clear();
                    break;
                default:
                    buf.Append(ch);
                    break;
            }
        }
        if (buf.Length > 0) parts.Add(buf.ToString());

        foreach (string part in parts)
        {
            if (!TrySplitYamlKv(part.Trim(), out string k, out string v)) continue;
            k = k.ToLowerInvariant();
            v = v.Trim();
            if (v.StartsWith('{') && v.EndsWith('}'))
            {
                foreach (var nested in ParseInlineYamlMap(v))
                {
                    result[$"{k}.{nested.Key.ToLowerInvariant()}"] = nested.Value;
                }
            }
            else
            {
                result[k] = UnquoteYaml(v);
            }
        }
        return result;
    }

    private static string? ConvertClashMapToUri(Dictionary<string, string> map)
    {
        if (!map.TryGetValue("type", out var rawType)) return null;
        string type = rawType.ToLowerInvariant();
        string server = GetMap(map, "server");
        if (!int.TryParse(GetMap(map, "port"), out int port) || server.Length == 0 || port is < 1 or > 65535) return null;

        string name = GetMap(map, "name");
        if (name.Length == 0) name = $"{server}:{port}";
        string hostFormatted = FormatHost(server);
        bool tls = string.Equals(GetMap(map, "tls"), "true", StringComparison.OrdinalIgnoreCase);
        string sni = FirstNonEmpty(GetMap(map, "servername"), GetMap(map, "sni"));
        string fp = FirstNonEmpty(GetMap(map, "client-fingerprint"), GetMap(map, "fp"));
        string network = FirstNonEmpty(GetMap(map, "network"), "tcp").ToLowerInvariant();
        bool skipCert = string.Equals(GetMap(map, "skip-cert-verify"), "true", StringComparison.OrdinalIgnoreCase);
        string wsPath = FirstNonEmpty(GetMap(map, "ws-opts.path"), GetMap(map, "ws-path"));
        string wsHost = FirstNonEmpty(GetMap(map, "ws-opts.headers.host"), GetMap(map, "ws-headers.host"));
        string grpcService = FirstNonEmpty(GetMap(map, "grpc-opts.grpc-service-name"), GetMap(map, "grpc-service-name"));
        string h2Path = GetMap(map, "h2-opts.path");
        string h2Host = UnquoteYaml(GetMap(map, "h2-opts.host").Trim('[', ']').Split(',')[0].Trim());
        string pbk = GetMap(map, "reality-opts.public-key");
        string sid = GetMap(map, "reality-opts.short-id");

        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (pbk.Length > 0)
        {
            query["security"] = "reality";
            query["pbk"] = pbk;
            if (sid.Length > 0) query["sid"] = sid;
            if (sni.Length > 0) query["sni"] = sni;
            query["fp"] = fp.Length > 0 ? fp : "chrome";
        }
        else if (tls)
        {
            query["security"] = "tls";
            if (sni.Length > 0) query["sni"] = sni;
            if (fp.Length > 0) query["fp"] = fp;
            if (skipCert) query["allowInsecure"] = "1";
        }
        else
        {
            query["security"] = "none";
        }

        switch (network)
        {
            case "ws":
                query["type"] = "ws";
                if (wsPath.Length > 0) query["path"] = wsPath;
                if (wsHost.Length > 0) query["host"] = wsHost;
                break;
            case "grpc":
                query["type"] = "grpc";
                if (grpcService.Length > 0) query["serviceName"] = grpcService;
                break;
            case "h2":
            case "http":
                query["type"] = "http";
                if (h2Path.Length > 0) query["path"] = h2Path;
                if (h2Host.Length > 0) query["host"] = h2Host;
                break;
            default:
                query["type"] = "tcp";
                break;
        }

        switch (type)
        {
            case "vless":
            {
                string uuid = GetMap(map, "uuid");
                if (uuid.Length == 0) return null;
                query["encryption"] = "none";
                string flow = GetMap(map, "flow");
                if (flow.Length > 0) query["flow"] = flow;
                return $"vless://{UrlEncode(uuid)}@{hostFormatted}:{port}?{BuildQueryString(query)}#{UrlEncode(name)}";
            }
            case "vmess":
            {
                string uuid = GetMap(map, "uuid");
                if (uuid.Length == 0) return null;
                string aid = FirstNonEmpty(GetMap(map, "alterid"), "0");
                string scy = FirstNonEmpty(GetMap(map, "cipher"), "auto");
                var vmessObj = new JsonObject
                {
                    ["v"] = "2",
                    ["ps"] = name,
                    ["add"] = server,
                    ["port"] = port.ToString(),
                    ["id"] = uuid,
                    ["aid"] = aid,
                    ["scy"] = scy,
                    ["net"] = network == "h2" ? "h2" : network,
                    ["type"] = "none",
                    ["host"] = network == "h2" ? h2Host : wsHost,
                    ["path"] = network == "grpc" ? grpcService : (network == "h2" ? h2Path : wsPath),
                    ["tls"] = tls ? "tls" : "",
                    ["sni"] = sni,
                    ["fp"] = fp
                };
                string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(vmessObj.ToJsonString()));
                return $"vmess://{b64}";
            }
            case "trojan":
            {
                string password = GetMap(map, "password");
                if (password.Length == 0) return null;
                if (!tls && pbk.Length == 0) query["security"] = "tls";
                return $"trojan://{UrlEncode(password)}@{hostFormatted}:{port}?{BuildQueryString(query)}#{UrlEncode(name)}";
            }
            case "ss":
            case "shadowsocks":
            {
                string method = GetMap(map, "cipher");
                string password = GetMap(map, "password");
                if (method.Length == 0 || password.Length == 0) return null;
                string creds = Base64UrlEncode(Encoding.UTF8.GetBytes($"{method}:{password}"));
                return $"ss://{creds}@{hostFormatted}:{port}#{UrlEncode(name)}";
            }
            case "socks5":
            {
                string auth = BuildAuthPrefix(GetMap(map, "username"), GetMap(map, "password"));
                return $"socks5://{auth}{hostFormatted}:{port}#{UrlEncode(name)}";
            }
            case "http":
            {
                string auth = BuildAuthPrefix(GetMap(map, "username"), GetMap(map, "password"));
                string scheme = tls ? "https" : "http";
                return $"{scheme}://{auth}{hostFormatted}:{port}#{UrlEncode(name)}";
            }
            default:
                return null;
        }
    }

    private static void AddParsedEntry(List<ImportedProxyEntry> target, string uriOrJson)
    {
        if (ProxyUriParser.TryParse(uriOrJson, out var parsed, out _) && parsed != null)
        {
            target.Add(new ImportedProxyEntry(parsed.DisplayName, parsed.ProtocolLabel, uriOrJson.Trim()));
        }
    }

    private static bool IsGzip(byte[] bytes) => bytes.Length >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B;

    private static bool TryDecompressGzipLimited(byte[] bytes, int maxBytes, out byte[]? inflated, out string error)
    {
        inflated = null;
        error = string.Empty;
        try
        {
            using var input = new MemoryStream(bytes);
            using var gzip = new GZipStream(input, CompressionMode.Decompress);
            using var output = new MemoryStream();
            byte[] buf = new byte[8192];
            int total = 0;
            int read;
            while ((read = gzip.Read(buf, 0, buf.Length)) > 0)
            {
                total += read;
                if (total > maxBytes)
                {
                    error = "Decompressed file exceeds 2 MB limit.";
                    return false;
                }
                output.Write(buf, 0, read);
            }
            inflated = output.ToArray();
            return true;
        }
        catch (Exception ex)
        {
            error = $"Failed to decompress gzip file: {ex.Message}";
            return false;
        }
    }

    private static bool IsLikelyBinary(byte[] bytes)
    {
        int sampleLen = Math.Min(bytes.Length, 8192);
        int controlCount = 0;
        for (int i = 0; i < sampleLen; i++)
        {
            byte b = bytes[i];
            if (b == 0) return true;
            if (b < 0x09 || b is >= 0x0E and <= 0x1F) controlCount++;
        }
        return controlCount * 20 > sampleLen;
    }

    private static string StripYamlComment(string line)
    {
        char? quote = null;
        for (int i = 0; i < line.Length; i++)
        {
            char ch = line[i];
            if (quote.HasValue)
            {
                if (ch == quote.Value) quote = null;
                continue;
            }
            if (ch is '"' or '\'') quote = ch;
            else if (ch == '#' && (i == 0 || char.IsWhiteSpace(line[i - 1]))) return line[..i];
        }
        return line;
    }

    private static bool TrySplitYamlKv(string text, out string key, out string value)
    {
        key = string.Empty;
        value = string.Empty;
        int idx = text.IndexOf(':');
        if (idx <= 0) return false;
        key = text[..idx].Trim();
        if (key.Length == 0) return false;
        value = text[(idx + 1)..].Trim();
        return true;
    }

    private static string UnquoteYaml(string value)
    {
        string v = value.Trim();
        if (v.Length >= 2 && ((v[0] == '"' && v[^1] == '"') || (v[0] == '\'' && v[^1] == '\'')))
        {
            return v[1..^1];
        }
        return v;
    }

    private static string GetStr(JsonObject? obj, string key) => obj?[key]?.ToString().Trim() ?? string.Empty;

    private static int GetInt(JsonObject? obj, string key) =>
        int.TryParse(GetStr(obj, key), out int v) ? v : 0;

    private static bool GetBool(JsonObject? obj, string key) =>
        string.Equals(GetStr(obj, key), "true", StringComparison.OrdinalIgnoreCase);

    private static string GetMap(Dictionary<string, string> map, string key) =>
        map.TryGetValue(key, out var val) ? val.Trim() : string.Empty;

    private static string FirstNonEmpty(params string[] values)
    {
        foreach (string v in values)
        {
            if (!string.IsNullOrWhiteSpace(v)) return v.Trim();
        }
        return string.Empty;
    }

    private static string GetHeaderIgnoreCase(JsonObject headers, string target)
    {
        foreach (var kv in headers)
        {
            if (string.Equals(kv.Key, target, StringComparison.OrdinalIgnoreCase))
            {
                return kv.Value?.ToString().Trim() ?? string.Empty;
            }
        }
        return string.Empty;
    }

    private static string BuildAuthPrefix(string user, string pass) =>
        user.Length == 0 && pass.Length == 0 ? string.Empty : $"{UrlEncode(user)}:{UrlEncode(pass)}@";

    private static string BuildQueryString(Dictionary<string, string> query) =>
        string.Join("&", query.Select(kv => $"{UrlEncode(kv.Key)}={UrlEncode(kv.Value)}"));

    private static string FormatHost(string host) =>
        host.Contains(':') && !host.StartsWith('[') ? $"[{host}]" : host;

    private static string UrlEncode(string value) => Uri.EscapeDataString(value);

    private static string ExtractExtension(string name)
    {
        try { return Path.GetExtension(name).ToLowerInvariant(); }
        catch { return string.Empty; }
    }

    private static byte[]? TryDecodeBase64Flexible(string input)
    {
        try
        {
            string cleaned = input.Replace('-', '+').Replace('_', '/');
            int mod = cleaned.Length % 4;
            if (mod == 2) cleaned += "==";
            else if (mod == 3) cleaned += "=";
            return Convert.FromBase64String(cleaned);
        }
        catch
        {
            return null;
        }
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
