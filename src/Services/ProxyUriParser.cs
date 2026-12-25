namespace DiscordTunnel.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;

public enum ProxyTransportKind
{
    Socks5,
    Http,
    Xray
}

public sealed record ParsedCustomProxy(
    ProxyTransportKind Kind,
    string ProtocolLabel,
    string DisplayName,
    string Host = "",
    int Port = 0,
    string? Username = null,
    string? Password = null,
    string? XrayOutboundJson = null,
    string? RawXrayConfigJson = null);

public static class ProxyUriParser
{
    public static bool TryParse(string? rawInput, out ParsedCustomProxy? parsed, out string error)
    {
        parsed = null;
        error = string.Empty;
        string text = (rawInput ?? string.Empty).Trim();
        if (text.Length == 0)
        {
            error = "Enter a proxy or V2Ray URI.";
            return false;
        }

        try
        {
            parsed = text switch
            {
                _ when text.StartsWith('{') => ParseRawJson(text),
                _ when text.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase)
                    || text.StartsWith("socks://", StringComparison.OrdinalIgnoreCase)
                    => ParseStandardProxy(text, ProxyTransportKind.Socks5, "SOCKS5"),
                _ when text.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                    || text.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                    => ParseStandardProxy(text, ProxyTransportKind.Http, "HTTP"),
                _ when text.StartsWith("vless://", StringComparison.OrdinalIgnoreCase) => ParseVless(text),
                _ when text.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase) => ParseVmess(text),
                _ when text.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase) => ParseTrojan(text),
                _ when text.StartsWith("ss://", StringComparison.OrdinalIgnoreCase) => ParseShadowsocks(text),
                _ => throw new ArgumentException("Unsupported URI scheme. Use vless://, vmess://, trojan://, ss://, socks5://, http://, or JSON.")
            };
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static string BuildXrayConfig(ParsedCustomProxy parsed, int localSocksPort)
    {
        var inbound = new JsonObject
        {
            ["tag"] = "socks-in",
            ["listen"] = "127.0.0.1",
            ["port"] = localSocksPort,
            ["protocol"] = "socks",
            ["settings"] = new JsonObject
            {
                ["auth"] = "noauth",
                ["udp"] = true
            }
        };

        if (!string.IsNullOrWhiteSpace(parsed.RawXrayConfigJson))
        {
            var root = JsonNode.Parse(parsed.RawXrayConfigJson)!.AsObject();
            root["inbounds"] = new JsonArray(inbound);
            if (!root.ContainsKey("log"))
            {
                root["log"] = new JsonObject { ["loglevel"] = "warning" };
            }
            return root.ToJsonString();
        }

        if (string.IsNullOrWhiteSpace(parsed.XrayOutboundJson))
        {
            throw new ArgumentException("Missing Xray outbound configuration.");
        }

        var proxyOutbound = JsonNode.Parse(parsed.XrayOutboundJson)!.AsObject();
        proxyOutbound["tag"] = "proxy";

        var config = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "warning" },
            ["inbounds"] = new JsonArray(inbound),
            ["outbounds"] = new JsonArray(
                proxyOutbound,
                new JsonObject { ["tag"] = "direct", ["protocol"] = "freedom" })
        };
        return config.ToJsonString();
    }

    private static ParsedCustomProxy ParseStandardProxy(string text, ProxyTransportKind kind, string label)
    {
        var (noFrag, frag) = SplitFragment(text);
        var uri = new Uri(noFrag);
        if (string.IsNullOrWhiteSpace(uri.Host)) throw new ArgumentException($"Missing host in {label} URI.");
        int port = uri.Port > 0 ? uri.Port : (text.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? 443 : 1080);
        ValidatePort(port);

        string? user = null;
        string? pass = null;
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            int sep = uri.UserInfo.IndexOf(':');
            if (sep >= 0)
            {
                user = UrlDecode(uri.UserInfo[..sep]);
                pass = UrlDecode(uri.UserInfo[(sep + 1)..]);
            }
            else
            {
                user = UrlDecode(uri.UserInfo);
            }
        }

        string name = !string.IsNullOrWhiteSpace(frag) ? frag : $"{uri.Host}:{port}";
        return new ParsedCustomProxy(kind, label, name, uri.Host, port, user, pass);
    }

    private static ParsedCustomProxy ParseVless(string text)
    {
        var (noFrag, frag) = SplitFragment(text);
        var uri = new Uri(noFrag);
        if (string.IsNullOrWhiteSpace(uri.UserInfo)) throw new ArgumentException("VLESS URI missing UUID.");
        if (string.IsNullOrWhiteSpace(uri.Host)) throw new ArgumentException("VLESS URI missing host.");
        int port = uri.Port > 0 ? uri.Port : 443;
        ValidatePort(port);
        var query = ParseQuery(uri.Query);

        var settings = new JsonObject
        {
            ["address"] = uri.Host,
            ["port"] = port,
            ["id"] = UrlDecode(uri.UserInfo),
            ["encryption"] = query.TryGetValue("encryption", out var enc) && !string.IsNullOrWhiteSpace(enc) ? enc : "none"
        };
        if (query.TryGetValue("flow", out var flow) && !string.IsNullOrWhiteSpace(flow))
        {
            settings["flow"] = flow;
        }

        var outbound = new JsonObject
        {
            ["protocol"] = "vless",
            ["settings"] = settings,
            ["streamSettings"] = BuildStreamSettings(query, uri.Host)
        };

        string label = query.TryGetValue("security", out var sec) && !string.IsNullOrWhiteSpace(sec) && !sec.Equals("none", StringComparison.OrdinalIgnoreCase)
            ? $"VLESS+{sec.ToUpperInvariant()}"
            : "VLESS";
        string name = !string.IsNullOrWhiteSpace(frag) ? frag : $"{uri.Host}:{port}";
        return new ParsedCustomProxy(ProxyTransportKind.Xray, label, name, uri.Host, port, XrayOutboundJson: outbound.ToJsonString());
    }

    private static ParsedCustomProxy ParseVmess(string text)
    {
        var (noFrag, frag) = SplitFragment(text);
        string encoded = noFrag[8..].Trim();
        if (encoded.Length == 0) throw new ArgumentException("VMess URI payload is empty.");
        string decoded = Encoding.UTF8.GetString(DecodeBase64Flexible(encoded));
        var json = JsonNode.Parse(decoded)?.AsObject() ?? throw new ArgumentException("Invalid VMess JSON payload.");

        string host = GetJsonString(json, "add").Trim();
        if (host.Length == 0) throw new ArgumentException("VMess URI missing address.");
        int port = GetJsonInt(json, "port");
        ValidatePort(port);
        string uuid = GetJsonString(json, "id").Trim();
        if (uuid.Length == 0) throw new ArgumentException("VMess URI missing UUID.");
        int aid = GetJsonInt(json, "aid");
        string scy = GetJsonString(json, "scy");
        if (string.IsNullOrWhiteSpace(scy)) scy = "auto";

        string net = GetJsonString(json, "net").ToLowerInvariant();
        if (net.Length == 0) net = "tcp";
        string tls = GetJsonString(json, "tls").ToLowerInvariant();

        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["type"] = net == "h2" ? "http" : net,
            ["security"] = tls == "tls" ? "tls" : "none"
        };
        AddIfNonEmpty(query, "sni", GetJsonString(json, "sni"));
        AddIfNonEmpty(query, "host", GetJsonString(json, "host"));
        AddIfNonEmpty(query, "path", GetJsonString(json, "path"));
        AddIfNonEmpty(query, "alpn", GetJsonString(json, "alpn"));
        AddIfNonEmpty(query, "fp", GetJsonString(json, "fp"));
        if (net == "tcp") AddIfNonEmpty(query, "headerType", GetJsonString(json, "type"));
        if (net == "grpc") AddIfNonEmpty(query, "serviceName", GetJsonString(json, "path"));

        var outbound = new JsonObject
        {
            ["protocol"] = "vmess",
            ["settings"] = new JsonObject
            {
                ["address"] = host,
                ["port"] = port,
                ["id"] = uuid,
                ["alterId"] = aid,
                ["security"] = scy
            },
            ["streamSettings"] = BuildStreamSettings(query, host)
        };

        string ps = GetJsonString(json, "ps");
        string name = !string.IsNullOrWhiteSpace(ps) ? ps : (!string.IsNullOrWhiteSpace(frag) ? frag : $"{host}:{port}");
        string label = tls == "tls" ? "VMESS+TLS" : "VMESS";
        return new ParsedCustomProxy(ProxyTransportKind.Xray, label, name, host, port, XrayOutboundJson: outbound.ToJsonString());
    }

    private static ParsedCustomProxy ParseTrojan(string text)
    {
        var (noFrag, frag) = SplitFragment(text);
        var uri = new Uri(noFrag);
        if (string.IsNullOrWhiteSpace(uri.UserInfo)) throw new ArgumentException("Trojan URI missing password.");
        if (string.IsNullOrWhiteSpace(uri.Host)) throw new ArgumentException("Trojan URI missing host.");
        int port = uri.Port > 0 ? uri.Port : 443;
        ValidatePort(port);
        var query = ParseQuery(uri.Query);
        if (!query.ContainsKey("security")) query["security"] = "tls";

        var outbound = new JsonObject
        {
            ["protocol"] = "trojan",
            ["settings"] = new JsonObject
            {
                ["address"] = uri.Host,
                ["port"] = port,
                ["password"] = UrlDecode(uri.UserInfo)
            },
            ["streamSettings"] = BuildStreamSettings(query, uri.Host)
        };

        string name = !string.IsNullOrWhiteSpace(frag) ? frag : $"{uri.Host}:{port}";
        return new ParsedCustomProxy(ProxyTransportKind.Xray, "TROJAN", name, uri.Host, port, XrayOutboundJson: outbound.ToJsonString());
    }

    private static ParsedCustomProxy ParseShadowsocks(string text)
    {
        var (noFrag, frag) = SplitFragment(text);
        string body = noFrag[5..].Trim();
        if (body.Length == 0) throw new ArgumentException("Shadowsocks URI is empty.");

        string method;
        string password;
        string host;
        int port;

        int atIdx = body.LastIndexOf('@');
        if (atIdx >= 0)
        {
            string userPart = body[..atIdx];
            string hostPart = body[(atIdx + 1)..].Split('?', '/')[0];
            (host, port) = SplitHostPort(hostPart);
            string creds = userPart.Contains(':') ? userPart : Encoding.UTF8.GetString(DecodeBase64Flexible(userPart));
            int colon = creds.IndexOf(':');
            if (colon <= 0) throw new ArgumentException("Shadowsocks credentials invalid.");
            method = creds[..colon];
            password = creds[(colon + 1)..];
        }
        else
        {
            string decoded = Encoding.UTF8.GetString(DecodeBase64Flexible(body.Split('?')[0]));
            int innerAt = decoded.LastIndexOf('@');
            if (innerAt <= 0) throw new ArgumentException("Shadowsocks URI missing host separator.");
            string creds = decoded[..innerAt];
            int colon = creds.IndexOf(':');
            if (colon <= 0) throw new ArgumentException("Shadowsocks credentials invalid.");
            method = creds[..colon];
            password = creds[(colon + 1)..];
            (host, port) = SplitHostPort(decoded[(innerAt + 1)..]);
        }

        ValidatePort(port);
        var outbound = new JsonObject
        {
            ["protocol"] = "shadowsocks",
            ["settings"] = new JsonObject
            {
                ["address"] = host,
                ["port"] = port,
                ["method"] = method,
                ["password"] = password
            }
        };

        string name = !string.IsNullOrWhiteSpace(frag) ? frag : $"{host}:{port}";
        return new ParsedCustomProxy(ProxyTransportKind.Xray, "SS", name, host, port, XrayOutboundJson: outbound.ToJsonString());
    }

    private static ParsedCustomProxy ParseRawJson(string text)
    {
        var obj = JsonNode.Parse(text)?.AsObject() ?? throw new ArgumentException("Invalid JSON.");
        if (obj["outbounds"] is JsonArray outbounds && outbounds.Count > 0)
        {
            string proto = outbounds[0]?["protocol"]?.ToString()?.ToUpperInvariant() ?? "JSON";
            if (proto.Length == 0) proto = "JSON";
            return new ParsedCustomProxy(ProxyTransportKind.Xray, proto, "Custom Xray JSON", RawXrayConfigJson: obj.ToJsonString());
        }
        if (obj.ContainsKey("protocol"))
        {
            string proto = obj["protocol"]?.ToString()?.ToUpperInvariant() ?? "JSON";
            if (proto.Length == 0) proto = "JSON";
            return new ParsedCustomProxy(ProxyTransportKind.Xray, proto, $"Custom {proto} Outbound", XrayOutboundJson: obj.ToJsonString());
        }
        throw new ArgumentException("JSON must be an Xray config with 'outbounds' or an outbound with 'protocol'.");
    }

    private static JsonObject BuildStreamSettings(Dictionary<string, string> query, string defaultHost)
    {
        string rawNet = query.TryGetValue("type", out var t) && !string.IsNullOrWhiteSpace(t) ? t.ToLowerInvariant() : "tcp";
        string network = rawNet switch
        {
            "raw" => "tcp",
            "h2" => "http",
            "splithttp" => "xhttp",
            _ => rawNet
        };
        string security = query.TryGetValue("security", out var s) && !string.IsNullOrWhiteSpace(s) ? s.ToLowerInvariant() : "none";

        var stream = new JsonObject
        {
            ["network"] = network,
            ["security"] = security
        };

        string sni = GetDictOrNull(query, "sni") ?? GetDictOrNull(query, "host") ?? defaultHost;
        string fp = GetDictOrNull(query, "fp") ?? "chrome";
        string? alpnRaw = GetDictOrNull(query, "alpn");
        bool allowInsecure = query.TryGetValue("allowInsecure", out var ai) && (ai == "1" || ai.Equals("true", StringComparison.OrdinalIgnoreCase));

        if (security == "tls")
        {
            var tls = new JsonObject
            {
                ["serverName"] = sni,
                ["fingerprint"] = fp
            };
            if (!string.IsNullOrWhiteSpace(alpnRaw))
            {
                var arr = new JsonArray();
                foreach (var a in alpnRaw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    arr.Add(a);
                }
                if (arr.Count > 0) tls["alpn"] = arr;
            }
            if (allowInsecure) tls["allowInsecure"] = true;
            stream["tlsSettings"] = tls;
        }
        else if (security == "reality")
        {
            stream["realitySettings"] = new JsonObject
            {
                ["serverName"] = sni,
                ["fingerprint"] = fp,
                ["publicKey"] = GetDictOrNull(query, "pbk") ?? string.Empty,
                ["shortId"] = GetDictOrNull(query, "sid") ?? string.Empty,
                ["spiderX"] = GetDictOrNull(query, "spx") ?? "/"
            };
        }

        switch (network)
        {
            case "ws":
                var ws = new JsonObject { ["path"] = GetDictOrNull(query, "path") ?? "/" };
                if (GetDictOrNull(query, "host") is string wsHost)
                {
                    ws["host"] = wsHost;
                }
                stream["wsSettings"] = ws;
                break;
            case "grpc":
                var grpc = new JsonObject { ["serviceName"] = GetDictOrNull(query, "serviceName") ?? GetDictOrNull(query, "path") ?? string.Empty };
                if (string.Equals(GetDictOrNull(query, "mode"), "multi", StringComparison.OrdinalIgnoreCase))
                {
                    grpc["multiMode"] = true;
                }
                stream["grpcSettings"] = grpc;
                break;
            case "httpupgrade":
                var hu = new JsonObject { ["path"] = GetDictOrNull(query, "path") ?? "/" };
                if (GetDictOrNull(query, "host") is string huHost) hu["host"] = huHost;
                stream["httpupgradeSettings"] = hu;
                break;
            case "xhttp":
                var xh = new JsonObject { ["path"] = GetDictOrNull(query, "path") ?? "/" };
                if (GetDictOrNull(query, "host") is string xhHost) xh["host"] = xhHost;
                if (GetDictOrNull(query, "mode") is string xhMode) xh["mode"] = xhMode;
                stream["xhttpSettings"] = xh;
                break;
            case "http":
                var http = new JsonObject { ["path"] = GetDictOrNull(query, "path") ?? "/" };
                if (GetDictOrNull(query, "host") is string hHost) http["host"] = new JsonArray(hHost);
                stream["httpSettings"] = http;
                break;
            case "tcp":
                if (string.Equals(GetDictOrNull(query, "headerType"), "http", StringComparison.OrdinalIgnoreCase))
                {
                    string path = GetDictOrNull(query, "path") ?? "/";
                    var hostArr = new JsonArray();
                    string? rawHost = GetDictOrNull(query, "host");
                    if (!string.IsNullOrWhiteSpace(rawHost))
                    {
                        foreach (var h in rawHost.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        {
                            hostArr.Add(h);
                        }
                    }
                    if (hostArr.Count == 0) hostArr.Add(defaultHost);
                    stream["tcpSettings"] = new JsonObject
                    {
                        ["header"] = new JsonObject
                        {
                            ["type"] = "http",
                            ["request"] = new JsonObject
                            {
                                ["path"] = new JsonArray(path),
                                ["headers"] = new JsonObject { ["Host"] = hostArr }
                            }
                        }
                    };
                }
                break;
        }

        return stream;
    }

    private static (string Before, string? Fragment) SplitFragment(string input)
    {
        int idx = input.IndexOf('#');
        if (idx < 0) return (input, null);
        return (input[..idx], UrlDecode(input[(idx + 1)..]));
    }

    private static Dictionary<string, string> ParseQuery(string rawQuery)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string trimmed = rawQuery.TrimStart('?');
        if (trimmed.Length == 0) return map;
        foreach (var pair in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            if (eq >= 0) map[UrlDecode(pair[..eq])] = UrlDecode(pair[(eq + 1)..]);
            else map[UrlDecode(pair)] = string.Empty;
        }
        return map;
    }

    private static (string Host, int Port) SplitHostPort(string hostPort)
    {
        if (hostPort.StartsWith('['))
        {
            int close = hostPort.IndexOf(']');
            if (close < 0) throw new ArgumentException("Invalid IPv6 host.");
            string h = hostPort[1..close];
            string pStr = hostPort[(close + 1)..].TrimStart(':');
            if (!int.TryParse(pStr, out int p)) throw new ArgumentException("Invalid port.");
            return (h, p);
        }
        int colon = hostPort.LastIndexOf(':');
        if (colon <= 0) throw new ArgumentException("Missing port in host:port.");
        if (!int.TryParse(hostPort[(colon + 1)..], out int port)) throw new ArgumentException("Invalid port.");
        return (hostPort[..colon], port);
    }

    private static void ValidatePort(int port)
    {
        if (port is < 1 or > 65535) throw new ArgumentException("Port must be between 1 and 65535.");
    }

    private static string UrlDecode(string value)
    {
        try { return Uri.UnescapeDataString(value); }
        catch { return value; }
    }

    private static byte[] DecodeBase64Flexible(string input)
    {
        string cleaned = input.Trim().Replace("\r", "").Replace("\n", "").Replace('-', '+').Replace('_', '/');
        int mod = cleaned.Length % 4;
        if (mod == 2) cleaned += "==";
        else if (mod == 3) cleaned += "=";
        return Convert.FromBase64String(cleaned);
    }

    private static string? GetDictOrNull(Dictionary<string, string> dict, string key) =>
        dict.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val) ? val : null;

    private static void AddIfNonEmpty(Dictionary<string, string> dict, string key, string value)
    {
        if (!string.IsNullOrWhiteSpace(value)) dict[key] = value;
    }

    private static string GetJsonString(JsonObject obj, string key) =>
        obj[key]?.ToString() ?? string.Empty;

    private static int GetJsonInt(JsonObject obj, string key)
    {
        var node = obj[key];
        if (node == null) return 0;
        if (int.TryParse(node.ToString(), out int parsed)) return parsed;
        return 0;
    }
}
