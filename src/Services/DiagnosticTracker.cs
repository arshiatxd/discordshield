namespace DiscordTunnel.Services;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

public sealed class DiagnosticTracker
{
    private const int MaxEvents = 60;
    private const int MaxXrayLines = 15;
    private const int MaxEngineLines = 10;
    private const int MaxRelayErrors = 5;

    private static readonly object GlobalLock = new();
    private static readonly Queue<string> Events = new();
    private static readonly Queue<string> XrayLines = new();
    private static readonly Queue<string> EngineLines = new();
    private static readonly Queue<string> RelayErrors = new();
    private static string _lastUpdateStatus = "pending";
    private static string _lastImportSummary = string.Empty;
    private static string _lastCustomProxyTest = string.Empty;
    private static string _lastXraySummary = string.Empty;
    private static int? _lastXrayExitCode;

    private static readonly Regex UuidRegex = new(@"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", RegexOptions.Compiled);
    private static readonly Regex UserInfoRegex = new(@"://[^/@\s]+:[^/@\s]+@", RegexOptions.Compiled);
    private static readonly Regex QuerySecretRegex = new(@"([?&](?:password|publicKey|shortId|pbk|sid|id)=)[^&\s#]+", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex JsonSecretRegex = new(@"(""(?:password|publicKey|shortId|pbk|sid|id)""\s*:\s*"")[^""]*("")", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly object _syncRoot = new();
    private readonly List<StepRecord> _steps = new();
    private string _appVersion = "unknown";
    private string _regionCode = "none";
    private string _networkType = "Broadband/Wi-Fi";
    private string _customProxyStatus = "off";
    private string _coreDir = string.Empty;
    private bool _isElevated;
    private DateTime _startedUtc = DateTime.UtcNow;
    private string _systemDnsStatus = "pending";
    private string _dohStatus = "pending";
    private string _dnsRedirectStatus = "off";
    private bool _dnsGateActive;
    private long _dnsGateIntercepted;
    private long _dnsGateAnswered;
    private int _dnsGateError;
    private long _totalConnections;
    private long _failedConnections;
    private long _dohResolutions;
    private long _edgeFallbacks;
    private bool _udpDesyncActive;
    private bool _udpDtlsOnly;
    private long _udpDesyncPackets;
    private long _udpDiscoveryPackets;
    private long _udpStunPackets;
    private long _udpDtlsPackets;
    private long _udpIpv6Packets;
    private long _udpQuicDropped;
    private int _udpDesyncError;
    private string _bridgeStatus = "pending";
    private string _routeMemoryStatus = "none";
    private string _auxRelayStatus = string.Empty;

    public void SetCoreDirectory(string coreDir)
    {
        lock (_syncRoot)
        {
            _coreDir = coreDir ?? string.Empty;
        }
    }

    public void BeginSession(string appVersion, string regionCode, bool isElevated, string networkType = "Broadband/Wi-Fi", string customProxy = "off")
    {
        lock (_syncRoot)
        {
            var cleanedVersion = string.IsNullOrWhiteSpace(appVersion) ? "unknown" : appVersion.Trim();
            if (cleanedVersion.StartsWith("v", StringComparison.OrdinalIgnoreCase))
            {
                cleanedVersion = cleanedVersion.Substring(1);
            }

            _appVersion = cleanedVersion;
            _regionCode = string.IsNullOrWhiteSpace(regionCode) ? "none" : regionCode.Trim();
            _networkType = string.IsNullOrWhiteSpace(networkType) ? "Broadband/Wi-Fi" : networkType.Trim();
            _customProxyStatus = string.IsNullOrWhiteSpace(customProxy) ? "off" : customProxy.Trim();
            _isElevated = isElevated;
            _startedUtc = DateTime.UtcNow;
            _systemDnsStatus = "pending";
            _dohStatus = "pending";
            _dnsRedirectStatus = "off";
            _dnsGateActive = false;
            _dnsGateIntercepted = 0;
            _dnsGateAnswered = 0;
            _dnsGateError = 0;
            _totalConnections = 0;
            _failedConnections = 0;
            _dohResolutions = 0;
            _edgeFallbacks = 0;
            _udpDesyncActive = false;
            _udpDtlsOnly = false;
            _udpDesyncPackets = 0;
            _udpDiscoveryPackets = 0;
            _udpStunPackets = 0;
            _udpDtlsPackets = 0;
            _udpIpv6Packets = 0;
            _udpQuicDropped = 0;
            _udpDesyncError = 0;
            _bridgeStatus = "pending";
            _routeMemoryStatus = "none";
            _auxRelayStatus = string.Empty;
            _steps.Clear();
        }
        RecordEvent("SESSION", $"start region={regionCode} network={networkType} custom={customProxy}");
    }

    public void SetDnsProbe(string systemDnsStatus, string dohStatus)
    {
        lock (_syncRoot)
        {
            _systemDnsStatus = string.IsNullOrWhiteSpace(systemDnsStatus) ? "unknown" : systemDnsStatus.Trim();
            _dohStatus = string.IsNullOrWhiteSpace(dohStatus) ? "unknown" : dohStatus.Trim();
        }
    }

    public void SetDnsRedirect(string status)
    {
        lock (_syncRoot)
        {
            _dnsRedirectStatus = string.IsNullOrWhiteSpace(status) ? "off" : status.Trim();
        }
    }

    public void SetDnsGate(bool isActive, long interceptedQueries, long answeredQueries, int errorCode = 0)
    {
        lock (_syncRoot)
        {
            _dnsGateActive = isActive;
            _dnsGateIntercepted = interceptedQueries;
            _dnsGateAnswered = answeredQueries;
            _dnsGateError = isActive ? 0 : errorCode;
        }
    }

    public void RecordStep(string regionCode, string strategyLabel, bool engineEnabled, bool engineAlive, bool proxyAlive, long elapsedMs, bool success, string detail, string? engineState = null)
    {
        var sanitizedDetail = Sanitize(detail);
        var safeRegion = string.IsNullOrWhiteSpace(regionCode) ? "none" : regionCode.Trim();
        var safeStrategy = string.IsNullOrWhiteSpace(strategyLabel) ? "none" : strategyLabel.Trim();
        var resolvedEngineState = string.IsNullOrWhiteSpace(engineState) ? (engineAlive ? "alive" : "down") : engineState.Trim();

        lock (_syncRoot)
        {
            while (_steps.Count >= 24)
            {
                _steps.RemoveAt(0);
            }

            _steps.Add(new StepRecord(
                safeRegion,
                safeStrategy,
                engineEnabled,
                resolvedEngineState,
                proxyAlive,
                elapsedMs,
                success,
                sanitizedDetail));
        }

        string tag = success ? "PASS" : "FAIL";
        RecordEvent("STEP", $"{tag} {safeRegion}/{safeStrategy} engine={resolvedEngineState} proxy={(proxyAlive ? "alive" : "down")} {elapsedMs}ms {sanitizedDetail}".Trim());
    }

    public void SetRelayStats(long totalConnections, long dohResolutions, long edgeFallbacks, long failedConnections = 0)
    {
        lock (_syncRoot)
        {
            _totalConnections = totalConnections;
            _failedConnections = failedConnections;
            _dohResolutions = dohResolutions;
            _edgeFallbacks = edgeFallbacks;
        }
    }

    public void SetUdpDesync(
        bool isActive,
        long desyncedPackets,
        int errorCode = 0,
        long discoveryPackets = 0,
        long stunPackets = 0,
        long dtlsPackets = 0,
        long ipv6Packets = 0,
        bool dtlsOnly = false,
        long quicDropped = 0)
    {
        lock (_syncRoot)
        {
            _udpDesyncActive = isActive;
            _udpDtlsOnly = dtlsOnly;
            _udpDesyncPackets = desyncedPackets;
            _udpDiscoveryPackets = discoveryPackets;
            _udpStunPackets = stunPackets;
            _udpDtlsPackets = dtlsPackets;
            _udpIpv6Packets = ipv6Packets;
            _udpQuicDropped = quicDropped;
            _udpDesyncError = isActive ? 0 : errorCode;
        }
    }

    public void SetBridgeStatus(string status)
    {
        lock (_syncRoot)
        {
            _bridgeStatus = string.IsNullOrWhiteSpace(status) ? "unknown" : Sanitize(status);
        }
    }

    public void SetRouteMemoryStatus(string status)
    {
        lock (_syncRoot)
        {
            _routeMemoryStatus = string.IsNullOrWhiteSpace(status) ? "none" : Sanitize(status);
        }
    }

    public void SetAuxRelayStatus(string status)
    {
        lock (_syncRoot)
        {
            _auxRelayStatus = string.IsNullOrWhiteSpace(status) ? string.Empty : Sanitize(status);
        }
    }

    public static void RecordEvent(string tag, string message)
    {
        string entry = $"{DateTime.UtcNow:HH:mm:ss.fff}Z [{tag}] {Sanitize(message)}";
        lock (GlobalLock)
        {
            if (Events.Count >= MaxEvents) Events.Dequeue();
            Events.Enqueue(entry);
        }
    }

    public static void SetUpdateStatus(string status)
    {
        string clean = Sanitize(status);
        lock (GlobalLock) { _lastUpdateStatus = clean; }
        RecordEvent("UPDATE", clean);
    }

    public static void SetImportSummary(string summary)
    {
        string clean = Sanitize(summary);
        lock (GlobalLock) { _lastImportSummary = clean; }
        RecordEvent("IMPORT", clean);
    }

    public static void SetCustomProxyTest(string summary)
    {
        string clean = Sanitize(summary);
        lock (GlobalLock) { _lastCustomProxyTest = clean; }
        RecordEvent("PROXY-TEST", clean);
    }

    public static void BeginXrayRun(string configSummary)
    {
        string clean = Sanitize(configSummary);
        lock (GlobalLock)
        {
            _lastXraySummary = clean;
            _lastXrayExitCode = null;
            XrayLines.Clear();
        }
        RecordEvent("XRAY", $"start {clean}");
    }

    public static void AppendXrayLine(string line)
    {
        string clean = Sanitize(line);
        if (clean.Length == 0) return;
        lock (GlobalLock)
        {
            if (XrayLines.Count >= MaxXrayLines) XrayLines.Dequeue();
            XrayLines.Enqueue(clean);
        }
    }

    public static void SetXrayExit(int exitCode)
    {
        lock (GlobalLock) { _lastXrayExitCode = exitCode; }
        RecordEvent("XRAY", $"exit code={exitCode}");
    }

    public static void AppendEngineLine(string line)
    {
        string clean = Sanitize(line);
        if (clean.Length == 0) return;
        lock (GlobalLock)
        {
            if (EngineLines.Count >= MaxEngineLines) EngineLines.Dequeue();
            EngineLines.Enqueue(clean);
        }
    }

    public static void RecordRelayError(string error)
    {
        string clean = Sanitize(error);
        if (clean.Length == 0) return;
        lock (GlobalLock)
        {
            if (RelayErrors.Count >= MaxRelayErrors) RelayErrors.Dequeue();
            RelayErrors.Enqueue($"{DateTime.UtcNow:HH:mm:ss.fff}Z {clean}");
        }
    }

    public string BuildReport()
    {
        lock (_syncRoot)
        {
            var sb = new StringBuilder();
            sb.AppendLine("Discord Shield Diagnostics");
            sb.AppendLine($"Version: v{_appVersion}");
            sb.AppendLine($"OS: {Environment.OSVersion.VersionString}");
            sb.AppendLine($"Runtime: .NET {Environment.Version} | Arch: {RuntimeInformation.ProcessArchitecture}");
            sb.AppendLine($"Elevated: {_isElevated}");
            sb.AppendLine($"Network: {_networkType}");
            if (!string.IsNullOrWhiteSpace(_coreDir))
            {
                sb.AppendLine($"Core Files: {DescribeCoreFiles(_coreDir)}");
            }
            sb.AppendLine($"Adapters: {DescribeActiveAdapters()}");
            sb.AppendLine($"Custom Proxy: {_customProxyStatus}");
            sb.AppendLine($"Region: {_regionCode}");
            sb.AppendLine($"Started: {_startedUtc:u}");
            sb.AppendLine($"System DNS: {_systemDnsStatus}");
            sb.AppendLine($"DoH: {_dohStatus}");
            sb.AppendLine($"DNS Redirect: {_dnsRedirectStatus}");
            string gateErrSuffix = !_dnsGateActive && _dnsGateError != 0 ? $", err=0x{_dnsGateError:x8}" : string.Empty;
            sb.AppendLine($"DNS Gate: {(_dnsGateActive ? "active" : "inactive")} (intercepted={_dnsGateIntercepted}, answered={_dnsGateAnswered}{gateErrSuffix})");
            sb.AppendLine($"Relay: connections={_totalConnections}, failed={_failedConnections}, doh={_dohResolutions}, edge_fallback={_edgeFallbacks}");
            string udpErrSuffix = !_udpDesyncActive && _udpDesyncError != 0 ? $", err=0x{_udpDesyncError:x8}" : string.Empty;
            string mode = _udpDtlsOnly ? "dtls" : "full";
            sb.AppendLine($"UDP Desync: {(_udpDesyncActive ? "active" : "inactive")} (mode={mode}, packets={_udpDesyncPackets}, discovery={_udpDiscoveryPackets}, stun={_udpStunPackets}, dtls={_udpDtlsPackets}, v6={_udpIpv6Packets}, quic_drop={_udpQuicDropped}{udpErrSuffix})");
            sb.AppendLine($"Discord Bridge: {_bridgeStatus}");
            sb.AppendLine($"Route Memory: {_routeMemoryStatus}");
            if (_auxRelayStatus.Length > 0) sb.AppendLine($"Aux Relay: {_auxRelayStatus}");

            lock (GlobalLock)
            {
                sb.AppendLine($"Update Check: {_lastUpdateStatus}");
                if (_lastImportSummary.Length > 0) sb.AppendLine($"Last Import: {_lastImportSummary}");
                if (_lastCustomProxyTest.Length > 0) sb.AppendLine($"Last Proxy Test: {_lastCustomProxyTest}");
                if (_lastXraySummary.Length > 0 || XrayLines.Count > 0)
                {
                    string exitStr = _lastXrayExitCode.HasValue ? _lastXrayExitCode.Value.ToString() : "running/none";
                    sb.AppendLine($"Xray Core: {_lastXraySummary} (exit={exitStr})");
                    foreach (string line in XrayLines) sb.AppendLine($"  | {line}");
                }
                if (EngineLines.Count > 0)
                {
                    sb.AppendLine("Engine Output:");
                    foreach (string line in EngineLines) sb.AppendLine($"  | {line}");
                }
                if (RelayErrors.Count > 0)
                {
                    sb.AppendLine("Recent Relay Errors:");
                    foreach (string err in RelayErrors) sb.AppendLine($"  ! {err}");
                }
            }

            sb.AppendLine("Steps:");
            if (_steps.Count == 0)
            {
                sb.AppendLine("  (none)");
            }
            else
            {
                foreach (var step in _steps)
                {
                    var outcome = step.Success ? "[PASS]" : "[FAIL]";
                    var proxyStatus = step.ProxyAlive ? "alive" : "down";
                    var suffix = string.IsNullOrWhiteSpace(step.Detail) ? string.Empty : $" - {step.Detail}";
                    sb.AppendLine($"  {outcome} {step.RegionCode}/{step.StrategyLabel} engine={step.EngineState}(en={step.EngineEnabled}) proxy={proxyStatus} {step.ElapsedMs}ms{suffix}");
                }
            }

            lock (GlobalLock)
            {
                if (Events.Count > 0)
                {
                    sb.AppendLine("Recent Events:");
                    var list = Events.ToList();
                    int start = Math.Max(0, list.Count - 30);
                    for (int i = start; i < list.Count; i++)
                    {
                        sb.AppendLine($"  {list[i]}");
                    }
                }
            }

            return sb.ToString().TrimEnd();
        }
    }

    private static string DescribeCoreFiles(string coreDir)
    {
        try
        {
            string[] files = ["winws.exe", "ciadpi.exe", "xray.exe", "WinDivert64.sys", "version.dll"];
            return string.Join(", ", files.Select(name =>
            {
                string full = Path.Combine(coreDir, name);
                return File.Exists(full) ? $"{name}={new FileInfo(full).Length}B" : $"{name}=missing";
            }));
        }
        catch
        {
            return "unavailable";
        }
    }

    private static string DescribeActiveAdapters()
    {
        try
        {
            var items = new List<string>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                var props = nic.GetIPProperties();
                if (props.GatewayAddresses.Count == 0) continue;
                int mtu = 0;
                try { mtu = props.GetIPv4Properties()?.Mtu ?? 0; } catch { }
                string dns = string.Join(",", props.DnsAddresses.Take(4).Select(a => a.ToString()));
                items.Add($"{nic.NetworkInterfaceType}(mtu={mtu},dns=[{dns}])");
                if (items.Count >= 3) break;
            }
            return items.Count > 0 ? string.Join("; ", items) : "none";
        }
        catch
        {
            return "unavailable";
        }
    }

    public static string Sanitize(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        var cleaned = input.Trim().Replace("\r", " ").Replace("\n", " ");

        var userName = Environment.UserName;
        if (!string.IsNullOrEmpty(userName) && userName.Length > 1)
        {
            cleaned = cleaned.Replace(userName, "<user>", StringComparison.OrdinalIgnoreCase);
        }

        var machineName = Environment.MachineName;
        if (!string.IsNullOrEmpty(machineName) && machineName.Length > 1)
        {
            cleaned = cleaned.Replace(machineName, "<machine>", StringComparison.OrdinalIgnoreCase);
        }

        var userDomain = Environment.UserDomainName;
        if (!string.IsNullOrEmpty(userDomain) && userDomain.Length > 1)
        {
            cleaned = cleaned.Replace(userDomain, "<domain>", StringComparison.OrdinalIgnoreCase);
        }

        cleaned = UserInfoRegex.Replace(cleaned, "://<redacted>@");
        cleaned = QuerySecretRegex.Replace(cleaned, "$1<redacted>");
        cleaned = JsonSecretRegex.Replace(cleaned, "$1<redacted>$2");
        cleaned = UuidRegex.Replace(cleaned, "<uuid>");

        return cleaned;
    }

    private sealed record StepRecord(
        string RegionCode,
        string StrategyLabel,
        bool EngineEnabled,
        string EngineState,
        bool ProxyAlive,
        long ElapsedMs,
        bool Success,
        string Detail);
}
