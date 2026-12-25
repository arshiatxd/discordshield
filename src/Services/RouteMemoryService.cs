namespace DiscordTunnel.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Win32;

public sealed class RouteMemoryService
{
    private const string RegistryPath = @"Software\DiscordShield";
    private const string RegistryValue = "RouteMemory";
    private const int MaxEntries = 16;
    private const int MaxFailures = 2;
    private static readonly TimeSpan EntryTtl = TimeSpan.FromDays(7);

    private readonly object _sync = new();
    private Dictionary<string, RouteEntry> _entries;

    public RouteMemoryService()
    {
        _entries = LoadFromRegistry();
    }

    public static string ComputeCurrentNetworkKey(bool isCellular)
    {
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                var props = ni.GetIPProperties();
                var gw = props.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork);
                if (gw == null) continue;
                var dns = props.DnsAddresses.FirstOrDefault(d => d.AddressFamily == AddressFamily.InterNetwork);
                string kind = isCellular ? "cell" : "wired";
                return $"net:{kind}:{gw.Address}/{(dns != null ? dns.ToString() : "none")}";
            }
        }
        catch { }
        return isCellular ? "net:cell:unknown" : "net:wired:unknown";
    }

    public (string RegionCode, string StrategyLabel)? GetRemembered(string networkKey)
    {
        if (string.IsNullOrWhiteSpace(networkKey)) return null;
        lock (_sync)
        {
            PruneLocked();
            if (!_entries.TryGetValue(networkKey, out var entry)) return null;
            if (string.IsNullOrWhiteSpace(entry.RegionCode) || string.IsNullOrWhiteSpace(entry.StrategyLabel)) return null;
            return (entry.RegionCode, entry.StrategyLabel);
        }
    }

    public void RecordSuccess(string networkKey, string regionCode, string strategyLabel)
    {
        if (string.IsNullOrWhiteSpace(networkKey) || string.IsNullOrWhiteSpace(regionCode) || string.IsNullOrWhiteSpace(strategyLabel)) return;
        lock (_sync)
        {
            _entries[networkKey] = new RouteEntry
            {
                RegionCode = regionCode,
                StrategyLabel = strategyLabel,
                UpdatedUtcMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                Failures = 0
            };
            PruneLocked();
            SaveToRegistryLocked();
        }
    }

    public void RecordFailure(string networkKey, string regionCode, string strategyLabel)
    {
        if (string.IsNullOrWhiteSpace(networkKey)) return;
        lock (_sync)
        {
            if (!_entries.TryGetValue(networkKey, out var entry)) return;
            if (!string.Equals(entry.RegionCode, regionCode, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(entry.StrategyLabel, strategyLabel, StringComparison.Ordinal))
            {
                return;
            }
            entry.Failures++;
            if (entry.Failures >= MaxFailures)
            {
                _entries.Remove(networkKey);
            }
            SaveToRegistryLocked();
        }
    }

    private void PruneLocked()
    {
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long cutoffMs = nowMs - (long)EntryTtl.TotalMilliseconds;
        var expired = _entries.Where(kv => kv.Value.UpdatedUtcMs < cutoffMs).Select(kv => kv.Key).ToList();
        foreach (var k in expired) _entries.Remove(k);

        if (_entries.Count > MaxEntries)
        {
            var drop = _entries.OrderBy(kv => kv.Value.UpdatedUtcMs).Take(_entries.Count - MaxEntries).Select(kv => kv.Key).ToList();
            foreach (var k in drop) _entries.Remove(k);
        }
    }

    private static Dictionary<string, RouteEntry> LoadFromRegistry()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegistryPath);
            string? json = key?.GetValue(RegistryValue) as string;
            if (string.IsNullOrWhiteSpace(json)) return new(StringComparer.Ordinal);
            var parsed = JsonSerializer.Deserialize<Dictionary<string, RouteEntry>>(json);
            return parsed != null ? new Dictionary<string, RouteEntry>(parsed, StringComparer.Ordinal) : new(StringComparer.Ordinal);
        }
        catch
        {
            return new(StringComparer.Ordinal);
        }
    }

    private void SaveToRegistryLocked()
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RegistryPath);
            key?.SetValue(RegistryValue, JsonSerializer.Serialize(_entries), RegistryValueKind.String);
        }
        catch { }
    }

    private sealed class RouteEntry
    {
        public string RegionCode { get; set; } = string.Empty;
        public string StrategyLabel { get; set; } = string.Empty;
        public long UpdatedUtcMs { get; set; }
        public int Failures { get; set; }
    }
}
