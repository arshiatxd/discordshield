using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace DiscordTunnel.Services
{
    public static class SystemUtilities
    {
        [DllImport("wininet.dll", SetLastError = true)]
        private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        private const int InternetOptionSettingsChanged = 39;
        private const int InternetOptionRefresh = 37;
        private const string InternetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        private const string ShieldRegistryKey = @"Software\DiscordShield";
        private const string SavedPacValueName = "SavedAutoConfigURL";
        private const string PacPrefix = "http://127.0.0.1:1085/";
        private const string PacEndpoint = "http://127.0.0.1:1085/discord-shield.pac";

        private static readonly string[] DiscordFlavors = { "Discord", "DiscordPTB", "DiscordCanary", "DiscordDevelopment" };

        private static HttpListener? _pacListener;
        private static CancellationTokenSource? _pacCts;

        public static void TerminateProcessByName(string name)
        {
            try
            {
                foreach (var process in Process.GetProcessesByName(name))
                {
                    using (process)
                    {
                        try
                        {
                            process.Kill();
                            process.WaitForExit(400);
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        public static void StopDriverService() => RunSystemTool("sc.exe", "stop WinDivert", 800);

        public static void FlushDnsCache() => RunSystemTool("ipconfig.exe", "/flushdns", 800);

        public static string DeployDiscordBridge(string coreDir)
        {
            int deployed = 0;
            int locked = 0;
            int foundDirs = 0;
            bool running = false;

            try
            {
                foreach (string flavor in DiscordFlavors)
                {
                    try
                    {
                        var procs = Process.GetProcessesByName(flavor);
                        if (procs.Length > 0) running = true;
                        foreach (var p in procs) p.Dispose();
                    }
                    catch { }
                }

                string versionDllSource = Path.Combine(coreDir, "version.dll");
                string droverIniSource = Path.Combine(coreDir, "drover.ini");
                string droverPacketSource = Path.Combine(coreDir, "drover-packet.bin");
                if (!File.Exists(versionDllSource) || !File.Exists(droverIniSource)) return "missing_core";

                long sourceDllLength = new FileInfo(versionDllSource).Length;
                byte[] sourceIniBytes = File.ReadAllBytes(droverIniSource);
                bool hasPacket = File.Exists(droverPacketSource);
                long sourcePacketLength = hasPacket ? new FileInfo(droverPacketSource).Length : 0;

                var localRoots = new System.Collections.Generic.List<string>();
                string primaryLocal = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrWhiteSpace(primaryLocal)) localRoots.Add(primaryLocal);

                bool anyFoundPrimary = false;
                foreach (string flavor in DiscordFlavors)
                {
                    string basePath = Path.Combine(primaryLocal, flavor);
                    if (Directory.Exists(basePath))
                    {
                        anyFoundPrimary = true;
                        break;
                    }
                }

                if (!anyFoundPrimary)
                {
                    try
                    {
                        string usersDir = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users");
                        if (Directory.Exists(usersDir))
                        {
                            foreach (string userDir in Directory.GetDirectories(usersDir))
                            {
                                string candidate = Path.Combine(userDir, "AppData", "Local");
                                if (Directory.Exists(candidate) && !string.Equals(candidate, primaryLocal, StringComparison.OrdinalIgnoreCase))
                                {
                                    localRoots.Add(candidate);
                                }
                            }
                        }
                    }
                    catch { }
                }

                foreach (string localAppData in localRoots)
                {
                    foreach (string flavor in DiscordFlavors)
                    {
                        string basePath = Path.Combine(localAppData, flavor);
                        if (!Directory.Exists(basePath)) continue;

                        foreach (string appDir in EnumerateDiscordClientDirectories(basePath))
                        {
                            foundDirs++;
                            try
                            {
                                string targetDll = Path.Combine(appDir, "version.dll");
                                string targetIni = Path.Combine(appDir, "drover.ini");
                                string targetPacket = Path.Combine(appDir, "drover-packet.bin");
                                bool touched = false;

                                if (!File.Exists(targetDll) || new FileInfo(targetDll).Length != sourceDllLength)
                                {
                                    File.Copy(versionDllSource, targetDll, true);
                                    touched = true;
                                }

                                if (!File.Exists(targetIni) || !File.ReadAllBytes(targetIni).AsSpan().SequenceEqual(sourceIniBytes))
                                {
                                    File.WriteAllBytes(targetIni, sourceIniBytes);
                                    touched = true;
                                }

                                if (hasPacket && (!File.Exists(targetPacket) || new FileInfo(targetPacket).Length != sourcePacketLength))
                                {
                                    File.Copy(droverPacketSource, targetPacket, true);
                                    touched = true;
                                }

                                if (touched || File.Exists(targetDll)) deployed++;
                            }
                            catch (IOException) { locked++; }
                            catch (UnauthorizedAccessException) { locked++; }
                            catch { }
                        }
                    }
                }
            }
            catch { return "error"; }

            if (foundDirs == 0) return running ? "not_found, running=true" : "not_found";
            return $"deployed={deployed}, locked={locked}, running={(running ? "true" : "false")}";
        }

        public static void CleanupDiscordBridge()
        {
            try
            {
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

                foreach (string flavor in DiscordFlavors)
                {
                    string basePath = Path.Combine(localAppData, flavor);
                    if (!Directory.Exists(basePath)) continue;

                    foreach (string appDir in EnumerateDiscordClientDirectories(basePath))
                    {
                        DeleteFileQuietly(Path.Combine(appDir, "drover.ini"));
                        DeleteFileQuietly(Path.Combine(appDir, "drover-packet.bin"));
                        DeleteFileQuietly(Path.Combine(appDir, "version.dll"));
                    }
                }
            }
            catch { }
        }

        private static System.Collections.Generic.IEnumerable<string> EnumerateDiscordClientDirectories(string basePath)
        {
            foreach (string pattern in new[] { "app-*", "phoenix-*" })
            {
                string[] dirs;
                try { dirs = Directory.GetDirectories(basePath, pattern); }
                catch { continue; }

                foreach (string dir in dirs)
                {
                    if (File.Exists(Path.Combine(dir, "Discord.exe")))
                    {
                        yield return dir;
                    }
                }
            }
        }

        public static void CleanupLegacyArtifacts()
        {
            TerminateProcessByName("ciadpi");
            TerminateProcessByName("xray");
            TerminateProcessByName("winws");
            TerminateProcessByName("DiscordShieldEngine");

            try
            {
                string hostsPath = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
                if (!File.Exists(hostsPath)) return;

                string current = File.ReadAllText(hostsPath);
                const string header = "# Discord Shield Managed Hosts";
                const string footer = "# End Discord Shield Managed Hosts";
                int start = current.IndexOf(header, StringComparison.Ordinal);
                if (start < 0) return;

                int end = current.IndexOf(footer, StringComparison.Ordinal);
                end = end >= 0 ? end + footer.Length : current.Length;

                string updated = current.Remove(start, end - start).TrimEnd();
                File.WriteAllText(hostsPath, string.IsNullOrEmpty(updated) ? string.Empty : updated + Environment.NewLine);
                FlushDnsCache();
            }
            catch { }
        }

        public static void EnableBrowserProxy()
        {
            StartPacServer();

            try
            {
                using var internetKey = Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true);
                if (internetKey == null) return;

                if (internetKey.GetValue("AutoConfigURL") is string currentUrl &&
                    !string.IsNullOrWhiteSpace(currentUrl) &&
                    !currentUrl.Contains("127.0.0.1:1085", StringComparison.OrdinalIgnoreCase))
                {
                    using var appKey = Registry.CurrentUser.CreateSubKey(ShieldRegistryKey);
                    appKey?.SetValue(SavedPacValueName, currentUrl, RegistryValueKind.String);
                }

                internetKey.SetValue("AutoConfigURL", PacEndpoint, RegistryValueKind.String);
                RefreshWinINet();
            }
            catch { }
        }

        public static void DisableBrowserProxy()
        {
            StopPacServer();

            try
            {
                using var internetKey = Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true);
                if (internetKey == null) return;

                if (internetKey.GetValue("AutoConfigURL") is string currentUrl &&
                    currentUrl.Contains("127.0.0.1:1085", StringComparison.OrdinalIgnoreCase))
                {
                    using var appKey = Registry.CurrentUser.OpenSubKey(ShieldRegistryKey, writable: true);
                    if (appKey?.GetValue(SavedPacValueName) is string previousUrl &&
                        !string.IsNullOrWhiteSpace(previousUrl))
                    {
                        internetKey.SetValue("AutoConfigURL", previousUrl, RegistryValueKind.String);
                        appKey.DeleteValue(SavedPacValueName, throwOnMissingValue: false);
                    }
                    else
                    {
                        internetKey.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
                    }

                    RefreshWinINet();
                }
            }
            catch { }
        }

        private static void RefreshWinINet()
        {
            InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
        }

        public static string BuildPacScript() =>
            "function FindProxyForURL(url, host) {\n" +
            "  var h = host.toLowerCase();\n" +
            "  var domains = [\n" +
            "    \"discord.com\", \"discord.gg\", \"discordapp.com\", \"discordapp.net\",\n" +
            "    \"discord.media\", \"discordcdn.com\", \"discord.co\", \"discord.gift\",\n" +
            "    \"discord.gifts\", \"discord.app\", \"discord.new\", \"discord.design\",\n" +
            "    \"discord.dev\", \"discord.status\", \"discord.store\", \"discordstatus.com\",\n" +
            "    \"discord-activities.com\", \"discordactivities.com\", \"discordmerch.com\",\n" +
            "    \"discordpartygames.com\", \"discordsays.com\", \"discordsez.com\",\n" +
            "    \"discord.tools\", \"discordvibeapps.com\",\n" +
            "    \"dis.gd\", \"inv.wtf\", \"cloudflare-ech.com\", \"sentry.io\", \"sentry-cdn.com\",\n" +
            "    \"discord-attachments-uploads-prd.storage.googleapis.com\",\n" +
            "    \"telegram.org\", \"t.me\", \"telegram.me\", \"telegra.ph\", \"telesco.pe\",\n" +
            "    \"tdesktop.com\", \"cdn-telegram.org\", \"tx.me\", \"tg.dev\"\n" +
            "  ];\n" +
            "  for (var i = 0; i < domains.length; i++) {\n" +
            "    var d = domains[i];\n" +
            "    if (h === d || dnsDomainIs(h, \".\" + d)) {\n" +
            "      return \"PROXY 127.0.0.1:1080; SOCKS5 127.0.0.1:1080; DIRECT\";\n" +
            "    }\n" +
            "  }\n" +
            "  if (/^149\\.154\\.(16[0-9]|17[0-5])\\./.test(h) ||\n" +
            "      /^91\\.108\\.([4-9]|1[0-9]|2[0-3]|5[6-9])\\./.test(h) ||\n" +
            "      /^95\\.161\\.(6[4-9]|7[0-9])\\./.test(h)) {\n" +
            "    return \"PROXY 127.0.0.1:1080; SOCKS5 127.0.0.1:1080; DIRECT\";\n" +
            "  }\n" +
            "  return \"DIRECT\";\n" +
            "}\n";

        private static void StartPacServer()
        {
            if (_pacListener != null) return;

            try
            {
                _pacCts = new CancellationTokenSource();
                var token = _pacCts.Token;

                _pacListener = new HttpListener();
                _pacListener.Prefixes.Add(PacPrefix);
                _pacListener.Start();

                byte[] pacBytes = Encoding.UTF8.GetBytes(BuildPacScript());

                Task.Run(async () =>
                {
                    while (!token.IsCancellationRequested && _pacListener is { IsListening: true })
                    {
                        try
                        {
                            var ctx = await _pacListener.GetContextAsync().ConfigureAwait(false);
                            ctx.Response.ContentType = "application/x-ns-proxy-autoconfig";
                            ctx.Response.Headers["Cache-Control"] = "no-store";
                            ctx.Response.ContentLength64 = pacBytes.Length;
                            await ctx.Response.OutputStream.WriteAsync(pacBytes, 0, pacBytes.Length, token).ConfigureAwait(false);
                            ctx.Response.Close();
                        }
                        catch (OperationCanceledException) { break; }
                        catch (ObjectDisposedException) { break; }
                        catch { }
                    }
                }, token);
            }
            catch { }
        }

        private static void StopPacServer()
        {
            try { _pacCts?.Cancel(); } catch { }
            try { _pacListener?.Stop(); } catch { }
            try { _pacListener?.Close(); } catch { }
            _pacListener = null;
            _pacCts?.Dispose();
            _pacCts = null;
        }

        public static bool IsCellularOrTetheredNetwork()
        {
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

                    if (ni.NetworkInterfaceType is NetworkInterfaceType.Wwanpp or NetworkInterfaceType.Wwanpp2)
                    {
                        return true;
                    }

                    string meta = $"{ni.Name} {ni.Description}";
                    if (meta.Contains("RNDIS", StringComparison.OrdinalIgnoreCase)
                        || meta.Contains("mobile", StringComparison.OrdinalIgnoreCase)
                        || meta.Contains("cellular", StringComparison.OrdinalIgnoreCase)
                        || meta.Contains("tether", StringComparison.OrdinalIgnoreCase)
                        || meta.Contains("hotspot", StringComparison.OrdinalIgnoreCase)
                        || meta.Contains("android", StringComparison.OrdinalIgnoreCase)
                        || meta.Contains("iphone", StringComparison.OrdinalIgnoreCase)
                        || meta.Contains("apple mobile", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }

                    var props = ni.GetIPProperties();
                    foreach (var gw in props.GatewayAddresses)
                    {
                        if (gw.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        string ip = gw.Address.ToString();
                        if (ip.StartsWith("192.168.42.", StringComparison.Ordinal)
                            || ip.StartsWith("192.168.43.", StringComparison.Ordinal)
                            || ip.StartsWith("172.20.10.", StringComparison.Ordinal)
                            || ip.StartsWith("192.168.137.", StringComparison.Ordinal))
                        {
                            return true;
                        }
                    }
                }
            }
            catch { }

            return false;
        }

        private static void DeleteFileQuietly(string path)
        {
            try
            {
                if (File.Exists(path)) File.Delete(path);
            }
            catch { }
        }

        private static void RunSystemTool(string fileName, string arguments, int timeoutMs)
        {
            try
            {
                string path = Path.Combine(Environment.SystemDirectory, fileName);
                if (!File.Exists(path)) return;

                using var process = Process.Start(new ProcessStartInfo
                {
                    FileName = path,
                    Arguments = arguments,
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
                process?.WaitForExit(timeoutMs);
            }
            catch { }
        }
    }
}
