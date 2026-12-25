using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using DiscordTunnel.Models;

namespace DiscordTunnel.Services
{
    public static class RegionCatalog
    {
        public const string AutoCode = "AUTO";
        public const int DefaultIndex = 0;

        private const string WinwsBase =
            "--wf-tcp=80,443,2053,2083,2087,2096,8443";

        private static readonly HttpClient GeoClient = new() { Timeout = TimeSpan.FromSeconds(1.5) };

        private static string BuildWinws(string mediaRule, string webRule) =>
            $"{WinwsBase} --filter-tcp=2053,2083,2087,2096,8443 --hostlist=discord-list.txt {mediaRule} --new --filter-tcp=80,443 --hostlist=discord-list.txt {webRule}";

        public static IReadOnlyList<RegionOption> All { get; } = new List<RegionOption>
        {
            new()
            {
                Code = AutoCode,
                Name = "Auto-Detect",
                ShortName = "Auto-Detect",
                Description = "Geo-Aware Route Verification",
                Strategies = new List<BypassStrategy>()
            },
            new()
            {
                Code = "IR",
                Name = "Iran",
                ShortName = "Iran",
                Description = "All-ISP Home, Fiber, TD-LTE & Cellular Desync + DoH",
                Strategies = new List<BypassStrategy>
                {
                    new()
                    {
                        Label = "Multi-ISP (BadSeq SNI Spoof)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-badseq-increment=-1000 --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.digikala.com",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-badseq-increment=-1000 --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.digikala.com"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -M h,d -A torst,ssl_err -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -s 1+s -f -1+s -t 6 -Q rand -n www.digikala.com -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Shatel / TCI / Asiatech (WSSize + BadSeq)",
                        EngineArguments = BuildWinws(
                            "--wssize=1:6 --dpi-desync=fake,multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-badseq-increment=-10000 --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.aparat.com",
                            "--wssize=1:6 --dpi-desync=fake,multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-badseq-increment=-10000 --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.aparat.com"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -f -1+s -t 5 -Q rand -n www.arvancloud.ir -M h,d -A torst,ssl_err -r 1+s -d 1+s -s 3+s -M h,d -A torst,ssl_err -r 1+s -s 1:4:8+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Sabanet / Asiatech / TD-LTE (DataNoAck + Timed SNI)",
                        FragmentMode = TlsFragmentMode.SniTimedSplit,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,fakeddisorder --dpi-desync-split-pos=midsld --dpi-desync-repeats=6 --dpi-desync-fooling=datanoack --dpi-desync-fake-tls-mod=rnd,dupsid,sni=divar.ir",
                            "--dpi-desync=fake,fakeddisorder --dpi-desync-split-pos=midsld --dpi-desync-repeats=6 --dpi-desync-fooling=datanoack --dpi-desync-fake-tls-mod=rnd,dupsid,sni=divar.ir")
                    },
                    new()
                    {
                        Label = "Sabanet / TCI / Pishgaman (HostFakeSplit + Micro-Fragment)",
                        FragmentMode = TlsFragmentMode.MicroTimedFragment,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,hostfakesplit --dpi-desync-hostfakesplit-mod=host=www.digikala.com --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-badseq-increment=-1000",
                            "--dpi-desync=fake,hostfakesplit --dpi-desync-hostfakesplit-mod=host=www.digikala.com --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-badseq-increment=-1000")
                    },
                    new()
                    {
                        Label = "HiWeb / ParsOnline (WSSize + TTL=4 Split2)",
                        EngineArguments = BuildWinws(
                            "--wssize=1:6 --dpi-desync=fake,split2 --dpi-desync-split-pos=1,midsld --dpi-desync-ttl=4 --dpi-desync-repeats=6 --dpi-desync-fake-tls-mod=rnd,dupsid,sni=snapp.ir",
                            "--wssize=1:6 --dpi-desync=fake,split2 --dpi-desync-split-pos=1,midsld --dpi-desync-ttl=4 --dpi-desync-repeats=6 --dpi-desync-fake-tls-mod=rnd,dupsid,sni=snapp.ir"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -f -1+s -t 4 -Q rand -n www.digikala.com -s 1+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Shatel / Legacy FakedSplit (MD5Sig)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,fakedsplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,fakedsplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -f -1+s -t 5 -Q rand -n www.arvancloud.ir -M h,d -A torst,ssl_err -r 1+s -d 1+s -s 3+s -M h,d -A torst,ssl_err -r 1+s -s 1:4:8+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Cellular / TD-LTE (Timed SNI Fragment)",
                        CellularFriendly = true,
                        FragmentMode = TlsFragmentMode.SniTimedSplit,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2")
                    },
                    new()
                    {
                        Label = "Cellular Micro-Split (No Fake)",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -M h,d -A torst,ssl_err -r 1+s -q 1 -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "MCI / Irancell / Rightel (SeqOvl + Timed Micro)",
                        CellularFriendly = true,
                        FragmentMode = TlsFragmentMode.MicroTimedFragment,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=568 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=568 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin")
                    },
                    new()
                    {
                        Label = "Cellular BadSum + Domestic SNI",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badsum --dpi-desync-fake-tls-mod=rnd,dupsid,sni=divar.ir",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badsum --dpi-desync-fake-tls-mod=rnd,dupsid,sni=divar.ir"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -d 1+s -s 2+s -M h,d -A torst,ssl_err -r 1+s -f -1+s -t 3 -Q rand -n divar.ir -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Cellular TS Disorder",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=ts --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.aparat.com",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=ts --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.aparat.com"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -q 1 -M h,d -A torst,ssl_err -r 1+s -s 1:2:8+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Timed Micro-Fragment (No Driver)",
                        CellularFriendly = true,
                        FragmentMode = TlsFragmentMode.MicroTimedFragment,
                        EngineArguments = string.Empty
                    },
                    new()
                    {
                        Label = "Proxy Split (No Driver)",
                        CellularFriendly = true,
                        EngineArguments = string.Empty,
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -M h,d -A torst,ssl_err -r 1+s -q 1 -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    }
                }
            },
            new()
            {
                Code = "TR",
                Name = "Turkey",
                ShortName = "Turkey",
                Description = "BTK Home & Cellular SNI Split + DoH",
                Strategies = new List<BypassStrategy>
                {
                    new()
                    {
                        Label = "TT / BTK (TTL=5 Fake + Split2)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,split2 --dpi-desync-split-pos=1,midsld --dpi-desync-ttl=5 --dpi-desync-repeats=6 --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,split2 --dpi-desync-split-pos=1,midsld --dpi-desync-ttl=5 --dpi-desync-repeats=6 --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -f -1+s -t 5 -Q rand -n www.google.com -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "TT / Superonline (Auto-TTL + BadSeq)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -s 1+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "BTK (Auto-TTL + MD5Sig)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=6 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=6 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -s 1+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Adaptive Disorder (BadSeq + BadSum)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=8 --dpi-desync-fooling=badseq,badsum --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=8 --dpi-desync-fooling=badseq,badsum --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Cellular BadSum + HostFakeSplit",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,hostfakesplit --dpi-desync-hostfakesplit-mod=host=www.google.com --dpi-desync-repeats=6 --dpi-desync-fooling=badsum",
                            "--dpi-desync=fake,hostfakesplit --dpi-desync-hostfakesplit-mod=host=www.google.com --dpi-desync-repeats=6 --dpi-desync-fooling=badsum"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -d 1+s -f -1+s -t 3 -Q rand -n www.google.com -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Cellular Micro-Split (No Fake)",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -M h,d -A torst,ssl_err -r 1+s -q 1 -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Proxy Only (Anti-Cheat Safe)",
                        CellularFriendly = true,
                        EngineArguments = string.Empty,
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    }
                }
            },
            new()
            {
                Code = "RU",
                Name = "Russia",
                ShortName = "Russia",
                Description = "TSPU Home & Cellular Multi-Disorder",
                Strategies = new List<BypassStrategy>
                {
                    new()
                    {
                        Label = "Cellular Micro-Split (No Fake)",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -M h,d -A torst,ssl_err -r 1+s -q 1 -M h,d -A torst,ssl_err -r 1+s -f -1+s -t 3 -Q rand -n www.google.com -M h,d"
                    },
                    new()
                    {
                        Label = "Cellular TS Disorder",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=8 --dpi-desync-fooling=ts --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=8 --dpi-desync-fooling=ts --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:4:8+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "TSPU SeqOvl + Fake",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-split-seqovl=681 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=11 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -f -1+s -t 5 -Q rand -n www.google.com -M h,d"
                    },
                    new()
                    {
                        Label = "TSPU Auto-TTL Disorder",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=11 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=11 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "TSPU HostFakeSplit (BadSum)",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,hostfakesplit --dpi-desync-hostfakesplit-mod=host=www.google.com --dpi-desync-repeats=6 --dpi-desync-fooling=badsum",
                            "--dpi-desync=fake,hostfakesplit --dpi-desync-hostfakesplit-mod=host=www.google.com --dpi-desync-repeats=6 --dpi-desync-fooling=badsum"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:4:8+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Proxy Only (Fallback)",
                        CellularFriendly = true,
                        EngineArguments = string.Empty,
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    }
                }
            },
            new()
            {
                Code = "AE",
                Name = "UAE / Middle East",
                ShortName = "UAE / Middle East",
                Description = "Home & Cellular VoIP Desync Shield",
                Strategies = new List<BypassStrategy>
                {
                    new()
                    {
                        Label = "Cellular Micro-Split (No Fake)",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -M h,d -A torst,ssl_err -r 1+s -q 1 -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Cellular BadSum + Fake",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badsum --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badsum --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -f -1+s -t 3 -Q rand -n www.cloudflare.com -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Primary (Voice + Media)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=8 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Adaptive Fake SNI",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=10 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.cloudflare.com",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=10 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.cloudflare.com"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -f -1+s -t 6 -Q rand -n www.cloudflare.com -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Proxy Only (Fallback)",
                        CellularFriendly = true,
                        EngineArguments = string.Empty,
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    }
                }
            },
            new()
            {
                Code = "EG",
                Name = "Egypt",
                ShortName = "Egypt",
                Description = "Sandvine Home & Cellular Split + VoIP",
                Strategies = new List<BypassStrategy>
                {
                    new()
                    {
                        Label = "Cellular Micro-Split (No Fake)",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -M h,d -A torst,ssl_err -r 1+s -q 1 -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Cellular TS Disorder",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=ts --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=ts --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -d 1+s -s 1:4:8+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Primary (SeqOvl + BadSeq)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-split-seqovl=568 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Adaptive Disorder",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=8 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=8 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:4:8+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Proxy Only (Fallback)",
                        CellularFriendly = true,
                        EngineArguments = string.Empty,
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    }
                }
            },
            new()
            {
                Code = "PK",
                Name = "Pakistan",
                ShortName = "Pakistan",
                Description = "WMS Home & Cellular Desync + DoH",
                Strategies = new List<BypassStrategy>
                {
                    new()
                    {
                        Label = "Cellular Micro-Split (No Fake)",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -M h,d -A torst,ssl_err -r 1+s -q 1 -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Cellular BadSum + Fake",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badsum --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badsum --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:6:4+s -f -1+s -t 3 -Q rand -n speed.cloudflare.com -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Primary (Auto-TTL + Disorder)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=8 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=8 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -f -1+s -t 6 -Q rand -n speed.cloudflare.com -M h,d"
                    },
                    new()
                    {
                        Label = "SeqOvl Split",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-split-seqovl=568 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-split-seqovl=568 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:6:4+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Proxy Only (Fallback)",
                        CellularFriendly = true,
                        EngineArguments = string.Empty,
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    }
                }
            },
            new()
            {
                Code = "BY",
                Name = "Belarus",
                ShortName = "Belarus",
                Description = "OAC Home & Cellular Gateway Desync",
                Strategies = new List<BypassStrategy>
                {
                    new()
                    {
                        Label = "Cellular Micro-Split (No Fake)",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -M h,d -A torst,ssl_err -r 1+s -q 1 -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Cellular TS Disorder",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=ts --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=ts --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -d 1+s -s 1:4:8+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Primary (Fake + MultiDisorder)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=8 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=8 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Auto-TTL + SeqOvl",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-split-seqovl=681 --dpi-desync-split-seqovl-pattern=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=8 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:4:8+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Proxy Only (Fallback)",
                        CellularFriendly = true,
                        EngineArguments = string.Empty,
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    }
                }
            },
            new()
            {
                Code = "GL",
                Name = "Global",
                ShortName = "Global",
                Description = "Home & Cellular Packet Splitting",
                Strategies = new List<BypassStrategy>
                {
                    new()
                    {
                        Label = "Cellular Micro-Split (No Fake)",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2",
                            "--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,midsld --dpi-desync-split-seqovl=2"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -M h,d -A torst,ssl_err -r 1+s -q 1 -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Cellular BadSum + Fake",
                        CellularFriendly = true,
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badsum --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badsum --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -d 1+s -f -1+s -t 3 -Q rand -n www.cloudflare.com -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Primary (Packet Split)",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=6 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-autottl=2 --dpi-desync-repeats=6 --dpi-desync-fooling=md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Adaptive OOB",
                        EngineArguments = BuildWinws(
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
                            "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin"),
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1+s -d 3+s -M h,d -A torst,ssl_err -o 1 -M h,d"
                    },
                    new()
                    {
                        Label = "Proxy Only (Fallback)",
                        CellularFriendly = true,
                        EngineArguments = string.Empty,
                        ProxyArguments = "-K t,h -T 1 -L 3 -u 3600 -r 1+s -s 1:2:8+s -d 3+s -M h,d -A torst,ssl_err -r 1+s -o 1 -M h,d"
                    }
                }
            }
        };

        public static IReadOnlyList<BypassStrategy> GetOrderedStrategies(RegionOption region, bool preferCellular)
        {
            var kernel = region.Strategies.Where(s => !string.IsNullOrWhiteSpace(s.EngineArguments));
            var driverless = region.Strategies.Where(s => string.IsNullOrWhiteSpace(s.EngineArguments));
            var orderedKernel = preferCellular
                ? kernel.Where(s => s.CellularFriendly).Concat(kernel.Where(s => !s.CellularFriendly))
                : kernel.Where(s => !s.CellularFriendly).Concat(kernel.Where(s => s.CellularFriendly));
            var orderedDriverless = preferCellular
                ? driverless.Where(s => s.CellularFriendly).Concat(driverless.Where(s => !s.CellularFriendly))
                : driverless.Where(s => !s.CellularFriendly).Concat(driverless.Where(s => s.CellularFriendly));
            return orderedKernel.Concat(orderedDriverless).ToList();
        }

        public static RegionOption? Find(string code) => All.FirstOrDefault(r => r.Code == code);

        public static int IndexOf(RegionOption option)
        {
            for (int i = 0; i < All.Count; i++)
            {
                if (ReferenceEquals(All[i], option)) return i;
            }
            return DefaultIndex;
        }

        public static async Task<IReadOnlyList<RegionOption>> BuildAutoQueueAsync(CancellationToken token)
        {
            string country = await DetectCountryCodeAsync(token).ConfigureAwait(false);

            string[] order = country switch
            {
                "IR" => new[] { "IR", "AE", "PK", "TR", "EG", "RU", "BY", "GL" },
                "TR" => new[] { "TR", "GL", "EG", "AE", "IR", "RU", "BY", "PK" },
                "RU" => new[] { "RU", "BY", "TR", "IR", "GL", "EG", "PK", "AE" },
                "BY" => new[] { "BY", "RU", "TR", "GL", "IR", "EG", "PK", "AE" },
                "AE" or "SA" or "OM" or "QA" or "KW" or "BH" => new[] { "AE", "EG", "PK", "IR", "TR", "GL", "RU", "BY" },
                "EG" => new[] { "EG", "AE", "PK", "TR", "IR", "GL", "RU", "BY" },
                "PK" => new[] { "PK", "AE", "EG", "IR", "TR", "GL", "RU", "BY" },
                _ => new[] { "GL", "TR", "IR", "RU", "BY", "AE", "EG", "PK" }
            };

            return order.Select(Find).OfType<RegionOption>().ToList();
        }

        private static async Task<string> DetectCountryCodeAsync(CancellationToken token)
        {
            string localGeo = DetectLocalWindowsRegion();
            if (!string.Equals(localGeo, "GL", StringComparison.OrdinalIgnoreCase))
            {
                return localGeo;
            }

            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
                cts.CancelAfter(TimeSpan.FromMilliseconds(800));

                using var request = new HttpRequestMessage(HttpMethod.Get, "https://1.1.1.1/cdn-cgi/trace");
                request.Headers.Add("User-Agent", "DiscordShield/2.0.4");
                using var response = await GeoClient.SendAsync(request, cts.Token).ConfigureAwait(false);
                string trace = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);

                foreach (string line in trace.Split('\n'))
                {
                    if (!line.StartsWith("loc=", StringComparison.OrdinalIgnoreCase)) continue;
                    string code = line[4..].Trim().ToUpperInvariant();
                    if (code.Length == 2) return code;
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                throw;
            }
            catch { }

            return localGeo;
        }

        private static string DetectLocalWindowsRegion()
        {
            try
            {
                string tz = TimeZoneInfo.Local.Id;
                if (ContainsAny(tz, "Iran", "Tehran")) return "IR";
                if (ContainsAny(tz, "Turkey", "Istanbul")) return "TR";
                if (ContainsAny(tz, "Belarus", "Minsk")) return "BY";
                if (ContainsAny(tz, "Russian", "Moscow", "Ekaterinburg", "Novosibirsk", "Vladivostok")) return "RU";
                if (ContainsAny(tz, "Arabian", "Dubai", "Abu Dhabi", "Arab Standard")) return "AE";
                if (ContainsAny(tz, "Egypt", "Cairo")) return "EG";
                if (ContainsAny(tz, "Pakistan", "Karachi")) return "PK";
            }
            catch { }

            try
            {
                string iso = RegionInfo.CurrentRegion.TwoLetterISORegionName.ToUpperInvariant();
                if (iso.Length == 2) return iso;
            }
            catch { }

            return "GL";
        }

        private static bool ContainsAny(string source, params string[] needles) =>
            needles.Any(n => source.Contains(n, StringComparison.OrdinalIgnoreCase));
    }
}
