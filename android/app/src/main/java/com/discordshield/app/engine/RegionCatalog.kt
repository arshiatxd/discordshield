package com.discordshield.app.engine

import com.discordshield.app.model.BypassStrategy
import com.discordshield.app.model.RegionOption
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale
import java.util.TimeZone

object RegionCatalog {
    const val AUTO_CODE = "AUTO"

    val all: List<RegionOption> = listOf(
        RegionOption(
            code = AUTO_CODE,
            name = "Auto-Detect",
            shortName = "Auto-Detect",
            description = "Geo-Aware Route Verification",
            strategies = emptyList()
        ),
        RegionOption(
            code = "IR",
            name = "Iran",
            shortName = "Iran",
            description = "Mobile DPI Split + DoH + Voice Shield",
            strategies = listOf(
                BypassStrategy(
                    label = "Multi-ISP (Split + Disorder)",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "2", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-r", "1+s", "-s", "1+s", "-d", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-r", "1+s", "-s", "1+s", "-f", "-1+s", "-t", "6", "-Q", "rand", "-n", "speed.cloudflare.com", "-M", "h,d",
                        "-A", "torst,ssl_err", "-r", "1+s", "-o", "1", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "MCI / Irancell / Rightel",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "2", "-L", "1",
                        "-r", "1+s", "-s", "1:6:4+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-r", "1+s", "-f", "-1+s", "-t", "4", "-Q", "rand", "-n", "www.aparat.com", "-M", "h,d",
                        "-A", "torst,ssl_err", "-r", "1+s", "-d", "1+s", "-s", "3+s", "-o", "1", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "Shatel / TCI / Asiatech",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "2", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-f", "-1+s", "-t", "5", "-Q", "rand", "-n", "www.arvancloud.ir", "-M", "h,d",
                        "-A", "torst,ssl_err", "-r", "1+s", "-d", "1+s", "-s", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-r", "1+s", "-s", "1:4:8+s", "-o", "1", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "Domestic SNI",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "2", "-L", "1",
                        "-r", "1+s", "-f", "-1+s", "-t", "6", "-Q", "rand", "-n", "www.snapp.ir", "-s", "1+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-r", "1+s", "-s", "1:4:8+s", "-f", "-1+s", "-t", "8", "-Q", "rand", "-n", "www.aparat.com", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "Forward Fake SNI",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "2", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-f", "-1+s", "-t", "8", "-Q", "rand", "-n", "www.google.com", "-M", "h,d",
                        "-A", "t,s", "-r", "1+s", "-s", "1+s", "-f", "-1+s", "-t", "10", "-Q", "rand", "-n", "cdn.jsdelivr.net", "-M", "h,d"
                    )
                )
            )
        ),
        RegionOption(
            code = "TR",
            name = "Turkey",
            shortName = "Turkey",
            description = "BTK SNI Split + Encrypted DoH",
            strategies = listOf(
                BypassStrategy(
                    label = "Primary (Split + Disorder)",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-d", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-r", "1+s", "-s", "1+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "Adaptive OOB",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-d", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                )
            )
        ),
        RegionOption(
            code = "RU",
            name = "Russia",
            shortName = "Russia",
            description = "TSPU Multi-Disorder & Voice Shield",
            strategies = listOf(
                BypassStrategy(
                    label = "TSPU Fake + Disorder",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-d", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-f", "-1+s", "-t", "5", "-Q", "rand", "-n", "www.google.com", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "TSPU Multi-Split",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1:4:8+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                )
            )
        ),
        RegionOption(
            code = "AE",
            name = "UAE / Middle East",
            shortName = "UAE / Middle East",
            description = "VoIP & WebRTC Desync Shield",
            strategies = listOf(
                BypassStrategy(
                    label = "Primary (Voice + Media)",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-d", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "Adaptive Fake SNI",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-f", "-1+s", "-t", "6", "-Q", "rand", "-n", "www.cloudflare.com", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                )
            )
        ),
        RegionOption(
            code = "EG",
            name = "Egypt",
            shortName = "Egypt",
            description = "Sandvine SNI Split & VoIP Shield",
            strategies = listOf(
                BypassStrategy(
                    label = "Primary (Split + Disorder)",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-d", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "Adaptive Multi-Split",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1:4:8+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                )
            )
        ),
        RegionOption(
            code = "PK",
            name = "Pakistan",
            shortName = "Pakistan",
            description = "WMS DPI Desync & DoH Gate",
            strategies = listOf(
                BypassStrategy(
                    label = "Primary (Disorder + Fake)",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-d", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-f", "-1+s", "-t", "6", "-Q", "rand", "-n", "speed.cloudflare.com", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "Multi-Split",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1:6:4+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                )
            )
        ),
        RegionOption(
            code = "BY",
            name = "Belarus",
            shortName = "Belarus",
            description = "OAC Gateway Desync & Voice Shield",
            strategies = listOf(
                BypassStrategy(
                    label = "Primary (Split + Disorder)",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-d", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "Multi-Split",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1:4:8+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                )
            )
        ),
        RegionOption(
            code = "GL",
            name = "Global",
            shortName = "Global",
            description = "Deep Packet Splitting Tunnel",
            strategies = listOf(
                BypassStrategy(
                    label = "Primary (Split + Disorder)",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-d", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                ),
                BypassStrategy(
                    label = "Adaptive OOB",
                    proxyArgs = listOf(
                        "ciadpi", "-I", "0.0.0.0", "-K", "t,h", "-T", "1", "-L", "1",
                        "-r", "1+s", "-s", "1+s", "-d", "3+s", "-M", "h,d",
                        "-A", "torst,ssl_err", "-o", "1", "-M", "h,d"
                    )
                )
            )
        )
    )

    fun find(code: String): RegionOption =
        all.firstOrNull { it.code.equals(code, ignoreCase = true) } ?: all.first()

    fun orderForCountry(countryCode: String): List<RegionOption> {
        val codes = when (countryCode.uppercase(Locale.US)) {
            "IR" -> listOf("IR", "AE", "PK", "TR", "EG", "RU", "BY", "GL")
            "TR" -> listOf("TR", "GL", "EG", "AE", "IR", "RU", "BY", "PK")
            "RU" -> listOf("RU", "BY", "TR", "IR", "GL", "EG", "PK", "AE")
            "BY" -> listOf("BY", "RU", "TR", "GL", "IR", "EG", "PK", "AE")
            "AE", "SA", "OM", "QA", "KW", "BH" -> listOf("AE", "EG", "PK", "IR", "TR", "GL", "RU", "BY")
            "EG" -> listOf("EG", "AE", "PK", "TR", "IR", "GL", "RU", "BY")
            "PK" -> listOf("PK", "AE", "EG", "IR", "TR", "GL", "RU", "BY")
            else -> listOf("GL", "TR", "IR", "RU", "BY", "AE", "EG", "PK")
        }
        return codes.mapNotNull { code -> all.firstOrNull { it.code == code } }
    }

    suspend fun buildAutoQueue(): List<RegionOption> = orderForCountry(detectCountryCode())

    fun detectLocalRegion(
        timeZoneId: String = TimeZone.getDefault().id,
        localeCountry: String = Locale.getDefault().country
    ): String {
        val tz = timeZoneId.lowercase(Locale.US)
        return when {
            tz.contains("tehran") || tz.contains("iran") -> "IR"
            tz.contains("istanbul") || tz.contains("turkey") -> "TR"
            tz.contains("minsk") || tz.contains("belarus") -> "BY"
            tz.contains("moscow") || tz.contains("yekaterinburg") || tz.contains("novosibirsk") || tz.contains("vladivostok") -> "RU"
            tz.contains("dubai") || tz.contains("muscat") || tz.contains("riyadh") || tz.contains("qatar") || tz.contains("kuwait") || tz.contains("bahrain") -> "AE"
            tz.contains("cairo") || tz.contains("egypt") -> "EG"
            tz.contains("karachi") || tz.contains("pakistan") -> "PK"
            localeCountry.length == 2 -> localeCountry.uppercase(Locale.US)
            else -> "GL"
        }
    }

    private suspend fun detectCountryCode(): String {
        val local = detectLocalRegion()
        if (local != "GL" && local != "US") return local

        return withContext(Dispatchers.IO) {
            try {
                val conn = URL("https://1.1.1.1/cdn-cgi/trace").openConnection() as HttpURLConnection
                conn.connectTimeout = 900
                conn.readTimeout = 900
                conn.setRequestProperty("User-Agent", "DiscordShield/2.0.0")
                val body = conn.inputStream.bufferedReader().use { it.readText() }
                conn.disconnect()
                val locLine = body.lineSequence().firstOrNull { it.startsWith("loc=", ignoreCase = true) }
                val code = locLine?.substring(4)?.trim()?.uppercase(Locale.US)
                if (code != null && code.length == 2) code else local
            } catch (_: Exception) {
                local
            }
        }
    }
}
