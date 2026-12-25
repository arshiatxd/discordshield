package com.discordshield.app.engine

import org.json.JSONObject

class RouteMemory(
    initialJson: String = "",
    private val nowProvider: () -> Long = { System.currentTimeMillis() }
) {
    data class Entry(
        val regionCode: String,
        val strategyLabel: String,
        val updatedAtMs: Long,
        val failures: Int
    )

    private val lock = Any()
    private val entries = LinkedHashMap<String, Entry>()

    init {
        loadFromJson(initialJson)
    }

    fun getRemembered(networkKey: String): Entry? = synchronized(lock) {
        if (networkKey.isBlank()) return null
        pruneLocked()
        val entry = entries[networkKey] ?: return null
        if (entry.regionCode.isBlank() || entry.strategyLabel.isBlank()) return null
        entry
    }

    fun recordSuccess(networkKey: String, regionCode: String, strategyLabel: String) {
        if (networkKey.isBlank() || regionCode.isBlank() || strategyLabel.isBlank()) return
        synchronized(lock) {
            entries[networkKey] = Entry(regionCode, strategyLabel, nowProvider(), 0)
            pruneLocked()
        }
    }

    fun recordFailure(networkKey: String, regionCode: String, strategyLabel: String) {
        if (networkKey.isBlank()) return
        synchronized(lock) {
            val current = entries[networkKey] ?: return
            if (!current.regionCode.equals(regionCode, ignoreCase = true) ||
                current.strategyLabel != strategyLabel
            ) {
                return
            }
            val nextFailures = current.failures + 1
            if (nextFailures >= MAX_FAILURES) {
                entries.remove(networkKey)
            } else {
                entries[networkKey] = current.copy(failures = nextFailures)
            }
        }
    }

    fun toJson(): String = synchronized(lock) {
        pruneLocked()
        val root = JSONObject()
        for ((k, v) in entries) {
            root.put(
                k,
                JSONObject()
                    .put("r", v.regionCode)
                    .put("s", v.strategyLabel)
                    .put("t", v.updatedAtMs)
                    .put("f", v.failures)
            )
        }
        root.toString()
    }

    private fun pruneLocked() {
        val cutoff = nowProvider() - TTL_MS
        val iter = entries.entries.iterator()
        while (iter.hasNext()) {
            val e = iter.next()
            if (e.value.updatedAtMs < cutoff) iter.remove()
        }
        while (entries.size > MAX_ENTRIES) {
            val oldest = entries.entries.minByOrNull { it.value.updatedAtMs } ?: break
            entries.remove(oldest.key)
        }
    }

    private fun loadFromJson(json: String) {
        if (json.isBlank()) return
        try {
            val root = JSONObject(json)
            val keys = root.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                val obj = root.optJSONObject(key) ?: continue
                val region = obj.optString("r", "")
                val strategy = obj.optString("s", "")
                val ts = obj.optLong("t", 0L)
                val failures = obj.optInt("f", 0)
                if (region.isNotBlank() && strategy.isNotBlank() && ts > 0L) {
                    entries[key] = Entry(region, strategy, ts, failures)
                }
            }
            pruneLocked()
        } catch (_: Exception) {
            entries.clear()
        }
    }

    companion object {
        const val MAX_ENTRIES = 16
        const val MAX_FAILURES = 2
        const val TTL_MS = 7L * 24L * 60L * 60L * 1000L
    }
}
