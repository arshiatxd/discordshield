package com.discordshield.app.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateServiceTest {
    @Test
    fun comparesVersionsCorrectly() {
        assertTrue(UpdateService.compareVersions("2.0.1", "2.0.0") > 0)
        assertTrue(UpdateService.compareVersions("2.1.0", "2.0.9") > 0)
        assertEquals(0, UpdateService.compareVersions("v2.0.0", "2.0.0"))
        assertTrue(UpdateService.compareVersions("1.9.9", "2.0.0") < 0)
    }

    @Test
    fun parsesApkReleaseAsset() {
        val json = """
            {
              "tag_name": "2.1.0",
              "draft": false,
              "prerelease": false,
              "body": "## Discord Shield v2.1.0\n### What's New\n- Fixed voice\n- Added feature",
              "assets": [
                {
                  "name": "Discord.Shield.Setup.exe",
                  "size": 4000000,
                  "browser_download_url": "https://github.com/arshiatxd/discordshield/releases/download/2.1.0/Discord.Shield.Setup.exe"
                },
                {
                  "name": "Discord.Shield.apk",
                  "size": 8000000,
                  "browser_download_url": "https://github.com/arshiatxd/discordshield/releases/download/2.1.0/Discord.Shield.apk"
                }
              ]
            }
        """.trimIndent()

        val info = UpdateService.parseRelease(json, "2.0.0")
        assertNotNull(info)
        assertEquals("2.1.0", info!!.version)
        assertTrue(info.downloadUrl.endsWith(".apk"))
        assertTrue(!info.notes.contains("What's New"))
        assertTrue(!info.notes.contains("Discord Shield v2.1.0"))
        assertTrue(info.notes.contains("Fixed voice"))
        assertNull(UpdateService.parseRelease(json, "2.1.0"))
    }
}
