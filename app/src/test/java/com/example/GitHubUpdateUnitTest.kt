package com.example

import com.example.update.GitHubUpdateManager
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class GitHubUpdateUnitTest {

    @Test
    fun isNewerVersion_comparesSemverCorrectly() {
        assertTrue(GitHubUpdateManager.isNewerVersion("v1.0.1", "1.0"))
        assertTrue(GitHubUpdateManager.isNewerVersion("v1.2.0", "1.1.9"))
        assertTrue(GitHubUpdateManager.isNewerVersion("v2.0.0", "1.9.9"))
        assertFalse(GitHubUpdateManager.isNewerVersion("v1.0.0", "1.0"))
        assertFalse(GitHubUpdateManager.isNewerVersion("v0.9.5", "1.0"))
    }

    @Test
    fun parseReleaseJson_extractsApkAsset() {
        val asset = JSONObject().apply {
            put("name", "Netra-v1.0.5.apk")
            put("browser_download_url", "https://github.com/malesngonten/Netra/releases/download/v1.0.5/Netra-v1.0.5.apk")
            put("size", 12345678L)
        }
        val json = JSONObject().apply {
            put("tag_name", "v1.0.5")
            put("name", "Netra v1.0.5")
            put("body", "Perbaikan deteksi SNI")
            put("published_at", "2026-12-22T12:00:00Z")
            put("html_url", "https://github.com/malesngonten/Netra/releases/tag/v1.0.5")
            put("assets", JSONArray().put(asset))
        }

        val info = GitHubUpdateManager.parseReleaseJson(json)
        assertEquals("v1.0.5", info.versionTag)
        assertEquals("Netra-v1.0.5.apk", info.apkName)
        assertEquals(12345678L, info.apkSizeBytes)
        assertTrue(info.apkDownloadUrl!!.endsWith(".apk"))
    }
}
