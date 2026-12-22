package com.example.update

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.example.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.TimeUnit

data class ReleaseUpdateInfo(
    val versionTag: String,
    val title: String,
    val changelog: String,
    val publishedAt: String,
    val htmlUrl: String,
    val apkDownloadUrl: String?,
    val apkName: String?,
    val apkSizeBytes: Long,
    val isCommitOnlyNotice: Boolean = false,
    val commitSha: String = "",
)

sealed interface UpdateUiState {
    data object Idle : UpdateUiState
    data object Checking : UpdateUiState
    data class UpToDate(val currentVersion: String, val checkedAtMs: Long, val latestCommitSha: String = "") : UpdateUiState
    data class UpdateAvailable(val info: ReleaseUpdateInfo) : UpdateUiState
    data class Downloading(val info: ReleaseUpdateInfo, val progress: Float, val downloadedBytes: Long, val totalBytes: Long) : UpdateUiState
    data class ReadyToInstall(val info: ReleaseUpdateInfo, val apkFile: File) : UpdateUiState
    data class Error(val message: String) : UpdateUiState
}

class GitHubUpdateManager(private val context: Context) {

    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    fun canRequestPackageInstalls(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.packageManager.canRequestPackageInstalls()
        } else {
            true
        }
    }

    fun buildInstallPermissionIntent(): Intent {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            )
        } else {
            Intent(Settings.ACTION_SECURITY_SETTINGS)
        }
    }

    suspend fun checkForUpdates(
        repo: String = DEFAULT_REPO,
        currentVersionName: String = BuildConfig.VERSION_NAME,
        lastKnownCommitSha: String = "",
    ): UpdateCheckResult = withContext(Dispatchers.IO) {
        val cleanRepo = repo.trim().removePrefix("https://github.com/").trim('/')
        if (!cleanRepo.contains('/')) {
            return@withContext UpdateCheckResult.Error("Format repositori GitHub tidak valid: $repo")
        }

        // 1. Check latest GitHub Release first (preferred source with downloadable APK)
        val releaseUrl = "https://api.github.com/repos/$cleanRepo/releases/latest"
        val releaseReq = Request.Builder()
            .url(releaseUrl)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "Netra-Android-Updater/${BuildConfig.VERSION_NAME}")
            .build()

        runCatching {
            client.newCall(releaseReq).execute().use { response ->
                when (response.code) {
                    200 -> {
                        val body = response.body?.string().orEmpty()
                        val json = JSONObject(body)
                        val info = parseReleaseJson(json)
                        if (isNewerVersion(info.versionTag, currentVersionName)) {
                            return@withContext UpdateCheckResult.Available(info)
                        } else {
                            return@withContext UpdateCheckResult.UpToDate(
                                currentVersion = currentVersionName,
                                latestCommitSha = lastKnownCommitSha,
                            )
                        }
                    }

                    403 -> {
                        return@withContext UpdateCheckResult.Error(
                            "Batas akses GitHub API tercapai sementara. Coba lagi beberapa menit lagi."
                        )
                    }

                    404 -> {
                        // No GitHub Release yet — fallback to checking latest pushed commit!
                    }

                    else -> {
                        return@withContext UpdateCheckResult.Error(
                            "Gagal memeriksa GitHub Releases (HTTP ${response.code})."
                        )
                    }
                }
            }
        }.onFailure { err ->
            return@withContext UpdateCheckResult.Error(
                "Tidak dapat terhubung ke GitHub: ${err.localizedMessage ?: "Periksa koneksi internet"}"
            )
        }

        // 2. Fallback: Check latest commit on main (or master) branch
        val branches = listOf("main", "master")
        for (branch in branches) {
            val commitUrl = "https://api.github.com/repos/$cleanRepo/commits/$branch"
            val commitReq = Request.Builder()
                .url(commitUrl)
                .header("Accept", "application/vnd.github+json")
                .header("User-Agent", "Netra-Android-Updater/${BuildConfig.VERSION_NAME}")
                .build()

            val result = runCatching {
                client.newCall(commitReq).execute().use { response ->
                    if (response.code == 200) {
                        val json = JSONObject(response.body?.string().orEmpty())
                        val sha = json.optString("sha").take(7)
                        val fullSha = json.optString("sha")
                        val message = json.optJSONObject("commit")?.optString("message").orEmpty()
                            .lineSequence().firstOrNull().orEmpty()
                        val date = json.optJSONObject("commit")
                            ?.optJSONObject("committer")?.optString("date").orEmpty()
                        val htmlUrl = json.optString("html_url").ifBlank { "https://github.com/$cleanRepo" }

                        if (fullSha.isNotBlank() && lastKnownCommitSha.isNotBlank() && fullSha != lastKnownCommitSha) {
                            UpdateCheckResult.Available(
                                ReleaseUpdateInfo(
                                    versionTag = "commit-$sha",
                                    title = "Perubahan baru di cabang $branch",
                                    changelog = message.ifBlank { "Ada push baru ke GitHub tanpa file rilis APK." },
                                    publishedAt = date,
                                    htmlUrl = htmlUrl,
                                    apkDownloadUrl = null,
                                    apkName = null,
                                    apkSizeBytes = 0L,
                                    isCommitOnlyNotice = true,
                                    commitSha = fullSha,
                                )
                            )
                        } else {
                            UpdateCheckResult.UpToDate(
                                currentVersion = currentVersionName,
                                latestCommitSha = fullSha,
                            )
                        }
                    } else if (response.code == 404) {
                        null
                    } else {
                        UpdateCheckResult.Error("Repositori tidak dapat dibaca (HTTP ${response.code}).")
                    }
                }
            }.getOrElse { err ->
                UpdateCheckResult.Error("Gagal memeriksa commit GitHub: ${err.localizedMessage ?: "Kesalahan jaringan"}")
            }

            if (result != null) return@withContext result
        }

        UpdateCheckResult.Error("Belum ada rilis atau cabang main/master di github.com/$cleanRepo.")
    }

    suspend fun downloadApk(
        info: ReleaseUpdateInfo,
        onProgress: (progress: Float, downloadedBytes: Long, totalBytes: Long) -> Unit,
    ): Result<File> = withContext(Dispatchers.IO) {
        val url = info.apkDownloadUrl
            ?: return@withContext Result.failure(IllegalStateException("Rilis ini belum memiliki file APK."))

        runCatching {
            val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
            val outFile = File(updatesDir, "netra-update.apk")
            if (outFile.exists()) outFile.delete()

            val request = Request.Builder()
                .url(url)
                .header("User-Agent", "Netra-Android-Updater/${BuildConfig.VERSION_NAME}")
                .build()

            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    throw IllegalStateException("Gagal mengunduh APK (HTTP ${response.code}).")
                }
                val body = response.body ?: throw IllegalStateException("Respons unduhan kosong.")
                val totalBytes = body.contentLength().takeIf { it > 0L } ?: info.apkSizeBytes
                var downloaded = 0L
                val buf = ByteArray(16 * 1024)

                body.byteStream().use { input ->
                    FileOutputStream(outFile).use { output ->
                        while (true) {
                            val read = input.read(buf)
                            if (read <= 0) break
                            output.write(buf, 0, read)
                            downloaded += read
                            val progress = if (totalBytes > 0L) {
                                (downloaded.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
                            } else {
                                0f
                            }
                            onProgress(progress, downloaded, totalBytes)
                        }
                        output.flush()
                    }
                }
            }

            // Verify APK ZIP magic header (PK\x03\x04)
            if (!isValidApkHeader(outFile)) {
                outFile.delete()
                throw IllegalStateException("File unduhan bukan APK Android yang valid.")
            }
            outFile
        }
    }

    fun launchApkInstaller(apkFile: File): Result<Unit> {
        return runCatching {
            if (!apkFile.exists()) {
                throw IllegalStateException("File APK pembaruan tidak ditemukan.")
            }
            val uri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                apkFile,
            )
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            context.startActivity(intent)
        }
    }

    private fun isValidApkHeader(file: File): Boolean {
        if (!file.exists() || file.length() < 4) return false
        return runCatching {
            file.inputStream().use { input ->
                val header = ByteArray(4)
                input.read(header) == 4 &&
                    header[0] == 0x50.toByte() && // 'P'
                    header[1] == 0x4B.toByte() && // 'K'
                    header[2] == 0x03.toByte() &&
                    header[3] == 0x04.toByte()
            }
        }.getOrDefault(false)
    }

    companion object {
        const val DEFAULT_REPO = "malesngonten/Netra"
        const val DEFAULT_REPO_URL = "https://github.com/malesngonten/Netra"

        fun parseReleaseJson(json: JSONObject): ReleaseUpdateInfo {
            val tag = json.optString("tag_name").ifBlank { json.optString("name") }
            val title = json.optString("name").ifBlank { "Rilis $tag" }
            val body = json.optString("body").ifBlank { "Pembaruan aplikasi Netra tersedia di GitHub." }
            val publishedAt = json.optString("published_at")
            val htmlUrl = json.optString("html_url").ifBlank { DEFAULT_REPO_URL }

            var apkUrl: String? = null
            var apkName: String? = null
            var apkSize = 0L
            val assets: JSONArray? = json.optJSONArray("assets")
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val asset = assets.optJSONObject(i) ?: continue
                    val name = asset.optString("name")
                    if (name.endsWith(".apk", ignoreCase = true)) {
                        apkUrl = asset.optString("browser_download_url").takeIf { it.isNotBlank() }
                        apkName = name
                        apkSize = asset.optLong("size", 0L)
                        break
                    }
                }
            }

            return ReleaseUpdateInfo(
                versionTag = tag,
                title = title,
                changelog = body,
                publishedAt = publishedAt,
                htmlUrl = htmlUrl,
                apkDownloadUrl = apkUrl,
                apkName = apkName,
                apkSizeBytes = apkSize,
            )
        }

        /**
         * Compares two version tags (e.g. "v1.2.0" vs "1.0" or "v1.0.5" vs "1.0.2").
         * Returns true if [remoteTag] is strictly newer than [localVersion].
         */
        fun isNewerVersion(remoteTag: String, localVersion: String): Boolean {
            val remoteParts = extractNumericParts(remoteTag)
            val localParts = extractNumericParts(localVersion)
            if (remoteParts.isEmpty() || localParts.isEmpty()) {
                return remoteTag.isNotBlank() && !remoteTag.equals(localVersion, ignoreCase = true)
            }
            val maxLen = maxOf(remoteParts.size, localParts.size)
            for (i in 0 until maxLen) {
                val r = remoteParts.getOrElse(i) { 0 }
                val l = localParts.getOrElse(i) { 0 }
                if (r > l) return true
                if (r < l) return false
            }
            return false
        }

        private fun extractNumericParts(version: String): List<Int> {
            return Regex("\\d+")
                .findAll(version)
                .mapNotNull { it.value.toIntOrNull() }
                .toList()
        }
    }
}

sealed interface UpdateCheckResult {
    data class Available(val info: ReleaseUpdateInfo) : UpdateCheckResult
    data class UpToDate(val currentVersion: String, val latestCommitSha: String) : UpdateCheckResult
    data class Error(val message: String) : UpdateCheckResult
}
