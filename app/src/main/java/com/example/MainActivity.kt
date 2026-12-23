package com.example

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.data.model.AppTrafficInfo
import com.example.service.FloatingOverlayService
import com.example.service.PacketMonitorVpnService
import com.example.service.ThreatAlertManager
import com.example.ui.MainViewModel
import com.example.ui.screens.AppsScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.TrafficScreen
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.CyberEmeraldDark
import com.example.ui.theme.CyberTextMuted
import com.example.ui.theme.WaspadaNetTheme
import kotlinx.coroutines.launch

private enum class AppTab(
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val tag: String,
) {
    DASHBOARD("Pantau", Icons.Rounded.Shield, Icons.Outlined.Shield, "tab_dashboard"),
    APPS("Aplikasi", Icons.Rounded.Apps, Icons.Outlined.Apps, "tab_apps"),
    TRAFFIC("Lalu Lintas", Icons.Rounded.Radar, Icons.Outlined.Radar, "tab_traffic"),
    SETTINGS("Aturan", Icons.Rounded.Tune, Icons.Outlined.Tune, "tab_settings"),
}

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val initialTab = when (intent?.getStringExtra(ThreatAlertManager.EXTRA_NAV_TAB)) {
            "traffic" -> AppTab.TRAFFIC
            "apps" -> AppTab.APPS
            "settings" -> AppTab.SETTINGS
            else -> AppTab.DASHBOARD
        }
        setContent {
            WaspadaNetTheme {
                WaspadaNetRoot(viewModel = viewModel, initialTab = initialTab)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshPermissions()
    }
}

@Composable
private fun WaspadaNetRoot(
    viewModel: MainViewModel,
    initialTab: AppTab,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    var currentTab by remember { mutableStateOf(initialTab) }
    var selectedApp by remember { mutableStateOf<AppTrafficInfo?>(null) }

    val isVpnRunning by viewModel.isVpnRunning.collectAsStateWithLifecycle()
    val isOverlayRunning by viewModel.isOverlayRunning.collectAsStateWithLifecycle()
    val hasUsagePermission by viewModel.hasUsagePermission.collectAsStateWithLifecycle()
    val downloadBps by viewModel.currentDownloadBps.collectAsStateWithLifecycle()
    val uploadBps by viewModel.currentUploadBps.collectAsStateWithLifecycle()
    val sessionRxBytes by viewModel.sessionRxBytes.collectAsStateWithLifecycle()
    val sessionTxBytes by viewModel.sessionTxBytes.collectAsStateWithLifecycle()
    val peakDownloadBps by viewModel.peakDownloadBps.collectAsStateWithLifecycle()
    val peakUploadBps by viewModel.peakUploadBps.collectAsStateWithLifecycle()
    val speedHistory by viewModel.speedHistory.collectAsStateWithLifecycle()
    val appTrafficList by viewModel.appTrafficList.collectAsStateWithLifecycle()
    val activeThreat by viewModel.activePendingThreat.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val recentLogs by viewModel.recentLogs.collectAsStateWithLifecycle()
    val firewallRules by viewModel.firewallRules.collectAsStateWithLifecycle()
    val threatCount by viewModel.threatCount.collectAsStateWithLifecycle()
    val blockedCount by viewModel.blockedCount.collectAsStateWithLifecycle()
    val pendingCount by viewModel.pendingCount.collectAsStateWithLifecycle()
    val updateState by viewModel.updateState.collectAsStateWithLifecycle()

    var hasOverlayPermission by remember { mutableStateOf(Settings.canDrawOverlays(context)) }
    var hasInstallPermission by remember { mutableStateOf(viewModel.canRequestPackageInstalls()) }
    var hasNotificationPermission by remember {
        mutableStateOf(
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                    PackageManager.PERMISSION_GRANTED
            } else {
                true
            }
        )
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasNotificationPermission = granted
        if (!granted) {
            scope.launch {
                snackbarHostState.showSnackbar("Aktifkan izin notifikasi agar peringatan bahaya muncul instan.")
            }
        }
    }

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            PacketMonitorVpnService.start(context)
            if (settings.autoStartOverlayWithVpn && Settings.canDrawOverlays(context)) {
                FloatingOverlayService.start(context)
            }
            scope.launch {
                snackbarHostState.showSnackbar("Inspeksi paket VPN lokal aktif.")
            }
        } else {
            scope.launch {
                snackbarHostState.showSnackbar("Izin VPN diperlukan untuk mendeteksi URL & domain dari aplikasi lain.")
            }
        }
    }

    val overlayPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) {
        hasOverlayPermission = Settings.canDrawOverlays(context)
        if (hasOverlayPermission) {
            FloatingOverlayService.start(context)
            scope.launch {
                snackbarHostState.showSnackbar("Widget melayang diaktifkan.")
            }
        }
    }

    val usagePermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) {
        viewModel.refreshPermissions()
    }

    val installPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) {
        hasInstallPermission = viewModel.canRequestPackageInstalls()
    }

    fun openExternalUrl(url: String) {
        runCatching {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        }
    }

    fun handleInstallApk(apkFile: java.io.File) {
        hasInstallPermission = viewModel.canRequestPackageInstalls()
        if (!hasInstallPermission) {
            scope.launch {
                snackbarHostState.showSnackbar("Izinkan Netra memasang pembaruan APK lalu ketuk Pasang lagi.")
            }
            installPermissionLauncher.launch(viewModel.buildInstallPermissionIntent())
            return
        }
        viewModel.installDownloadedUpdate(apkFile)
    }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasNotificationPermission) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        viewModel.autoCheckUpdatesOnLaunch()
    }

    fun requestVpnToggle() {
        if (isVpnRunning) {
            PacketMonitorVpnService.stop(context)
            scope.launch { snackbarHostState.showSnackbar("Inspeksi VPN dihentikan.") }
        } else {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnPrepareLauncher.launch(prepareIntent)
            } else {
                PacketMonitorVpnService.start(context)
                if (settings.autoStartOverlayWithVpn && Settings.canDrawOverlays(context)) {
                    FloatingOverlayService.start(context)
                }
                scope.launch { snackbarHostState.showSnackbar("Inspeksi paket VPN lokal aktif.") }
            }
        }
    }

    fun requestOverlayPermission() {
        val intent = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:${context.packageName}")
        )
        overlayPermissionLauncher.launch(intent)
    }

    fun requestOverlayToggle() {
        hasOverlayPermission = Settings.canDrawOverlays(context)
        if (isOverlayRunning) {
            FloatingOverlayService.stop(context)
        } else if (hasOverlayPermission) {
            FloatingOverlayService.start(context)
        } else {
            requestOverlayPermission()
        }
    }

    fun requestUsagePermission() {
        val intent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)
        usagePermissionLauncher.launch(intent)
    }

    BackHandler(enabled = currentTab != AppTab.DASHBOARD) {
        currentTab = AppTab.DASHBOARD
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useNavRail = maxWidth >= 600.dp

        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = MaterialTheme.colorScheme.background,
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(snackbarHostState) },
            bottomBar = {
                if (!useNavRail) {
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface,
                        tonalElevation = 0.dp,
                    ) {
                        AppTab.entries.forEach { tab ->
                            val selected = currentTab == tab
                            val badgeNum = if (tab == AppTab.TRAFFIC && pendingCount > 0) pendingCount else 0
                            NavigationBarItem(
                                selected = selected,
                                onClick = { currentTab = tab },
                                icon = {
                                    BadgedBox(
                                        badge = {
                                            if (badgeNum > 0) {
                                                Badge(containerColor = CyberCrimson) {
                                                    Text("$badgeNum")
                                                }
                                            }
                                        }
                                    ) {
                                        Icon(
                                            imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                            contentDescription = tab.label,
                                        )
                                    }
                                },
                                label = {
                                    Text(
                                        text = tab.label,
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 1,
                                    )
                                },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = CyberEmerald,
                                    selectedTextColor = CyberEmerald,
                                    indicatorColor = CyberEmeraldDark,
                                    unselectedIconColor = CyberTextMuted,
                                    unselectedTextColor = CyberTextMuted,
                                ),
                                modifier = Modifier.testTag(tab.tag),
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useNavRail) {
                    NavigationRail(
                        containerColor = MaterialTheme.colorScheme.surface,
                    ) {
                        AppTab.entries.forEach { tab ->
                            val selected = currentTab == tab
                            NavigationRailItem(
                                selected = selected,
                                onClick = { currentTab = tab },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                        contentDescription = tab.label,
                                    )
                                },
                                label = { Text(tab.label, style = MaterialTheme.typography.labelSmall) },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = CyberEmerald,
                                    selectedTextColor = CyberEmerald,
                                    indicatorColor = CyberEmeraldDark,
                                    unselectedIconColor = CyberTextMuted,
                                    unselectedTextColor = CyberTextMuted,
                                ),
                                modifier = Modifier.testTag(tab.tag),
                            )
                        }
                    }
                }

                when (currentTab) {
                    AppTab.DASHBOARD -> DashboardScreen(
                        isVpnRunning = isVpnRunning,
                        isOverlayRunning = isOverlayRunning,
                        hasUsagePermission = hasUsagePermission,
                        downloadBps = downloadBps,
                        uploadBps = uploadBps,
                        sessionRxBytes = sessionRxBytes,
                        sessionTxBytes = sessionTxBytes,
                        peakDownloadBps = peakDownloadBps,
                        peakUploadBps = peakUploadBps,
                        threatCount = threatCount,
                        blockedCount = blockedCount,
                        speedHistory = speedHistory,
                        topApps = appTrafficList,
                        recentLogs = recentLogs,
                        activeThreat = activeThreat,
                        settings = settings,
                        updateState = updateState,
                        onToggleVpn = { requestVpnToggle() },
                        onToggleOverlay = { requestOverlayToggle() },
                        onRequestUsagePermission = { requestUsagePermission() },
                        onResolveThreat = { threat, block -> viewModel.resolvePendingThreat(threat, block) },
                        onDownloadUpdate = { info -> viewModel.downloadAndPrepareUpdate(info) },
                        onInstallUpdate = { file -> handleInstallApk(file) },
                        onOpenReleasePage = { url -> openExternalUrl(url) },
                        onOpenAppsTab = { currentTab = AppTab.APPS },
                        onOpenTrafficTab = { currentTab = AppTab.TRAFFIC },
                        onOpenAppDetail = { app ->
                            selectedApp = app
                            currentTab = AppTab.APPS
                        },
                        modifier = Modifier.weight(1f),
                    )

                    AppTab.APPS -> AppsScreen(
                        apps = appTrafficList,
                        hasUsagePermission = hasUsagePermission,
                        bypassedApps = settings.bypassedApps,
                        selectedApp = selectedApp,
                        onSelectApp = { selectedApp = it },
                        onToggleAppBlock = { pkg, name, block ->
                            viewModel.toggleAppBlock(pkg, name, block)
                        },
                        onToggleBypassApp = { pkg, bypass ->
                            viewModel.toggleBypassApp(pkg, bypass)
                            scope.launch {
                                snackbarHostState.showSnackbar(
                                    if (bypass) "Aplikasi dikecualikan dari VPN." else "Aplikasi kembali dipantau VPN."
                                )
                            }
                        },
                        onRequestUsagePermission = { requestUsagePermission() },
                        observeLogsForApp = { pkg -> viewModel.observeLogsForApp(pkg) },
                        modifier = Modifier.weight(1f),
                    )

                    AppTab.TRAFFIC -> TrafficScreen(
                        logs = recentLogs,
                        isVpnRunning = isVpnRunning,
                        onResolveLogTarget = { log, type, value, block ->
                            viewModel.resolveLogTarget(log, type, value, block)
                        },
                        modifier = Modifier.weight(1f),
                    )

                    AppTab.SETTINGS -> SettingsScreen(
                        settings = settings,
                        isOverlayRunning = isOverlayRunning,
                        hasOverlayPermission = hasOverlayPermission,
                        hasUsagePermission = hasUsagePermission,
                        hasNotificationPermission = hasNotificationPermission,
                        hasInstallPermission = hasInstallPermission,
                        updateState = updateState,
                        firewallRules = firewallRules,
                        onSetBlockMode = viewModel::setBlockMode,
                        onSetVpnInspectMode = { mode ->
                            viewModel.setVpnInspectMode(mode)
                            scope.launch {
                                snackbarHostState.showSnackbar("Mode VPN diubah ke: ${mode.shortLabel}")
                            }
                        },
                        onSetSensitivity = viewModel::setSensitivity,
                        onSetUploadThreshold = viewModel::setUploadSpikeThreshold,
                        onSetInstantAlerts = viewModel::setInstantAlerts,
                        onSetAlertSoundVib = viewModel::setAlertSoundVibration,
                        onSetMonitorDns = viewModel::setMonitorDns,
                        onSetMonitorTlsSni = viewModel::setMonitorTlsSni,
                        onSetOverlayOpacity = viewModel::setOverlayOpacity,
                        onSetOverlayCompact = viewModel::setOverlayCompact,
                        onSetAutoStartOverlay = viewModel::setAutoStartOverlay,
                        onSetAutoCheckUpdates = viewModel::setAutoCheckUpdates,
                        onSetAutoDownloadUpdates = viewModel::setAutoDownloadUpdates,
                        onCheckUpdatesNow = { viewModel.checkForUpdates(manual = true) },
                        onDownloadUpdate = { info -> viewModel.downloadAndPrepareUpdate(info) },
                        onInstallUpdate = { file -> handleInstallApk(file) },
                        onOpenGitHubRepo = { url -> openExternalUrl(url) },
                        onRequestInstallPermission = { installPermissionLauncher.launch(viewModel.buildInstallPermissionIntent()) },
                        onToggleOverlay = { requestOverlayToggle() },
                        onRequestOverlayPermission = { requestOverlayPermission() },
                        onRequestUsagePermission = { requestUsagePermission() },
                        onRequestNotificationPermission = {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                            }
                        },
                        onAddCustomRule = { type, target, action ->
                            viewModel.addCustomRule(type, target, target, action, "Ditambahkan manual")
                        },
                        onRemoveRule = viewModel::removeRule,
                        onClearLogs = viewModel::clearLogs,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}
