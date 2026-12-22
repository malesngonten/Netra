package com.example.service

import android.annotation.SuppressLint
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.IBinder
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import com.example.MainActivity
import com.example.WaspadaNetApp
import com.example.data.LiveTelemetryRepository
import com.example.data.model.RuleTargetType
import com.example.data.model.SpeedSample
import com.example.network.NetworkFormatters
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlin.math.abs

class FloatingOverlayService : Service() {

    private lateinit var windowManager: WindowManager
    private lateinit var repository: LiveTelemetryRepository
    private lateinit var alertManager: ThreatAlertManager
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private var rootView: LinearLayout? = null
    private var params: WindowManager.LayoutParams? = null
    private var updateJob: Job? = null
    private var isExpanded = false

    private lateinit var statusDot: View
    private lateinit var downloadText: TextView
    private lateinit var uploadText: TextView
    private lateinit var expandedContainer: LinearLayout
    private lateinit var appPreviewText: TextView
    private lateinit var domainPreviewText: TextView
    private lateinit var threatBannerText: TextView
    private lateinit var threatButtonsRow: LinearLayout
    private lateinit var miniGraph: MiniSparklineView

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        windowManager = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        val app = application as WaspadaNetApp
        repository = app.telemetryRepository
        alertManager = app.alertManager
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            removeOverlay()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        if (!Settings.canDrawOverlays(this)) {
            repository.setOverlayRunning(false)
            stopSelf()
            return START_NOT_STICKY
        }

        val notif = alertManager.buildMonitorNotification(title = "Widget Melayang Netra")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                ThreatAlertManager.NOTIF_ID_OVERLAY,
                notif,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(ThreatAlertManager.NOTIF_ID_OVERLAY, notif)
        }

        if (rootView == null) {
            buildAndAttachOverlay()
            startLiveUpdates()
        }
        repository.setOverlayRunning(true)
        return START_STICKY
    }

    private fun dp(value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        resources.displayMetrics
    ).toInt()

    @SuppressLint("ClickableViewAccessibility")
    private fun buildAndAttachOverlay() {
        val layoutType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        } else {
            @Suppress("DEPRECATION")
            WindowManager.LayoutParams.TYPE_PHONE
        }

        val lp = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            layoutType,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = dp(16)
            y = dp(120)
        }
        params = lp

        val bg = GradientDrawable().apply {
            setColor(Color.parseColor("#E6101720"))
            cornerRadius = dp(18).toFloat()
            setStroke(dp(1), Color.parseColor("#4400E5A3"))
        }

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = bg
            setPadding(dp(10), dp(7), dp(10), dp(7))
            elevation = dp(8).toFloat()
        }

        // Top compact telemetry pill row
        val pillRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        statusDot = View(this).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.parseColor("#00E5A3"))
            }
            layoutParams = LinearLayout.LayoutParams(dp(9), dp(9)).apply {
                marginEnd = dp(7)
            }
        }

        downloadText = TextView(this).apply {
            text = "↓ 0B/s"
            setTextColor(Color.parseColor("#00E5A3"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            typeface = Typeface.MONOSPACE
            setTypeface(typeface, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = dp(8) }
        }

        uploadText = TextView(this).apply {
            text = "↑ 0B/s"
            setTextColor(Color.parseColor("#38BDF8"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            typeface = Typeface.MONOSPACE
            setTypeface(typeface, Typeface.BOLD)
        }

        pillRow.addView(statusDot)
        pillRow.addView(downloadText)
        pillRow.addView(uploadText)
        container.addView(pillRow)

        // Expanded mini inspector panel
        expandedContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(dp(230), LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(8)
            }
        }

        miniGraph = MiniSparklineView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(46)
            ).apply { bottomMargin = dp(6) }
        }

        appPreviewText = TextView(this).apply {
            text = "Aplikasi: Siaga"
            setTextColor(Color.parseColor("#F1F5F9"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(null, Typeface.BOLD)
            maxLines = 1
        }

        domainPreviewText = TextView(this).apply {
            text = "Menunggu lalu lintas..."
            setTextColor(Color.parseColor("#94A3B8"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            typeface = Typeface.MONOSPACE
            maxLines = 1
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
        }

        threatBannerText = TextView(this).apply {
            visibility = View.GONE
            setTextColor(Color.parseColor("#FF4D6A"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
        }

        threatButtonsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
        }

        val blockBtn = createOverlayButton("Blokir", "#FF4D6A", "#FFFFFF") {
            val threat = repository.activePendingThreat.value ?: return@createOverlayButton
            scope.launch(Dispatchers.IO) {
                repository.resolvePendingThreat(
                    logId = threat.logId,
                    target = threat.target,
                    targetType = if (threat.target == threat.destinationIp) RuleTargetType.IP else RuleTargetType.DOMAIN,
                    displayName = "${threat.appName} (${threat.target})",
                    block = true,
                    reason = "Diblokir via widget melayang",
                )
            }
        }
        val allowBtn = createOverlayButton("Izinkan", "#1C2938", "#00E5A3") {
            val threat = repository.activePendingThreat.value ?: return@createOverlayButton
            scope.launch(Dispatchers.IO) {
                repository.resolvePendingThreat(
                    logId = threat.logId,
                    target = threat.target,
                    targetType = if (threat.target == threat.destinationIp) RuleTargetType.IP else RuleTargetType.DOMAIN,
                    displayName = "${threat.appName} (${threat.target})",
                    block = false,
                    reason = "Diizinkan via widget melayang",
                )
            }
        }
        threatButtonsRow.addView(blockBtn)
        threatButtonsRow.addView(allowBtn)

        val actionsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val openAppBtn = createOverlayButton("Buka", "#003B2A", "#00E5A3") {
            val open = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            }
            startActivity(open)
            isExpanded = false
            expandedContainer.visibility = View.GONE
        }
        val closeBtn = createOverlayButton("Tutup", "#1C2938", "#94A3B8") {
            removeOverlay()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
        actionsRow.addView(openAppBtn)
        actionsRow.addView(closeBtn)

        expandedContainer.addView(miniGraph)
        expandedContainer.addView(appPreviewText)
        expandedContainer.addView(domainPreviewText)
        expandedContainer.addView(threatBannerText)
        expandedContainer.addView(threatButtonsRow)
        expandedContainer.addView(actionsRow)
        container.addView(expandedContainer)

        // Smooth drag & tap-to-expand touch listener
        var initialX = 0
        var initialY = 0
        var initialTouchX = 0f
        var initialTouchY = 0f
        var isDragging = false

        container.setOnTouchListener { _, event ->
            val currentParams = params ?: return@setOnTouchListener false
            when (event.action) {
                MotionEvent.ACTION_DOWN -> {
                    initialX = currentParams.x
                    initialY = currentParams.y
                    initialTouchX = event.rawX
                    initialTouchY = event.rawY
                    isDragging = false
                    true
                }

                MotionEvent.ACTION_MOVE -> {
                    val dx = (event.rawX - initialTouchX).toInt()
                    val dy = (event.rawY - initialTouchY).toInt()
                    if (abs(dx) > 10 || abs(dy) > 10) {
                        isDragging = true
                        currentParams.x = (initialX + dx).coerceAtLeast(0)
                        currentParams.y = (initialY + dy).coerceAtLeast(dp(24))
                        runCatching { windowManager.updateViewLayout(container, currentParams) }
                    }
                    true
                }

                MotionEvent.ACTION_UP -> {
                    if (!isDragging) {
                        isExpanded = !isExpanded
                        expandedContainer.visibility = if (isExpanded) View.VISIBLE else View.GONE
                        runCatching { windowManager.updateViewLayout(container, currentParams) }
                    }
                    true
                }

                else -> false
            }
        }

        rootView = container
        runCatching { windowManager.addView(container, lp) }
    }

    private fun createOverlayButton(
        label: String,
        bgHex: String,
        textHex: String,
        onClick: () -> Unit,
    ): TextView {
        return TextView(this).apply {
            text = label
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor(textHex))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(10), dp(7), dp(10), dp(7))
            background = GradientDrawable().apply {
                setColor(Color.parseColor(bgHex))
                cornerRadius = dp(10).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                0,
                LinearLayout.LayoutParams.WRAP_CONTENT,
                1f
            ).apply {
                marginEnd = dp(4)
                marginStart = dp(4)
            }
            setOnClickListener { onClick() }
        }
    }

    private fun startLiveUpdates() {
        updateJob?.cancel()
        updateJob = scope.launch {
            while (isActive) {
                val view = rootView ?: break
                val settings = repository.currentSettings.value
                view.alpha = settings.overlayOpacity

                val rx = repository.currentDownloadBps.value
                val tx = repository.currentUploadBps.value
                downloadText.text = "↓ ${NetworkFormatters.formatSpeedCompact(rx)}"
                uploadText.text = if (settings.overlayCompact) {
                    ""
                } else {
                    "↑ ${NetworkFormatters.formatSpeedCompact(tx)}"
                }
                uploadText.visibility = if (settings.overlayCompact) View.GONE else View.VISIBLE

                val threat = repository.activePendingThreat.value
                val dotDrawable = statusDot.background as? GradientDrawable
                val bgDrawable = view.background as? GradientDrawable

                if (threat != null) {
                    dotDrawable?.setColor(Color.parseColor("#FF4D6A"))
                    bgDrawable?.setStroke(dp(2), Color.parseColor("#CCFF4D6A"))
                    threatBannerText.text = "Bahaya: ${threat.appName} → ${threat.target}"
                    threatBannerText.visibility = View.VISIBLE
                    threatButtonsRow.visibility = View.VISIBLE
                } else if (repository.isVpnRunning.value) {
                    dotDrawable?.setColor(Color.parseColor("#00E5A3"))
                    bgDrawable?.setStroke(dp(1), Color.parseColor("#5500E5A3"))
                    threatBannerText.visibility = View.GONE
                    threatButtonsRow.visibility = View.GONE
                } else {
                    dotDrawable?.setColor(Color.parseColor("#FBBF24"))
                    bgDrawable?.setStroke(dp(1), Color.parseColor("#55FBBF24"))
                    threatBannerText.visibility = View.GONE
                    threatButtonsRow.visibility = View.GONE
                }

                if (isExpanded) {
                    appPreviewText.text = "App: ${repository.latestAppPreview.value}"
                    domainPreviewText.text = repository.latestDomainPreview.value
                    miniGraph.updateSamples(repository.speedHistory.value)
                }
                delay(1000L)
            }
        }
    }

    private fun removeOverlay() {
        updateJob?.cancel()
        rootView?.let { v ->
            runCatching { windowManager.removeView(v) }
        }
        rootView = null
        repository.setOverlayRunning(false)
    }

    override fun onDestroy() {
        removeOverlay()
        scope.cancel()
        super.onDestroy()
    }

    private class MiniSparklineView(context: Context) : View(context) {
        private var samples: List<SpeedSample> = emptyList()
        private val rxPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#00E5A3")
            style = Paint.Style.STROKE
            strokeWidth = 3f
        }
        private val txPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#38BDF8")
            style = Paint.Style.STROKE
            strokeWidth = 2.5f
        }
        private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#090D12")
            style = Paint.Style.FILL
        }

        fun updateSamples(list: List<SpeedSample>) {
            samples = list.takeLast(24)
            invalidate()
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            canvas.drawRoundRect(0f, 0f, width.toFloat(), height.toFloat(), 12f, 12f, bgPaint)
            if (samples.size < 2) return
            val maxVal = samples.maxOf { maxOf(it.downloadBps, it.uploadBps) }.coerceAtLeast(1024L).toFloat()
            val stepX = width.toFloat() / (samples.size - 1)

            val rxPath = Path()
            val txPath = Path()
            samples.forEachIndexed { i, s ->
                val x = i * stepX
                val ry = height - 6f - (s.downloadBps / maxVal) * (height - 12f)
                val ty = height - 6f - (s.uploadBps / maxVal) * (height - 12f)
                if (i == 0) {
                    rxPath.moveTo(x, ry)
                    txPath.moveTo(x, ty)
                } else {
                    rxPath.lineTo(x, ry)
                    txPath.lineTo(x, ty)
                }
            }
            canvas.drawPath(rxPath, rxPaint)
            canvas.drawPath(txPath, txPaint)
        }
    }

    companion object {
        const val ACTION_START = "com.example.overlay.START"
        const val ACTION_STOP = "com.example.overlay.STOP"

        fun start(context: Context) {
            if (!Settings.canDrawOverlays(context)) return
            val intent = Intent(context, FloatingOverlayService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, FloatingOverlayService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }
}
