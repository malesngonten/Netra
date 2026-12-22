package com.example.ui.components

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.model.ActionTaken
import com.example.data.model.SpeedSample
import com.example.data.model.ThreatLevel
import com.example.network.NetworkFormatters
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberAmberDark
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCrimsonDark
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.CyberEmeraldDark
import com.example.ui.theme.CyberOutline
import com.example.ui.theme.CyberSurfaceHigh
import com.example.ui.theme.CyberSurfaceVariant
import com.example.ui.theme.CyberTextMuted
import com.example.ui.theme.CyberTextSecondary
import com.example.ui.theme.MonoMetricStyle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun RealTimeTrafficGraph(
    samples: List<SpeedSample>,
    modifier: Modifier = Modifier,
) {
    val maxBps = samples.maxOfOrNull { maxOf(it.downloadBps, it.uploadBps) }
        ?.coerceAtLeast(16L * 1024L) ?: (16L * 1024L)

    val downloadColor = MaterialTheme.colorScheme.primary
    val uploadColor = MaterialTheme.colorScheme.secondary
    val threatColor = MaterialTheme.colorScheme.error
    val gridColor = MaterialTheme.colorScheme.outlineVariant

    Column(modifier = modifier) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(14.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                LegendDot(color = downloadColor, label = "Download")
                LegendDot(color = uploadColor, label = "Upload")
                if (samples.any { it.hasThreat }) {
                    LegendDot(color = threatColor, label = "Anomali")
                }
            }
            Text(
                text = "Skala: ${NetworkFormatters.formatSpeedCompact(maxBps)}",
                style = MaterialTheme.typography.labelSmall,
                color = CyberTextMuted,
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(168.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(MaterialTheme.colorScheme.background)
                .padding(horizontal = 4.dp, vertical = 8.dp)
        ) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val w = size.width
                val h = size.height
                val topPad = 8f
                val bottomPad = 6f
                val drawH = (h - topPad - bottomPad).coerceAtLeast(1f)

                // Horizontal cyber gridlines
                val gridLines = 3
                for (i in 0..gridLines) {
                    val y = topPad + (drawH / gridLines) * i
                    drawLine(
                        color = gridColor.copy(alpha = 0.55f),
                        start = Offset(0f, y),
                        end = Offset(w, y),
                        strokeWidth = 1.5f,
                    )
                }

                if (samples.size < 2) return@Canvas
                val stepX = w / (samples.size - 1).toFloat()

                fun valueToY(bps: Long): Float {
                    val normalized = (bps.toFloat() / maxBps.toFloat()).coerceIn(0f, 1f)
                    return topPad + drawH * (1f - normalized)
                }

                fun buildSmoothPath(selector: (SpeedSample) -> Long, closeToBottom: Boolean): Path {
                    val path = Path()
                    val firstX = 0f
                    val firstY = valueToY(selector(samples.first()))
                    if (closeToBottom) {
                        path.moveTo(firstX, h)
                        path.lineTo(firstX, firstY)
                    } else {
                        path.moveTo(firstX, firstY)
                    }
                    for (i in 1 until samples.size) {
                        val prevX = (i - 1) * stepX
                        val prevY = valueToY(selector(samples[i - 1]))
                        val currX = i * stepX
                        val currY = valueToY(selector(samples[i]))
                        val ctrlX = (prevX + currX) / 2f
                        path.cubicTo(ctrlX, prevY, ctrlX, currY, currX, currY)
                    }
                    if (closeToBottom) {
                        path.lineTo(w, h)
                        path.close()
                    }
                    return path
                }

                // Download gradient fill + stroke
                drawPath(
                    path = buildSmoothPath({ it.downloadBps }, closeToBottom = true),
                    brush = Brush.verticalGradient(
                        colors = listOf(downloadColor.copy(alpha = 0.30f), Color.Transparent)
                    ),
                )
                drawPath(
                    path = buildSmoothPath({ it.downloadBps }, closeToBottom = false),
                    color = downloadColor,
                    style = Stroke(width = 3.5f, cap = StrokeCap.Round, join = StrokeJoin.Round),
                )

                // Upload gradient fill + stroke
                drawPath(
                    path = buildSmoothPath({ it.uploadBps }, closeToBottom = true),
                    brush = Brush.verticalGradient(
                        colors = listOf(uploadColor.copy(alpha = 0.22f), Color.Transparent)
                    ),
                )
                drawPath(
                    path = buildSmoothPath({ it.uploadBps }, closeToBottom = false),
                    color = uploadColor,
                    style = Stroke(width = 2.8f, cap = StrokeCap.Round, join = StrokeJoin.Round),
                )

                // Anomaly vertical markers
                samples.forEachIndexed { idx, sample ->
                    if (sample.hasThreat) {
                        val x = idx * stepX
                        drawLine(
                            color = threatColor.copy(alpha = 0.65f),
                            start = Offset(x, topPad),
                            end = Offset(x, h),
                            strokeWidth = 2.5f,
                        )
                        drawCircle(
                            color = threatColor,
                            radius = 5.5f,
                            center = Offset(x, valueToY(maxOf(sample.downloadBps, sample.uploadBps))),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun LegendDot(color: Color, label: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Spacer(modifier = Modifier.width(6.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = CyberTextSecondary,
        )
    }
}

@Composable
fun PulsingShieldBadge(
    isActive: Boolean,
    hasThreat: Boolean,
    modifier: Modifier = Modifier,
) {
    val activeColor = when {
        hasThreat -> CyberCrimson
        isActive -> CyberEmerald
        else -> CyberAmber
    }
    val transition = rememberInfiniteTransition(label = "shield_pulse")
    val pulse by transition.animateFloat(
        initialValue = 0.85f,
        targetValue = 1.18f,
        animationSpec = infiniteRepeatable(
            animation = tween(1400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulse_scale",
    )
    val glowAlpha by transition.animateFloat(
        initialValue = 0.16f,
        targetValue = 0.42f,
        animationSpec = infiniteRepeatable(
            animation = tween(1400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulse_alpha",
    )

    Box(
        modifier = modifier.size(72.dp),
        contentAlignment = Alignment.Center,
    ) {
        if (isActive || hasThreat) {
            Box(
                modifier = Modifier
                    .size(72.dp * pulse)
                    .clip(CircleShape)
                    .background(activeColor.copy(alpha = glowAlpha))
            )
        }
        Surface(
            modifier = Modifier.size(56.dp),
            shape = CircleShape,
            color = activeColor.copy(alpha = 0.16f),
            border = BorderStroke(1.5.dp, activeColor),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = if (isActive) "Perlindungan aktif" else "Perlindungan siaga",
                    tint = activeColor,
                    modifier = Modifier.size(28.dp),
                )
            }
        }
    }
}

@Composable
fun ThreatLevelPill(level: ThreatLevel, modifier: Modifier = Modifier) {
    val (bg, fg) = when (level) {
        ThreatLevel.CRITICAL -> CyberCrimsonDark to CyberCrimson
        ThreatLevel.HIGH -> CyberCrimsonDark to CyberCrimson
        ThreatLevel.MEDIUM -> CyberAmberDark to CyberAmber
        ThreatLevel.LOW -> CyberSurfaceHigh to CyberCyan
        ThreatLevel.SAFE -> CyberEmeraldDark to CyberEmerald
    }
    Surface(
        modifier = modifier,
        color = bg,
        shape = RoundedCornerShape(8.dp),
        border = BorderStroke(0.5.dp, fg.copy(alpha = 0.4f)),
    ) {
        Text(
            text = level.labelId,
            style = MaterialTheme.typography.labelSmall,
            color = fg,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            maxLines = 1,
        )
    }
}

@Composable
fun ActionStatusPill(action: ActionTaken, modifier: Modifier = Modifier) {
    val (bg, fg) = when (action) {
        ActionTaken.BLOCKED -> CyberCrimsonDark to CyberCrimson
        ActionTaken.PENDING_APPROVAL -> CyberAmberDark to CyberAmber
        ActionTaken.ALLOWED -> CyberEmeraldDark to CyberEmerald
        ActionTaken.MONITORED -> CyberSurfaceHigh to CyberTextSecondary
    }
    Surface(
        modifier = modifier,
        color = bg,
        shape = RoundedCornerShape(8.dp),
    ) {
        Text(
            text = action.labelId,
            style = MaterialTheme.typography.labelSmall,
            color = fg,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            maxLines = 1,
        )
    }
}

@Composable
fun InstalledAppIcon(
    packageName: String,
    appName: String,
    size: Dp = 40.dp,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val bitmap by produceState<Bitmap?>(initialValue = null, packageName) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                val drawable: Drawable = context.packageManager.getApplicationIcon(packageName)
                if (drawable is BitmapDrawable && drawable.bitmap != null) {
                    drawable.bitmap
                } else {
                    val bmp = Bitmap.createBitmap(
                        drawable.intrinsicWidth.coerceAtLeast(64),
                        drawable.intrinsicHeight.coerceAtLeast(64),
                        Bitmap.Config.ARGB_8888,
                    )
                    val canvas = Canvas(bmp)
                    drawable.setBounds(0, 0, canvas.width, canvas.height)
                    drawable.draw(canvas)
                    bmp
                }
            }.getOrNull()
        }
    }

    if (bitmap != null) {
        Image(
            bitmap = bitmap!!.asImageBitmap(),
            contentDescription = "Ikon $appName",
            modifier = modifier
                .size(size)
                .clip(RoundedCornerShape(10.dp)),
        )
    } else {
        Surface(
            modifier = modifier.size(size),
            shape = RoundedCornerShape(10.dp),
            color = CyberSurfaceVariant,
            border = BorderStroke(0.5.dp, CyberOutline),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = Icons.Rounded.Apps,
                    contentDescription = "Ikon $appName",
                    tint = CyberTextMuted,
                    modifier = Modifier.size(size * 0.52f),
                )
            }
        }
    }
}

@Composable
fun MetricValueCard(
    label: String,
    value: String,
    subtitle: String,
    accentColor: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.bodySmall,
                color = CyberTextSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = value,
                style = MonoMetricStyle.copy(fontSize = 20.sp, lineHeight = 24.sp),
                color = accentColor,
                maxLines = 1,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = CyberTextMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
fun CyberSectionHeader(
    title: String,
    trailing: (@Composable () -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = MaterialTheme.colorScheme.onBackground,
        )
        trailing?.invoke()
    }
}
