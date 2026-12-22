package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val CyberDarkColorScheme = darkColorScheme(
    primary = CyberEmerald,
    onPrimary = CyberBackground,
    primaryContainer = CyberEmeraldDark,
    onPrimaryContainer = CyberEmerald,
    secondary = CyberCyan,
    onSecondary = CyberBackground,
    secondaryContainer = CyberCyanDark,
    onSecondaryContainer = CyberCyan,
    tertiary = CyberAmber,
    onTertiary = CyberBackground,
    tertiaryContainer = CyberAmberDark,
    onTertiaryContainer = CyberAmber,
    error = CyberCrimson,
    onError = CyberTextPrimary,
    errorContainer = CyberCrimsonDark,
    onErrorContainer = CyberCrimson,
    background = CyberBackground,
    onBackground = CyberTextPrimary,
    surface = CyberSurface,
    onSurface = CyberTextPrimary,
    surfaceVariant = CyberSurfaceVariant,
    onSurfaceVariant = CyberTextSecondary,
    surfaceContainerLowest = CyberBackground,
    surfaceContainerLow = CyberSurface,
    surfaceContainer = CyberSurfaceVariant,
    surfaceContainerHigh = CyberSurfaceHigh,
    surfaceContainerHighest = CyberOutline,
    outline = CyberOutline,
    outlineVariant = CyberOutlineSubtle,
)

private val CyberShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

@Composable
fun WaspadaNetTheme(
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = CyberDarkColorScheme,
        typography = Typography,
        shapes = CyberShapes,
        content = content
    )
}
