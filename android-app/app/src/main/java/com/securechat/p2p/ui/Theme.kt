package com.securechat.p2p.ui

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

enum class AppThemeOption(
    val id: String,
    val displayName: String,
    val previewAccent: Color,
    val previewBg: Color
) {
    STEALTH_EMERALD("stealth_emerald", "Sigilo Esmeralda", Color(0xFF34D399), Color(0xFF0B0D10)),
    STEALTH_ICE("stealth_ice", "Sigilo Hielo", Color(0xFF38BDF8), Color(0xFF0B0D10)),
    MIDNIGHT_VIOLET("midnight_violet", "Medianoche", Color(0xFFA78BFA), Color(0xFF0F1016)),
    CLEAN_LIGHT("clean_light", "Claro Minimal", Color(0xFF0F766E), Color(0xFFF8FAFC));

    companion object {
        fun fromId(id: String): AppThemeOption =
            entries.firstOrNull { it.id == id } ?: STEALTH_EMERALD
    }
}

private fun colorSchemeFor(option: AppThemeOption): ColorScheme = when (option) {
    AppThemeOption.STEALTH_EMERALD -> darkColorScheme(
        primary = Color(0xFF34D399),
        onPrimary = Color(0xFF052E1F),
        primaryContainer = Color(0xFF10382B),
        onPrimaryContainer = Color(0xFFA7F3D0),
        background = Color(0xFF0B0D10),
        onBackground = Color(0xFFF3F4F6),
        surface = Color(0xFF0B0D10),
        onSurface = Color(0xFFF3F4F6),
        surfaceVariant = Color(0xFF14181F),
        onSurfaceVariant = Color(0xFF9CA3AF),
        outline = Color(0xFF232A35),
        error = Color(0xFFEF4444),
        errorContainer = Color(0xFF3B1219),
        onErrorContainer = Color(0xFFFECACA)
    )

    AppThemeOption.STEALTH_ICE -> darkColorScheme(
        primary = Color(0xFF38BDF8),
        onPrimary = Color(0xFF06283D),
        primaryContainer = Color(0xFF0F2E42),
        onPrimaryContainer = Color(0xFFBAE6FD),
        background = Color(0xFF0B0D10),
        onBackground = Color(0xFFF3F4F6),
        surface = Color(0xFF0B0D10),
        onSurface = Color(0xFFF3F4F6),
        surfaceVariant = Color(0xFF14181F),
        onSurfaceVariant = Color(0xFF9CA3AF),
        outline = Color(0xFF232A35),
        error = Color(0xFFEF4444),
        errorContainer = Color(0xFF3B1219),
        onErrorContainer = Color(0xFFFECACA)
    )

    AppThemeOption.MIDNIGHT_VIOLET -> darkColorScheme(
        primary = Color(0xFFA78BFA),
        onPrimary = Color(0xFF1E1042),
        primaryContainer = Color(0xFF261C47),
        onPrimaryContainer = Color(0xFFDDD6FE),
        background = Color(0xFF0F1016),
        onBackground = Color(0xFFF3F4F6),
        surface = Color(0xFF0F1016),
        onSurface = Color(0xFFF3F4F6),
        surfaceVariant = Color(0xFF181A24),
        onSurfaceVariant = Color(0xFFA1A1AA),
        outline = Color(0xFF292C3D),
        error = Color(0xFFEF4444),
        errorContainer = Color(0xFF3B1219),
        onErrorContainer = Color(0xFFFECACA)
    )

    AppThemeOption.CLEAN_LIGHT -> lightColorScheme(
        primary = Color(0xFF0F766E),
        onPrimary = Color.White,
        primaryContainer = Color(0xFFCCFBF1),
        onPrimaryContainer = Color(0xFF115E59),
        background = Color(0xFFF8FAFC),
        onBackground = Color(0xFF0F172A),
        surface = Color(0xFFF8FAFC),
        onSurface = Color(0xFF0F172A),
        surfaceVariant = Color(0xFFFFFFFF),
        onSurfaceVariant = Color(0xFF64748B),
        outline = Color(0xFFE2E8F0),
        error = Color(0xFFDC2626),
        errorContainer = Color(0xFFFEE2E2),
        onErrorContainer = Color(0xFF991B1B)
    )
}

private val MinimalTypography = Typography(
    headlineSmall = TextStyle(fontSize = 22.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.2).sp),
    titleMedium = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold),
    titleSmall = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.Medium),
    bodyLarge = TextStyle(fontSize = 15.sp, lineHeight = 22.sp),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
    bodySmall = TextStyle(fontSize = 12.sp, lineHeight = 16.sp),
    labelLarge = TextStyle(fontSize = 13.sp, fontWeight = FontWeight.SemiBold),
    labelSmall = TextStyle(fontSize = 11.sp, fontWeight = FontWeight.Medium)
)

@Composable
fun SecureChatTheme(
    themeOption: AppThemeOption = AppThemeOption.STEALTH_EMERALD,
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = colorSchemeFor(themeOption),
        typography = MinimalTypography,
        content = content
    )
}
