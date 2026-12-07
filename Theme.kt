package com.kanis.vpn.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.graphics.Color
import com.kanis.vpn.R
import com.kanis.vpn.data.Graph

val Navy = Color(0xFF0A1128)
val NavySurface = Color(0xFF131E42)

/** Six thèmes : bleu électrique, cyan, vert, rouge, violet, orange. Le choix est mémorisé (SharedPreferences). */
val Accents = listOf(
    R.string.theme_blue to Color(0xFF2D7BFF),
    R.string.theme_cyan to Color(0xFF00E5FF),
    R.string.theme_green to Color(0xFF22C55E),
    R.string.theme_red to Color(0xFFEF4444),
    R.string.theme_purple to Color(0xFF8B5CF6),
    R.string.theme_orange to Color(0xFFF97316),
)

@Composable
fun KanisTheme(content: @Composable () -> Unit) {
    val idx by Graph.settings.theme.collectAsState()
    val accent = Accents[idx.coerceIn(0, Accents.lastIndex)].second
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = accent, onPrimary = Navy, secondary = accent,
            background = Navy, onBackground = Color.White,
            surface = NavySurface, onSurface = Color.White,
        ),
        content = content,
    )
}
