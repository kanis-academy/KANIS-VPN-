package com.kanis.vpn.ui

import android.net.TrafficStats
import android.os.Process
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.net.toUri
import androidx.core.os.LocaleListCompat
import com.kanis.vpn.BuildConfig
import com.kanis.vpn.R
import com.kanis.vpn.data.Graph
import com.kanis.vpn.data.Profile
import com.kanis.vpn.net.Net
import com.kanis.vpn.net.UpdateResult
import com.kanis.vpn.vpn.ConfigException
import com.kanis.vpn.vpn.ConfigParser
import com.kanis.vpn.vpn.ImportResult
import com.kanis.vpn.vpn.VpnController
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONException
import org.json.JSONObject

private fun rate(b: Long): String = when {
    b >= 1_048_576 -> String.format("%.1f Mo/s", b / 1_048_576.0)
    b >= 1024 -> String.format("%.0f Ko/s", b / 1024.0)
    else -> "$b o/s"
}

private fun hms(s: Long): String = String.format("%02d:%02d:%02d", s / 3600, (s % 3600) / 60, s % 60)

@Composable
fun MainScreen(
    onToggle: (Profile?) -> Unit,
    onPickFile: () -> Unit,
    onImportText: (String) -> ImportResult,
    onExport: (Profile) -> Unit,
) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val profiles by Graph.profiles.profiles.collectAsState()
    val selectedId by Graph.settings.selectedId.collectAsState()
    val state by VpnController.state.collectAsState()
    val since by VpnController.connectedAt.collectAsState()
    val themeIdx by Graph.settings.theme.collectAsState()
    val selected = profiles.firstOrNull { it.id == selectedId } ?: profiles.firstOrNull()
    val connected = state is VpnController.State.Connected
    val connecting = state is VpnController.State.Connecting
    val busy = connected || connecting

    var ip by remember { mutableStateOf<String?>(null) }
    var rx by remember { mutableLongStateOf(0L) }
    var tx by remember { mutableLongStateOf(0L) }
    var elapsed by remember { mutableLongStateOf(0L) }
    var refreshTick by remember { mutableIntStateOf(0) }
    var showPaste by remember { mutableStateOf(false) }
    var showSettings by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<Profile?>(null) }
    var updateResult by remember { mutableStateOf<UpdateResult?>(null) }
    var importErrors by remember { mutableStateOf<List<String>>(emptyList()) }

    // Débit et durée réels : octets échangés par le processus (le moteur tourne dans ce processus) + horloge de connexion.
    LaunchedEffect(connected) {
        if (connected) {
            val uid = Process.myUid()
            var lastRx = TrafficStats.getUidRxBytes(uid)
            var lastTx = TrafficStats.getUidTxBytes(uid)
            while (true) {
                delay(1000)
                val r = TrafficStats.getUidRxBytes(uid)
                val t = TrafficStats.getUidTxBytes(uid)
                rx = (r - lastRx).coerceAtLeast(0); tx = (t - lastTx).coerceAtLeast(0)
                lastRx = r; lastTx = t
                elapsed = (System.currentTimeMillis() - (VpnController.connectedAt.value ?: System.currentTimeMillis())) / 1000
            }
        } else { rx = 0; tx = 0; elapsed = 0 }
    }
    LaunchedEffect(connected, refreshTick) {
        ip = null
        if (connected) delay(1200)
        ip = Net.publicIp()
    }

    val accent = MaterialTheme.colorScheme.primary
    val ringColor = when (state) {
        is VpnController.State.Connected -> Color(0xFF22C55E)
        is VpnController.State.Connecting -> Color(0xFFFFB020)
        is VpnController.State.Error -> Color(0xFFEF4444)
        else -> accent
    }
    val pulse by rememberInfiniteTransition(label = "pulse").animateFloat(
        0.93f, 1.06f, infiniteRepeatable(tween(850), RepeatMode.Reverse), label = "scale",
    )

    Box(
        Modifier.fillMaxSize().background(Brush.verticalGradient(listOf(Navy, Color(0xFF0D1B4A)))),
    ) {
        LazyColumn(
            Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().padding(horizontal = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            // --- barre du haut
            item {
                Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.app_name), fontSize = 22.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    CircleIconButton(Icons.Filled.Refresh, stringResource(R.string.refresh)) { refreshTick++ }
                    Spacer(Modifier.size(8.dp))
                    CircleIconButton(Icons.Filled.SystemUpdate, stringResource(R.string.update_title)) {
                        scope.launch { updateResult = Net.checkUpdate() }
                    }
                    Spacer(Modifier.size(8.dp))
                    CircleIconButton(Icons.Filled.Settings, stringResource(R.string.settings)) { showSettings = true }
                }
            }
            // --- bouton principal
            item {
                Spacer(Modifier.height(28.dp))
                Box(
                    Modifier.size(190.dp).scale(if (connecting) pulse else 1f).clip(CircleShape)
                        .background(Brush.radialGradient(listOf(ringColor.copy(alpha = 0.35f), ringColor.copy(alpha = 0.06f))))
                        .border(3.dp, ringColor, CircleShape)
                        .clickable(enabled = selected != null || busy) { onToggle(selected) },
                    contentAlignment = Alignment.Center,
                ) { Icon(Icons.Filled.PowerSettingsNew, null, tint = ringColor, modifier = Modifier.size(72.dp)) }
                Spacer(Modifier.height(14.dp))
                Text(
                    stringResource(if (busy) R.string.disconnect else R.string.connect),
                    fontSize = 20.sp, fontWeight = FontWeight.Bold, color = ringColor,
                )
                Text(
                    when (val s = state) {
                        is VpnController.State.Connected -> stringResource(R.string.state_connected)
                        is VpnController.State.Connecting -> stringResource(R.string.state_connecting)
                        is VpnController.State.Error -> stringResource(R.string.state_error, s.message)
                        else -> if (selected == null) stringResource(R.string.select_first) else stringResource(R.string.state_disconnected)
                    },
                    color = Color.White.copy(alpha = 0.75f), modifier = Modifier.padding(top = 4.dp),
                )
            }
            // --- informations
            item {
                Spacer(Modifier.height(20.dp))
                Card(colors = CardDefaults.cardColors(containerColor = NavySurface), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        InfoRow(stringResource(R.string.server), selected?.let { "${it.server}:${it.port}" } ?: stringResource(R.string.unavailable))
                        InfoRow(stringResource(R.string.protocol), selected?.protocol?.uppercase() ?: stringResource(R.string.unavailable))
                        InfoRow(stringResource(R.string.ip), ip ?: stringResource(R.string.unavailable))
                        InfoRow(stringResource(R.string.duration), if (connected) hms(elapsed) else stringResource(R.string.unavailable))
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.ArrowDownward, stringResource(R.string.download), tint = accent, modifier = Modifier.size(18.dp))
                                Text(" " + rate(rx))
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.ArrowUpward, stringResource(R.string.upload), tint = accent, modifier = Modifier.size(18.dp))
                                Text(" " + rate(tx))
                            }
                        }
                    }
                }
            }
            // --- configurations
            item {
                Spacer(Modifier.height(20.dp))
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.configs), fontWeight = FontWeight.Bold, fontSize = 18.sp, modifier = Modifier.weight(1f))
                    OutlinedButton(onClick = onPickFile, enabled = !busy) {
                        Icon(Icons.Filled.FolderOpen, null, modifier = Modifier.size(18.dp)); Text(" " + stringResource(R.string.import_file))
                    }
                    Spacer(Modifier.size(8.dp))
                    OutlinedButton(onClick = { showPaste = true }, enabled = !busy) {
                        Icon(Icons.Filled.ContentPaste, null, modifier = Modifier.size(18.dp)); Text(" " + stringResource(R.string.paste_link))
                    }
                }
                if (profiles.isEmpty()) {
                    Text(stringResource(R.string.no_profile), color = Color.White.copy(alpha = 0.6f), modifier = Modifier.padding(vertical = 16.dp))
                }
                Spacer(Modifier.height(8.dp))
            }
            items(profiles, key = { it.id }) { p ->
                val isSel = p.id == selected?.id
                Card(
                    colors = CardDefaults.cardColors(containerColor = NavySurface),
                    border = if (isSel) BorderStroke(2.dp, accent) else null,
                    modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp)
                        .clickable(enabled = !busy) { Graph.settings.setSelected(p.id) },
                ) {
                    Row(Modifier.padding(start = 16.dp, top = 8.dp, bottom = 8.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(p.name, fontWeight = FontWeight.SemiBold, maxLines = 1)
                            Text("${p.protocol.uppercase()} • ${p.server}:${p.port}", fontSize = 12.sp, color = Color.White.copy(alpha = 0.65f), maxLines = 1)
                        }
                        IconButton(onClick = { editing = p }, enabled = !busy) { Icon(Icons.Filled.Edit, stringResource(R.string.edit)) }
                        IconButton(onClick = { onExport(p) }) { Icon(Icons.Filled.Share, stringResource(R.string.export)) }
                        IconButton(onClick = {
                            Graph.profiles.remove(p.id)
                            if (Graph.settings.selectedId.value == p.id) Graph.settings.setSelected(null)
                        }, enabled = !busy) { Icon(Icons.Filled.Delete, stringResource(R.string.delete)) }
                    }
                }
            }
            item { Spacer(Modifier.height(24.dp)) }
        }
    }

    // ---------------- dialogues
    if (showPaste) {
        var text by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showPaste = false },
            title = { Text(stringResource(R.string.paste_title)) },
            text = {
                OutlinedTextField(text, { text = it }, minLines = 4, maxLines = 8, placeholder = { Text(stringResource(R.string.paste_hint)) })
            },
            confirmButton = {
                Button(onClick = {
                    val r = onImportText(text)
                    importErrors = r.errors
                    showPaste = false
                }) { Text(stringResource(R.string.import_action)) }
            },
            dismissButton = { TextButton(onClick = { showPaste = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
    if (importErrors.isNotEmpty()) {
        AlertDialog(
            onDismissRequest = { importErrors = emptyList() },
            title = { Text(stringResource(R.string.import_errors)) },
            text = { Text(importErrors.joinToString("\n")) },
            confirmButton = { TextButton(onClick = { importErrors = emptyList() }) { Text(stringResource(R.string.close)) } },
        )
    }
    editing?.let { p ->
        var name by remember(p.id) { mutableStateOf(p.name) }
        var json by remember(p.id) { mutableStateOf(runCatching { JSONObject(p.outbound).toString(2) }.getOrDefault(p.outbound)) }
        var error by remember(p.id) { mutableStateOf<String?>(null) }
        AlertDialog(
            onDismissRequest = { editing = null },
            title = { Text(stringResource(R.string.edit)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(name, { name = it }, label = { Text(stringResource(R.string.name)) }, singleLine = true)
                    OutlinedTextField(json, { json = it }, label = { Text(stringResource(R.string.json_label)) }, minLines = 5, maxLines = 10)
                    error?.let { Text(it, color = Color(0xFFEF4444)) }
                }
            },
            confirmButton = {
                Button(onClick = {
                    try {
                        val parsed = ConfigParser.parseJson(json)
                        if (parsed.size != 1) throw ConfigException("Un seul outbound attendu")
                        Graph.profiles.update(p.id, name, parsed[0])
                        editing = null
                    } catch (e: ConfigException) { error = e.message } catch (e: JSONException) { error = "JSON invalide (syntaxe)" }
                }) { Text(stringResource(R.string.save)) }
            },
            dismissButton = { TextButton(onClick = { editing = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
    if (showSettings) {
        AlertDialog(
            onDismissRequest = { showSettings = false },
            title = { Text(stringResource(R.string.settings)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(stringResource(R.string.language), fontWeight = FontWeight.SemiBold)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags("fr")) }) { Text("Français") }
                        OutlinedButton(onClick = { AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags("en")) }) { Text("English") }
                    }
                    Text(stringResource(R.string.theme), fontWeight = FontWeight.SemiBold)
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Accents.forEachIndexed { i, (_, c) ->
                            Box(
                                Modifier.size(36.dp).clip(CircleShape).background(c)
                                    .border(if (i == themeIdx) 3.dp else 0.dp, Color.White, CircleShape)
                                    .clickable { Graph.settings.setTheme(i) },
                            )
                        }
                    }
                    Text(Accents[themeIdx.coerceIn(0, Accents.lastIndex)].first.let { stringResource(it) }, color = Color.White.copy(alpha = 0.7f))
                }
            },
            confirmButton = { TextButton(onClick = { showSettings = false }) { Text(stringResource(R.string.close)) } },
        )
    }
    updateResult?.let { r ->
        AlertDialog(
            onDismissRequest = { updateResult = null },
            title = { Text(stringResource(R.string.update_title)) },
            text = {
                Column {
                    Text(stringResource(R.string.update_current, BuildConfig.VERSION_NAME))
                    Spacer(Modifier.height(8.dp))
                    Text(
                        when (r) {
                            is UpdateResult.NotConfigured -> stringResource(R.string.update_not_configured)
                            is UpdateResult.UpToDate -> stringResource(R.string.update_uptodate)
                            is UpdateResult.Available -> stringResource(R.string.update_available, r.versionName)
                            is UpdateResult.Failed -> stringResource(R.string.update_failed, r.message)
                        }
                    )
                }
            },
            confirmButton = {
                if (r is UpdateResult.Available) {
                    Button(onClick = {
                        ctx.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, r.url.toUri()))
                        updateResult = null
                    }) { Text(stringResource(R.string.update_download)) }
                } else TextButton(onClick = { updateResult = null }) { Text(stringResource(R.string.close)) }
            },
            dismissButton = {
                if (r is UpdateResult.Available) TextButton(onClick = { updateResult = null }) { Text(stringResource(R.string.close)) }
            },
        )
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = Color.White.copy(alpha = 0.65f))
        Text(value, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

@Composable
private fun CircleIconButton(icon: androidx.compose.ui.graphics.vector.ImageVector, description: String, onClick: () -> Unit) {
    Box(
        Modifier.size(42.dp).clip(CircleShape).background(NavySurface)
            .border(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.6f), CircleShape)
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) { Icon(icon, description, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp)) }
}
