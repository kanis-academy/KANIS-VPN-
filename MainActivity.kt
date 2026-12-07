package com.kanis.vpn

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import com.kanis.vpn.data.Graph
import com.kanis.vpn.data.Profile
import com.kanis.vpn.ui.KanisTheme
import com.kanis.vpn.ui.MainScreen
import com.kanis.vpn.vpn.ConfigParser
import com.kanis.vpn.vpn.ImportResult
import com.kanis.vpn.vpn.VpnController
import org.json.JSONObject

class MainActivity : AppCompatActivity() {
    private var pending: Profile? = null

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        val p = pending
        pending = null
        if (r.resultCode == RESULT_OK && p != null) VpnController.start(this, p.id)
        else VpnController.fail(getString(R.string.vpn_denied))
    }
    private val notifPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }
    private val openFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) importUri(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            KanisTheme {
                MainScreen(
                    onToggle = ::toggle,
                    onPickFile = { openFile.launch(arrayOf("*/*")) },
                    onImportText = ::importText,
                    onExport = ::export,
                )
            }
        }
    }

    private fun toggle(profile: Profile?) {
        when (VpnController.state.value) {
            is VpnController.State.Connected, is VpnController.State.Connecting -> VpnController.stop(this)
            else -> {
                if (profile == null) return
                if (Build.VERSION.SDK_INT >= 33 &&
                    checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                ) notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                val intent = VpnService.prepare(this)
                pending = profile
                if (intent != null) vpnPermission.launch(intent) else VpnController.start(this, profile.id)
            }
        }
    }

    private fun importText(text: String): ImportResult {
        val r = ConfigParser.parse(text)
        if (r.profiles.isNotEmpty()) {
            val n = Graph.profiles.add(r.profiles)
            if (Graph.settings.selectedId.value == null) Graph.profiles.profiles.value.firstOrNull()?.let { Graph.settings.setSelected(it.id) }
            Toast.makeText(this, getString(R.string.imported_n, n), Toast.LENGTH_SHORT).show()
        }
        return r
    }

    private fun importUri(uri: Uri) {
        val text = try {
            contentResolver.openInputStream(uri)?.use { s ->
                val b = s.readBytes()
                if (b.size > 2_000_000) null else String(b, Charsets.UTF_8)
            }
        } catch (_: Exception) { null }
        if (text == null) Toast.makeText(this, "Fichier illisible ou trop volumineux (> 2 Mo)", Toast.LENGTH_LONG).show()
        else {
            val r = importText(text)
            if (r.profiles.isEmpty()) Toast.makeText(this, r.errors.joinToString("\n"), Toast.LENGTH_LONG).show()
        }
    }

    private fun export(p: Profile) {
        if (p.locked) { Toast.makeText(this, R.string.export_locked, Toast.LENGTH_LONG).show(); return }
        val send = Intent(Intent.ACTION_SEND).setType("text/plain")
            .putExtra(Intent.EXTRA_TEXT, JSONObject(p.outbound).toString(2))
        startActivity(Intent.createChooser(send, getString(R.string.export)))
    }
}
