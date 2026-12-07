package com.kanis.vpn.vpn

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.json.JSONTokener
import java.net.URLDecoder
import java.util.Base64

class ConfigException(message: String) : Exception(message)

data class ParsedProfile(
    val name: String,
    val protocol: String,
    val server: String,
    val port: Int,
    /** Outbound au format sing-box (sans tag). */
    val outbound: JSONObject,
)

data class ImportResult(val profiles: List<ParsedProfile>, val errors: List<String>)

/**
 * Reconnaît et valide : vless://, vmess://, trojan://, ss://, ssh://, outbound sing-box JSON,
 * (liste d')outbounds sing-box, outbounds Xray JSON (vless/vmess/trojan/shadowsocks).
 * Les messages d'erreur ne contiennent jamais de secret.
 */
object ConfigParser {
    private val UUID_RE = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    private val SS_METHODS = setOf(
        "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    )
    private val SUPPORTED = setOf("vless", "vmess", "trojan", "shadowsocks", "ssh")

    fun parse(input: String): ImportResult {
        val text = input.trim().removePrefix("\uFEFF")
        if (text.isEmpty()) return ImportResult(emptyList(), listOf("Contenu vide"))
        if (text.startsWith("{") || text.startsWith("[")) {
            return try {
                ImportResult(parseJson(text), emptyList())
            } catch (e: ConfigException) {
                ImportResult(emptyList(), listOf(e.message ?: "JSON invalide"))
            } catch (e: JSONException) {
                ImportResult(emptyList(), listOf("JSON invalide (syntaxe)"))
            }
        }
        var body = text
        if (!text.contains("://")) { // abonnement encodé en base64
            try { body = String(decodeB64(text)) } catch (_: Exception) { }
        }
        val profiles = mutableListOf<ParsedProfile>()
        val errors = mutableListOf<String>()
        body.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
            .forEachIndexed { i, line ->
                try {
                    profiles += parseLink(line)
                } catch (e: ConfigException) {
                    errors += "Ligne ${i + 1} : ${e.message}"
                } catch (e: Exception) {
                    errors += "Ligne ${i + 1} : format invalide"
                }
            }
        if (profiles.isEmpty() && errors.isEmpty()) errors += "Aucune configuration reconnue"
        return ImportResult(profiles, errors)
    }

    fun parseLink(raw: String): ParsedProfile {
        val line = raw.trim()
        return when (val scheme = line.substringBefore("://", "").lowercase()) {
            "vless" -> vless(line)
            "vmess" -> vmess(line)
            "trojan" -> trojan(line)
            "ss" -> shadowsocks(line)
            "ssh" -> ssh(line)
            "" -> throw ConfigException("Lien invalide (préfixe « :// » manquant)")
            else -> throw ConfigException("Protocole non pris en charge : $scheme")
        }
    }

    // ------------------------------------------------------------------ liens

    private class Link(
        val userInfo: String, val host: String, val port: Int,
        val query: Map<String, String>, val fragment: String,
    )

    private fun dec(s: String): String = try {
        URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
    } catch (_: Exception) { s }

    private fun parseQuery(q: String): Map<String, String> =
        q.split("&").filter { it.contains("=") }.associate {
            dec(it.substringBefore("=")) to dec(it.substringAfter("="))
        }

    private fun splitHostPort(hp: String, defaultPort: Int?): Pair<String, Int> {
        val host: String
        val portStr: String?
        if (hp.startsWith("[")) {
            val end = hp.indexOf(']')
            if (end < 0) throw ConfigException("Adresse IPv6 invalide")
            host = hp.substring(1, end)
            portStr = hp.substring(end + 1).removePrefix(":").ifEmpty { null }
        } else {
            val c = hp.lastIndexOf(':')
            if (c >= 0) { host = hp.substring(0, c); portStr = hp.substring(c + 1) } else { host = hp; portStr = null }
        }
        if (host.isBlank()) throw ConfigException("Serveur manquant")
        val port = if (portStr == null) defaultPort else portStr.toIntOrNull()
        if (port == null) throw ConfigException("Port manquant ou invalide")
        if (port !in 1..65535) throw ConfigException("Port hors limites (1-65535)")
        return host to port
    }

    private fun splitLink(s: String, defaultPort: Int? = null): Link {
        var rest = s.substring(s.indexOf("://") + 3)
        var fragment = ""
        val h = rest.indexOf('#')
        if (h >= 0) { fragment = dec(rest.substring(h + 1)); rest = rest.substring(0, h) }
        var query = emptyMap<String, String>()
        val q = rest.indexOf('?')
        if (q >= 0) { query = parseQuery(rest.substring(q + 1)); rest = rest.substring(0, q) }
        rest = rest.trimEnd('/')
        val at = rest.lastIndexOf('@')
        val userInfo = if (at >= 0) dec(rest.substring(0, at)) else ""
        val (host, port) = splitHostPort(rest.substring(at + 1), defaultPort)
        return Link(userInfo, host, port, query, fragment)
    }

    private fun nameOf(l: Link) = l.fragment.ifEmpty { "${l.host}:${l.port}" }

    private fun rejectTcpHttpHeader(q: Map<String, String>) {
        if ((q["type"].orEmpty().ifEmpty { "tcp" } == "tcp") && q["headerType"] == "http") {
            throw ConfigException("Obfuscation TCP « headerType=http » non prise en charge")
        }
    }

    private fun tls(q: Map<String, String>, defaultSni: String, defaultOn: Boolean): JSONObject? {
        val sec = (q["security"] ?: if (defaultOn) "tls" else "none").lowercase()
        if (sec == "none" || sec.isEmpty()) return null
        if (sec != "tls" && sec != "reality") throw ConfigException("Sécurité non prise en charge : $sec")
        val t = JSONObject().put("enabled", true)
        val sni = q["sni"].orEmpty().ifEmpty { q["peer"].orEmpty() }.ifEmpty { q["host"].orEmpty() }.ifEmpty { defaultSni }
        t.put("server_name", sni)
        if (q["allowInsecure"] == "1" || q["insecure"] == "1") t.put("insecure", true)
        q["alpn"]?.takeIf { it.isNotEmpty() }?.let { t.put("alpn", JSONArray(it.split(","))) }
        val fp = q["fp"].orEmpty()
        if (sec == "reality") {
            val pbk = q["pbk"].orEmpty()
            if (pbk.isEmpty()) throw ConfigException("Reality : clé publique (pbk) manquante")
            t.put("reality", JSONObject().put("enabled", true).put("public_key", pbk).put("short_id", q["sid"].orEmpty()))
            t.put("utls", JSONObject().put("enabled", true).put("fingerprint", fp.ifEmpty { "chrome" }))
        } else if (fp.isNotEmpty()) {
            t.put("utls", JSONObject().put("enabled", true).put("fingerprint", fp))
        }
        return t
    }

    private fun transport(type: String?, host: String?, path: String?, service: String?): JSONObject? {
        return when (val t = (type ?: "tcp").lowercase()) {
            "tcp", "", "raw", "none" -> null
            "ws" -> JSONObject().put("type", "ws").put("path", path.orEmpty().ifEmpty { "/" }).also {
                if (!host.isNullOrEmpty()) it.put("headers", JSONObject().put("Host", host))
            }
            "grpc" -> JSONObject().put("type", "grpc").put("service_name", service.orEmpty())
            "http", "h2" -> JSONObject().put("type", "http").put("path", path.orEmpty().ifEmpty { "/" }).also {
                if (!host.isNullOrEmpty()) it.put("host", JSONArray(host.split(",")))
            }
            "httpupgrade" -> JSONObject().put("type", "httpupgrade").put("path", path.orEmpty().ifEmpty { "/" }).also {
                if (!host.isNullOrEmpty()) it.put("host", host)
            }
            else -> throw ConfigException("Transport non pris en charge : $t")
        }
    }

    private fun vless(s: String): ParsedProfile {
        val l = splitLink(s)
        if (!UUID_RE.matches(l.userInfo)) throw ConfigException("UUID VLESS invalide")
        val enc = l.query["encryption"].orEmpty()
        if (enc.isNotEmpty() && enc != "none") throw ConfigException("VLESS encryption « $enc » non prise en charge")
        rejectTcpHttpHeader(l.query)
        val o = JSONObject().put("type", "vless").put("server", l.host).put("server_port", l.port).put("uuid", l.userInfo)
        l.query["flow"]?.takeIf { it.isNotEmpty() }?.let { o.put("flow", it) }
        o.put("packet_encoding", "xudp")
        tls(l.query, l.host, false)?.let { o.put("tls", it) }
        transport(l.query["type"], l.query["host"], l.query["path"], l.query["serviceName"])?.let { o.put("transport", it) }
        return ParsedProfile(nameOf(l), "vless", l.host, l.port, o)
    }

    private fun trojan(s: String): ParsedProfile {
        val l = splitLink(s)
        if (l.userInfo.isEmpty()) throw ConfigException("Mot de passe Trojan manquant")
        rejectTcpHttpHeader(l.query)
        val o = JSONObject().put("type", "trojan").put("server", l.host).put("server_port", l.port).put("password", l.userInfo)
        tls(l.query, l.host, true)?.let { o.put("tls", it) }
        transport(l.query["type"], l.query["host"], l.query["path"], l.query["serviceName"])?.let { o.put("transport", it) }
        return ParsedProfile(nameOf(l), "trojan", l.host, l.port, o)
    }

    private fun vmess(s: String): ParsedProfile {
        val payload = s.substring("vmess://".length).substringBefore('#').trim()
        val j = try { JSONObject(String(decodeB64(payload))) } catch (_: Exception) {
            throw ConfigException("Lien VMess illisible (base64/JSON attendu)")
        }
        val host = j.optString("add")
        val port = j.opt("port")?.toString()?.toIntOrNull()
        val id = j.optString("id")
        if (host.isBlank()) throw ConfigException("Serveur manquant")
        if (port == null || port !in 1..65535) throw ConfigException("Port manquant ou invalide")
        if (!UUID_RE.matches(id)) throw ConfigException("UUID VMess invalide")
        val net = j.optString("net").ifEmpty { "tcp" }
        if (net == "tcp" && j.optString("type") == "http") throw ConfigException("Obfuscation TCP « type=http » non prise en charge")
        val o = JSONObject().put("type", "vmess").put("server", host).put("server_port", port).put("uuid", id)
            .put("security", j.optString("scy").ifEmpty { "auto" })
            .put("alter_id", j.optString("aid").toIntOrNull() ?: 0)
        val q = mapOf(
            "security" to if (j.optString("tls") == "tls") "tls" else "none",
            "sni" to j.optString("sni"), "host" to j.optString("host"),
            "alpn" to j.optString("alpn"), "fp" to j.optString("fp"),
        )
        tls(q, host, false)?.let { o.put("tls", it) }
        transport(net, j.optString("host"), j.optString("path"), j.optString("path"))?.let { o.put("transport", it) }
        return ParsedProfile(j.optString("ps").ifEmpty { "$host:$port" }, "vmess", host, port, o)
    }

    private fun shadowsocks(s: String): ParsedProfile {
        var rest = s.substring("ss://".length)
        var name = ""
        val h = rest.indexOf('#')
        if (h >= 0) { name = dec(rest.substring(h + 1)); rest = rest.substring(0, h) }
        var query = emptyMap<String, String>()
        val qi = rest.indexOf('?')
        if (qi >= 0) { query = parseQuery(rest.substring(qi + 1)); rest = rest.substring(0, qi) }
        rest = rest.trimEnd('/')
        val credentials: String
        val hostPort: String
        if (rest.contains('@')) {
            val ui = rest.substringBeforeLast('@')
            hostPort = rest.substringAfterLast('@')
            credentials = if (ui.contains(':')) dec(ui) else decodeUtf8(ui)
        } else {
            val d = decodeUtf8(rest)
            hostPort = d.substringAfterLast('@')
            credentials = d.substringBeforeLast('@')
        }
        if (query.containsKey("plugin")) throw ConfigException("Plugins Shadowsocks (v2ray-plugin, obfs…) non pris en charge")
        val method = credentials.substringBefore(':').lowercase()
        val password = credentials.substringAfter(':', "")
        if (method !in SS_METHODS) throw ConfigException("Méthode Shadowsocks non prise en charge : $method")
        if (password.isEmpty()) throw ConfigException("Mot de passe Shadowsocks manquant")
        val (host, port) = splitHostPort(hostPort, null)
        val o = JSONObject().put("type", "shadowsocks").put("server", host).put("server_port", port)
            .put("method", method).put("password", password)
        return ParsedProfile(name.ifEmpty { "$host:$port" }, "shadowsocks", host, port, o)
    }

    private fun ssh(s: String): ParsedProfile {
        val l = splitLink(s, 22)
        val user = l.userInfo.substringBefore(':')
        val password = l.userInfo.substringAfter(':', "")
        if (user.isEmpty()) throw ConfigException("Utilisateur SSH manquant")
        if (password.isEmpty()) throw ConfigException("Mot de passe SSH manquant")
        val o = JSONObject().put("type", "ssh").put("server", l.host).put("server_port", l.port)
            .put("user", user).put("password", password)
        return ParsedProfile(nameOf(l), "ssh", l.host, l.port, o)
    }

    // ------------------------------------------------------------------ JSON

    fun parseJson(text: String): List<ParsedProfile> {
        val root = JSONTokener(text).nextValue()
        val candidates = mutableListOf<JSONObject>()
        when (root) {
            is JSONArray -> for (i in 0 until root.length()) root.optJSONObject(i)?.let { candidates += it }
            is JSONObject ->
                if (root.has("outbounds")) {
                    val a = root.getJSONArray("outbounds")
                    for (i in 0 until a.length()) a.optJSONObject(i)?.let { candidates += it }
                } else candidates += root
            else -> throw ConfigException("JSON invalide")
        }
        val out = candidates.mapNotNull { c ->
            when {
                c.has("protocol") -> fromXray(c)
                c.optString("type") in SUPPORTED -> fromSingBox(c)
                else -> null
            }
        }
        if (out.isEmpty()) {
            throw ConfigException("Aucun outbound pris en charge dans ce JSON (vless, vmess, trojan, shadowsocks, ssh)")
        }
        return out
    }

    private fun fromSingBox(c: JSONObject): ParsedProfile {
        val type = c.getString("type")
        val server = c.optString("server")
        val port = c.optInt("server_port", -1)
        if (server.isBlank()) throw ConfigException("Serveur manquant")
        if (port !in 1..65535) throw ConfigException("Port manquant ou invalide")
        when (type) {
            "vless", "vmess" -> if (!UUID_RE.matches(c.optString("uuid"))) throw ConfigException("UUID invalide")
            "trojan" -> if (c.optString("password").isEmpty()) throw ConfigException("Mot de passe manquant")
            "shadowsocks" -> {
                if (c.optString("method").lowercase() !in SS_METHODS) throw ConfigException("Méthode Shadowsocks non prise en charge")
                if (c.optString("password").isEmpty()) throw ConfigException("Mot de passe manquant")
            }
            "ssh" -> if (c.optString("user").isEmpty()) throw ConfigException("Utilisateur SSH manquant")
        }
        val o = JSONObject(c.toString())
        val name = o.optString("tag").ifEmpty { "$server:$port" }
        o.remove("tag"); o.remove("detour")
        return ParsedProfile(name, type, server, port, o)
    }

    private fun fromXray(c: JSONObject): ParsedProfile? {
        val proto = c.optString("protocol").lowercase()
        val st = c.optJSONObject("settings") ?: return null
        val o = JSONObject()
        val host: String
        val port: Int
        when (proto) {
            "vless", "vmess" -> {
                val v = st.optJSONArray("vnext")?.optJSONObject(0) ?: throw ConfigException("Xray $proto : « vnext » manquant")
                val u = v.optJSONArray("users")?.optJSONObject(0) ?: throw ConfigException("Xray $proto : « users » manquant")
                host = v.optString("address"); port = v.optInt("port", -1)
                if (!UUID_RE.matches(u.optString("id"))) throw ConfigException("UUID invalide")
                o.put("type", proto).put("uuid", u.getString("id"))
                if (proto == "vless") {
                    val enc = u.optString("encryption")
                    if (enc.isNotEmpty() && enc != "none") throw ConfigException("VLESS encryption non prise en charge")
                    u.optString("flow").takeIf { it.isNotEmpty() }?.let { o.put("flow", it) }
                    o.put("packet_encoding", "xudp")
                } else {
                    o.put("security", u.optString("security").ifEmpty { "auto" }).put("alter_id", u.optInt("alterId", 0))
                }
            }
            "trojan", "shadowsocks" -> {
                val sv = st.optJSONArray("servers")?.optJSONObject(0) ?: throw ConfigException("Xray $proto : « servers » manquant")
                host = sv.optString("address"); port = sv.optInt("port", -1)
                o.put("type", proto).put("password", sv.optString("password"))
                if (proto == "shadowsocks") {
                    val m = sv.optString("method").lowercase()
                    if (m !in SS_METHODS) throw ConfigException("Méthode Shadowsocks non prise en charge")
                    o.put("method", m)
                } else if (sv.optString("password").isEmpty()) throw ConfigException("Mot de passe manquant")
            }
            else -> return null
        }
        if (host.isBlank()) throw ConfigException("Serveur manquant")
        if (port !in 1..65535) throw ConfigException("Port manquant ou invalide")
        o.put("server", host).put("server_port", port)

        val ss = c.optJSONObject("streamSettings")
        if (ss != null) {
            val network = ss.optString("network").ifEmpty { "tcp" }
            val security = ss.optString("security").ifEmpty { "none" }
            val q = mutableMapOf("security" to security)
            if (security == "tls") {
                val t = ss.optJSONObject("tlsSettings")
                q["sni"] = t?.optString("serverName").orEmpty()
                q["fp"] = t?.optString("fingerprint").orEmpty()
                q["allowInsecure"] = if (t?.optBoolean("allowInsecure") == true) "1" else "0"
                q["alpn"] = t?.optJSONArray("alpn")?.let { a -> (0 until a.length()).joinToString(",") { a.getString(it) } }.orEmpty()
            } else if (security == "reality") {
                val r = ss.optJSONObject("realitySettings")
                q["sni"] = r?.optString("serverName").orEmpty()
                q["fp"] = r?.optString("fingerprint").orEmpty()
                q["pbk"] = r?.optString("publicKey").orEmpty()
                q["sid"] = r?.optString("shortId").orEmpty()
            }
            tls(q, host, false)?.let { o.put("tls", it) }
            val tr = when (network) {
                "ws" -> ss.optJSONObject("wsSettings").let {
                    transport("ws", it?.optJSONObject("headers")?.optString("Host") ?: it?.optString("host"), it?.optString("path"), null)
                }
                "grpc" -> transport("grpc", null, null, ss.optJSONObject("grpcSettings")?.optString("serviceName"))
                "httpupgrade" -> ss.optJSONObject("httpupgradeSettings").let { transport("httpupgrade", it?.optString("host"), it?.optString("path"), null) }
                "h2", "http" -> ss.optJSONObject("httpSettings").let {
                    transport("http", it?.optJSONArray("host")?.let { a -> (0 until a.length()).joinToString(",") { i -> a.getString(i) } }, it?.optString("path"), null)
                }
                "tcp", "raw" -> {
                    if (ss.optJSONObject("tcpSettings")?.optJSONObject("header")?.optString("type") == "http") {
                        throw ConfigException("Obfuscation TCP HTTP non prise en charge")
                    }
                    null
                }
                else -> throw ConfigException("Transport Xray non pris en charge : $network")
            }
            tr?.let { o.put("transport", it) }
        }
        return ParsedProfile(c.optString("tag").ifEmpty { "$host:$port" }, proto, host, port, o)
    }

    // ------------------------------------------------------------------ base64

    fun decodeB64(s: String): ByteArray {
        var t = s.trim().replace('-', '+').replace('_', '/').replace("\n", "").replace("\r", "")
        while (t.length % 4 != 0) t += "="
        return Base64.getDecoder().decode(t)
    }

    private fun decodeUtf8(s: String): String = try {
        String(decodeB64(s), Charsets.UTF_8)
    } catch (_: Exception) { throw ConfigException("Partie base64 illisible") }
}
