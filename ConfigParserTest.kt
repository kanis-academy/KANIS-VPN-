package com.kanis.vpn

import com.kanis.vpn.util.Redactor
import com.kanis.vpn.vpn.ConfigParser
import com.kanis.vpn.vpn.SingBoxConfig
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class ConfigParserTest {
    private val uuid = "11111111-2222-3333-4444-555555555555"

    private fun one(s: String) = ConfigParser.parse(s).also { assertTrue(it.errors.toString(), it.errors.isEmpty()) }.profiles.single()

    @Test fun vlessWsTls() {
        val p = one("vless://$uuid@example.com:443?type=ws&security=tls&sni=cdn.example.com&path=%2Fws&host=cdn.example.com#Mon%20VLESS")
        assertEquals("vless", p.protocol); assertEquals("Mon VLESS", p.name); assertEquals(443, p.port)
        assertEquals("ws", p.outbound.getJSONObject("transport").getString("type"))
        assertEquals("/ws", p.outbound.getJSONObject("transport").getString("path"))
        assertEquals("cdn.example.com", p.outbound.getJSONObject("tls").getString("server_name"))
    }

    @Test fun vlessReality() {
        val p = one("vless://$uuid@1.2.3.4:443?security=reality&sni=www.microsoft.com&pbk=ABC&sid=01&fp=chrome&flow=xtls-rprx-vision")
        val tls = p.outbound.getJSONObject("tls")
        assertTrue(tls.getJSONObject("reality").getBoolean("enabled"))
        assertEquals("xtls-rprx-vision", p.outbound.getString("flow"))
    }

    @Test fun vlessRealityWithoutKeyIsRejected() {
        val r = ConfigParser.parse("vless://$uuid@1.2.3.4:443?security=reality&sni=a.com")
        assertTrue(r.profiles.isEmpty()); assertEquals(1, r.errors.size)
    }

    @Test fun vlessInvalidUuidAndPort() {
        assertTrue(ConfigParser.parse("vless://not-a-uuid@a.com:443").profiles.isEmpty())
        assertTrue(ConfigParser.parse("vless://$uuid@a.com:70000").profiles.isEmpty())
        assertTrue(ConfigParser.parse("vless://$uuid@a.com").profiles.isEmpty())
    }

    @Test fun vmessBase64() {
        val json = """{"v":"2","ps":"VM","add":"vm.example.com","port":"8443","id":"$uuid","aid":"0","scy":"auto","net":"ws","host":"h.example.com","path":"/p","tls":"tls","sni":"vm.example.com"}"""
        val p = one("vmess://" + Base64.getEncoder().encodeToString(json.toByteArray()))
        assertEquals("vmess", p.protocol); assertEquals(8443, p.port); assertEquals("VM", p.name)
        assertEquals("ws", p.outbound.getJSONObject("transport").getString("type"))
        assertTrue(p.outbound.has("tls"))
    }

    @Test fun trojanDefaultsToTls() {
        val p = one("trojan://s3cret@t.example.com:443?sni=t.example.com#T")
        assertEquals("trojan", p.protocol); assertTrue(p.outbound.getJSONObject("tls").getBoolean("enabled"))
    }

    @Test fun shadowsocksSip002() {
        val ui = Base64.getUrlEncoder().withoutPadding().encodeToString("aes-256-gcm:pass123".toByteArray())
        val p = one("ss://$ui@ss.example.com:8388#SS")
        assertEquals("aes-256-gcm", p.outbound.getString("method")); assertEquals(8388, p.port)
    }

    @Test fun shadowsocksLegacyAndPluginRejected() {
        val legacy = Base64.getEncoder().encodeToString("chacha20-ietf-poly1305:pw@1.1.1.1:443".toByteArray())
        assertEquals(443, one("ss://$legacy").port)
        val ui = Base64.getEncoder().encodeToString("aes-256-gcm:pw".toByteArray())
        assertTrue(ConfigParser.parse("ss://$ui@a.com:1?plugin=v2ray-plugin").profiles.isEmpty())
    }

    @Test fun sshDefaultPort() {
        val p = one("ssh://user:pw@host.example.com#SSH")
        assertEquals(22, p.port); assertEquals("user", p.outbound.getString("user"))
    }

    @Test fun unknownSchemeAndEmpty() {
        assertTrue(ConfigParser.parse("http://a.com").profiles.isEmpty())
        assertTrue(ConfigParser.parse("   ").profiles.isEmpty())
    }

    @Test fun multiLineImportKeepsValidOnes() {
        val r = ConfigParser.parse("trojan://p@a.com:443\nvless://bad@a.com:443\nssh://u:p@b.com:22")
        assertEquals(2, r.profiles.size); assertEquals(1, r.errors.size)
    }

    @Test fun singBoxJsonAndFullConfig() {
        val ob = """{"type":"trojan","tag":"x","server":"a.com","server_port":443,"password":"pw","tls":{"enabled":true}}"""
        assertEquals("x", one(ob).name)
        val full = """{"inbounds":[],"outbounds":[$ob,{"type":"direct","tag":"d"}]}"""
        assertEquals(1, ConfigParser.parse(full).profiles.size)
    }

    @Test fun xrayJsonVlessWs() {
        val x = """{"protocol":"vless","tag":"xr","settings":{"vnext":[{"address":"x.com","port":443,"users":[{"id":"$uuid","encryption":"none"}]}]},
          "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"x.com"},"wsSettings":{"path":"/a","headers":{"Host":"x.com"}}}}"""
        val p = one(x)
        assertEquals("vless", p.protocol); assertEquals("ws", p.outbound.getJSONObject("transport").getString("type"))
    }

    @Test fun xrayUnsupportedTransportIsRejected() {
        val x = """{"protocol":"vless","settings":{"vnext":[{"address":"x.com","port":443,"users":[{"id":"$uuid"}]}]},"streamSettings":{"network":"xhttp"}}"""
        assertTrue(ConfigParser.parse(x).profiles.isEmpty())
    }

    @Test fun errorsNeverLeakSecrets() {
        val r = ConfigParser.parse("vless://SECRETVALUE@a.com:99999")
        assertFalse(r.errors.joinToString().contains("SECRETVALUE"))
    }

    @Test fun builtConfigIsCoherent() {
        val p = one("trojan://pw@a.com:443")
        val cfg = JSONObject(SingBoxConfig.build(p.outbound.toString()))
        assertEquals("tun", cfg.getJSONArray("inbounds").getJSONObject(0).getString("type"))
        assertEquals("proxy", cfg.getJSONArray("outbounds").getJSONObject(0).getString("tag"))
        assertEquals("proxy", cfg.getJSONObject("route").getString("final"))
    }

    @Test fun redactorMasksSecrets() {
        val s = Redactor.redact("uuid=$uuid password=hunter2 vless://$uuid@a.com:1")
        assertFalse(s.contains("hunter2")); assertFalse(s.contains(uuid))
    }
}
