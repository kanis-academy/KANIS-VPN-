package com.kanis.vpn.vpn

import org.json.JSONArray
import org.json.JSONObject

/** Construit la configuration sing-box complète (tun + dns + route) autour d'un outbound importé. */
object SingBoxConfig {
    fun build(outboundJson: String, logLevel: String = "warn"): String {
        val proxy = JSONObject(outboundJson).put("tag", "proxy")
        val root = JSONObject()
            .put("log", JSONObject().put("level", logLevel).put("timestamp", true))
            .put(
                "dns", JSONObject()
                    .put(
                        "servers", JSONArray()
                            .put(JSONObject().put("tag", "remote").put("address", "https://1.1.1.1/dns-query").put("detour", "proxy"))
                            .put(JSONObject().put("tag", "local").put("address", "local"))
                    )
                    .put("rules", JSONArray().put(JSONObject().put("outbound", "any").put("server", "local")))
            )
            .put(
                "inbounds", JSONArray().put(
                    JSONObject().put("type", "tun").put("tag", "tun-in")
                        .put("address", JSONArray().put("172.19.0.1/30").put("fdfe:dcba:9876::1/126"))
                        .put("auto_route", true)
                        .put("stack", "mixed")
                )
            )
            .put("outbounds", JSONArray().put(proxy).put(JSONObject().put("type", "direct").put("tag", "direct")))
            .put(
                "route", JSONObject()
                    .put("auto_detect_interface", true)
                    .put("final", "proxy")
                    .put(
                        "rules", JSONArray()
                            .put(JSONObject().put("action", "sniff"))
                            .put(JSONObject().put("protocol", "dns").put("action", "hijack-dns"))
                    )
            )
        return root.toString()
    }
}
