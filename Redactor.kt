package com.kanis.vpn.util

/** Masque UUID, mots de passe, clés et liens de configuration avant tout affichage ou journal. */
object Redactor {
    private val UUID = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    private val KV = Regex("(?i)(password|passwd|uuid|private_key|secret|pbk|sid)(\"?\\s*[:=]\\s*\"?)[^\"\\s,&}]+")
    private val LINK = Regex("(?i)\\b(vless|vmess|trojan|ss|ssh)://\\S+")

    fun redact(text: String?): String {
        if (text == null) return ""
        return text
            .replace(LINK) { "${it.groupValues[1]}://***" }
            .replace(KV) { "${it.groupValues[1]}${it.groupValues[2]}***" }
            .replace(UUID, "****-uuid-****")
    }
}
