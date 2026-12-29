package com.shomboli.vpn

import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest

data class UsNode(
    val name: String,
    val ip: String,
    val port: Int,
    val hostname: String,
    val pubkey: String,
    var pingMs: Int = -1
)

data class WgSessionData(
    val sessionAuthHash: String,
    val isPremium: Boolean,
    val locHash: String,
    val alc: List<String>
)

data class WgConnectInfo(
    val address: String,
    val presharedKey: String
)

object WindscribeApi {
    private const val CLIENT_AUTH_SALT = "952b4412f002315aa50751032fcaab03"
    private const val SECURE_TOKEN_SALT = "if_you_copy_this_you_might_die_a_painful_death"
    private val DOMAINS = listOf("windscribe.com", "totallyacdn.com")
    private const val UA =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

    @Volatile
    private var workingDomain: String? = null

    private fun md5(s: String): String =
        MessageDigest.getInstance("MD5").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }

    private fun sha256(s: String): String =
        MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }

    private fun signedPath(path: String, auth: Boolean, extra: Map<String, String> = emptyMap()): String {
        val t = System.currentTimeMillis() / 1000L
        val sb = StringBuilder("$path?platform=chrome&time=$t")
        if (!auth) {
            sb.append("&client_auth_hash=").append(md5(CLIENT_AUTH_SALT + t))
        }
        for ((k, v) in extra) {
            sb.append("&")
                .append(URLEncoder.encode(k, "UTF-8"))
                .append("=")
                .append(URLEncoder.encode(v, "UTF-8"))
        }
        return sb.toString()
    }

    private fun call(
        method: String,
        pathFactory: () -> String,
        body: JSONObject? = null,
        bearer: String? = null,
        assets: Boolean = false
    ): JSONObject {
        val candidates = buildList {
            workingDomain?.let { add(it) }
            for (d in DOMAINS) if (d != workingDomain) add(d)
        }
        var lastErr: Exception? = null
        for (domain in candidates) {
            try {
                val host = (if (assets) "assets." else "api.") + domain
                val url = URL("https://$host/${pathFactory()}")
                val conn = (url.openConnection() as HttpURLConnection).apply {
                    requestMethod = method
                    connectTimeout = 12000
                    readTimeout = 15000
                    setRequestProperty("User-Agent", UA)
                    if (bearer != null) setRequestProperty("Authorization", "Bearer $bearer")
                    if (body != null) {
                        doOutput = true
                        setRequestProperty("Content-Type", "text/plain;charset=UTF-8")
                        outputStream.use { it.write(body.toString().toByteArray()) }
                    }
                }
                val code = conn.responseCode
                val stream = if (code < 400) conn.inputStream else conn.errorStream
                val text = stream?.bufferedReader()?.readText() ?: ""
                val parsed = JSONObject(text)
                if (parsed.has("errorCode") && !parsed.isNull("errorCode")) {
                    throw IOException(parsed.optString("errorMessage", "API error $code"))
                }
                workingDomain = domain
                return parsed
            } catch (e: IOException) {
                lastErr = e
            } catch (e: Exception) {
                lastErr = e
            }
        }
        throw IOException("عدم دسترسی به API ویندسکرایب: ${lastErr?.message}")
    }

    fun login(username: String, password: String): String {
        val tokResp = call(
            "POST",
            { signedPath("AuthToken/login", false) },
            JSONObject().put("username", username).put("password", password)
        )
        val token = tokResp.optJSONObject("data")?.optString("token", "") ?: ""
        val body = JSONObject()
            .put("username", username)
            .put("password", password)
            .put("session_type_id", 2)
        if (token.isNotEmpty()) {
            body.put("secure_token", token)
            body.put("secure_token_sig", sha256(token + SECURE_TOKEN_SALT))
        }
        val sessResp = call("POST", { signedPath("Session", false) }, body)
        val hash = sessResp.optJSONObject("data")?.optString("session_auth_hash", "") ?: ""
        if (hash.isEmpty()) throw IOException("نام کاربری یا رمز عبور نادرست است.")
        return hash
    }

    fun getSession(sessionAuthHash: String): WgSessionData {
        val resp = call("GET", { signedPath("Session", true) }, bearer = sessionAuthHash)
        val d = resp.getJSONObject("data")
        val alcArr = d.optJSONArray("alc")
        val alc = buildList {
            if (alcArr != null) {
                for (i in 0 until alcArr.length()) add(alcArr.getString(i))
            }
        }
        return WgSessionData(
            sessionAuthHash = sessionAuthHash,
            isPremium = d.optInt("is_premium", 0) == 1,
            locHash = d.optString("loc_hash", ""),
            alc = alc
        )
    }

    fun getUsNodes(sess: WgSessionData): List<UsNode> {
        val path = buildString {
            append("serverlist/mob-v2/${if (sess.isPremium) 1 else 0}/${sess.locHash}")
            if (sess.alc.isNotEmpty()) append("?alc=${sess.alc.joinToString(",")}")
        }
        val resp = call("GET", { path }, bearer = sess.sessionAuthHash, assets = true)
        val arr = resp.optJSONArray("data") ?: JSONArray()
        val out = mutableListOf<UsNode>()
        for (i in 0 until arr.length()) {
            val loc = arr.getJSONObject(i)
            val locName = loc.optString("name", "")
            if (!locName.uppercase().startsWith("US") && !locName.lowercase().contains("united states")) {
                continue
            }
            val groups = loc.optJSONArray("groups") ?: continue
            for (j in 0 until groups.length()) {
                val g = groups.getJSONObject(j)
                if (!sess.isPremium && g.optInt("pro", 0) == 1) continue
                val dcName = listOf(g.optString("city", ""), g.optString("nick", ""))
                    .filter { it.isNotEmpty() }
                    .joinToString(" - ")
                val nodes = g.optJSONArray("nodes") ?: continue
                for (k in 0 until nodes.length()) {
                    val n = nodes.getJSONObject(k)
                    val ip3 = n.optString("ip3", "").trim()
                    val ip2 = n.optString("ip2", "").trim()
                    val ip1 = n.optString("ip", "").trim()
                    val epIp = ip3.ifEmpty { ip2.ifEmpty { ip1 } }
                    val pub = n.optString("wg_pubkey", "").ifEmpty { g.optString("wg_pubkey", "") }.trim()
                    val hn = n.optString("hostname", "").trim()
                    if (epIp.isNotEmpty() && pub.isNotEmpty() && hn.isNotEmpty()) {
                        out.add(
                            UsNode(
                                name = "$locName - $dcName",
                                ip = epIp,
                                port = if (ip3.isNotEmpty()) 80 else 443,
                                hostname = hn,
                                pubkey = pub
                            )
                        )
                    }
                }
            }
        }
        return out
    }

    fun wgConnect(
        sessionAuthHash: String,
        wgPubkey: String,
        hostname: String,
        deviceId: String
    ): WgConnectInfo {
        val initResp = call(
            "POST",
            { signedPath("WgConfigs/init", true, mapOf("wg_pubkey" to wgPubkey, "device_id" to deviceId)) },
            bearer = sessionAuthHash
        )
        val initCfg = initResp.getJSONObject("data").let { it.optJSONObject("config") ?: it }
        val psk = initCfg.optString("PresharedKey", initCfg.optString("preshared_key", "")).trim()

        val connResp = call(
            "POST",
            {
                signedPath(
                    "WgConfigs/connect",
                    true,
                    mapOf(
                        "wg_pubkey" to wgPubkey,
                        "hostname" to hostname,
                        "device_id" to deviceId,
                        "wg_ttl" to "3600"
                    )
                )
            },
            bearer = sessionAuthHash
        )
        val connCfg = connResp.getJSONObject("data").let { it.optJSONObject("config") ?: it }
        val addr = connCfg.optString("Address", connCfg.optString("address", "")).trim()
        if (addr.isEmpty()) throw IOException("آدرس تونل وایرگارد دریافت نشد.")
        return WgConnectInfo(address = addr.substringBefore("/"), presharedKey = psk)
    }
}
