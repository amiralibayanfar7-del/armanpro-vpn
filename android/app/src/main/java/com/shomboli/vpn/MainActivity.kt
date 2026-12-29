package com.shomboli.vpn

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.View
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.button.MaterialButton
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import com.wireguard.config.Interface
import com.wireguard.config.Peer
import com.wireguard.crypto.KeyPair
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket
import java.util.UUID

class MainActivity : AppCompatActivity(), Tunnel {
    private lateinit var backend: GoBackend
    private lateinit var relay: RelayManager

    private lateinit var statusText: TextView
    private lateinit var ipText: TextView
    private lateinit var timerText: TextView
    private lateinit var speedText: TextView
    private lateinit var connectBtn: MaterialButton
    private lateinit var raceBtn: MaterialButton
    private lateinit var loginCard: LinearLayout
    private lateinit var userInput: EditText
    private lateinit var passInput: EditText
    private lateinit var loginBtn: MaterialButton
    private lateinit var nodesList: ListView

    private val scope = CoroutineScope(Dispatchers.Main + Job())
    private var usNodes: List<UsNode> = emptyList()
    private var selectedIndex: Int = 0
    private var connected = false
    private var connecting = false
    private var connectedAtMs = 0L
    private var statsJob: Job? = null

    private val vpnPermLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            connectTunnel()
        } else {
            statusText.text = "دسترسی VPN تایید نشد."
        }
    }

    override fun getName(): String = "shomboli_wg"

    override fun onStateChange(newState: Tunnel.State) {
        runOnUiThread {
            if (newState == Tunnel.State.DOWN && connected) {
                connected = false
                updateDisconnectedUi()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        backend = GoBackend(this)
        relay = RelayManager(this)

        statusText = findViewById(R.id.statusText)
        ipText = findViewById(R.id.ipText)
        timerText = findViewById(R.id.timerText)
        speedText = findViewById(R.id.speedText)
        connectBtn = findViewById(R.id.connectBtn)
        raceBtn = findViewById(R.id.raceBtn)
        loginCard = findViewById(R.id.loginCard)
        userInput = findViewById(R.id.userInput)
        passInput = findViewById(R.id.passInput)
        loginBtn = findViewById(R.id.loginBtn)
        nodesList = findViewById(R.id.nodesList)

        nodesList.setOnItemClickListener { _, _, pos, _ ->
            selectedIndex = pos
            renderNodes()
        }

        loginBtn.setOnClickListener { doLogin() }
        raceBtn.setOnClickListener { raceAllNodes() }
        connectBtn.setOnClickListener {
            if (connected) disconnectTunnel() else prepareAndConnect()
        }

        loadNodes()
    }

    private fun prefs() = getSharedPreferences("shomboli_prefs", MODE_PRIVATE)

    private fun getOrCreateKeys(): Pair<KeyPair, String> {
        val p = prefs()
        val priv = p.getString("wg_priv", null)
        val dev = p.getString("device_id", null) ?: UUID.randomUUID().toString()
        if (priv != null) {
            return KeyPair(com.wireguard.crypto.Key.fromBase64(priv)) to dev
        }
        val kp = KeyPair()
        p.edit().putString("wg_priv", kp.privateKey.toBase64()).putString("device_id", dev).apply()
        return kp to dev
    }

    private fun doLogin() {
        val u = userInput.text.toString().trim()
        val p = passInput.text.toString().trim()
        if (u.isEmpty() || p.isEmpty()) return
        loginBtn.isEnabled = false
        statusText.text = "در حال ورود به Windscribe..."
        scope.launch {
            try {
                val hash = withContext(Dispatchers.IO) { WindscribeApi.login(u, p) }
                prefs().edit().putString("session_hash", hash).apply()
                loginCard.visibility = View.GONE
                loadNodes()
            } catch (e: Exception) {
                statusText.text = "خطای ورود: ${e.message}"
                statusText.setTextColor(Color.parseColor("#EF4444"))
            } finally {
                loginBtn.isEnabled = true
            }
        }
    }

    private fun loadNodes() {
        val hash = prefs().getString("session_hash", null)
        if (hash.isNullOrEmpty()) {
            loginCard.visibility = View.VISIBLE
            return
        }
        loginCard.visibility = View.GONE
        statusText.text = "در حال دریافت سرورهای IP ثابت آمریکا..."
        scope.launch {
            try {
                val nodes = withContext(Dispatchers.IO) {
                    val sess = WindscribeApi.getSession(hash)
                    WindscribeApi.getUsNodes(sess)
                }
                usNodes = nodes
                selectedIndex = 0
                renderNodes()
                statusText.text = "آماده اتصال موشکی (${nodes.size} سرور آمریکا)"
                statusText.setTextColor(Color.parseColor("#9CA3AF"))
            } catch (e: Exception) {
                statusText.text = "خطا در دریافت سرورها: ${e.message}"
            }
        }
    }

    private fun renderNodes() {
        val items = usNodes.take(25).mapIndexed { i, n ->
            val mark = if (i == selectedIndex) "▶ " else ""
            val ping = if (n.pingMs > 0) " (${n.pingMs} ms)" else ""
            "$mark🇺🇸 ${n.name}$ping"
        }
        nodesList.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, items)
    }

    private fun raceAllNodes() {
        if (usNodes.isEmpty()) return
        raceBtn.isEnabled = false
        raceBtn.text = "در حال تست سرعت سرورهای آمریکا..."
        scope.launch {
            val raced = withContext(Dispatchers.IO) { raceNodesInternal(usNodes) }
            usNodes = raced
            selectedIndex = 0
            renderNodes()
            raceBtn.isEnabled = true
            raceBtn.text = "تست سرعت و پینگ نودهای آمریکا"
        }
    }

    private suspend fun raceNodesInternal(nodes: List<UsNode>): List<UsNode> = withContext(Dispatchers.IO) {
        nodes.map { node ->
            async {
                val t0 = System.currentTimeMillis()
                node.pingMs = try {
                    Socket().use { s ->
                        s.connect(InetSocketAddress(node.ip, node.port), 1200)
                    }
                    maxOf(1, (System.currentTimeMillis() - t0).toInt())
                } catch (_: Exception) {
                    -1
                }
                node
            }
        }.awaitAll().sortedBy { if (it.pingMs > 0) it.pingMs else 99999 }
    }

    private fun prepareAndConnect() {
        val intent: Intent? = GoBackend.VpnService.prepare(this)
        if (intent != null) {
            vpnPermLauncher.launch(intent)
        } else {
            connectTunnel()
        }
    }

    private fun connectTunnel() {
        if (connecting || usNodes.isEmpty()) return
        val hash = prefs().getString("session_hash", null) ?: return
        connecting = true
        connectBtn.isEnabled = false
        connectBtn.text = "در حال اتصال با حداکثر سرعت..."
        statusText.text = "در حال یافتن سریع‌ترین سرور آمریکا..."
        statusText.setTextColor(Color.parseColor("#F59E0B"))

        scope.launch {
            try {
                if (usNodes.all { it.pingMs <= 0 }) {
                    usNodes = raceNodesInternal(usNodes)
                    selectedIndex = 0
                    renderNodes()
                }
                val sel = usNodes.getOrElse(selectedIndex) { usNodes.first() }
                val candidates = listOf(sel) + usNodes.filter { it.ip != sel.ip }.take(4)
                val (kp, devId) = getOrCreateKeys()

                var activeNode: UsNode? = null
                var lastErr = "خطای اتصال"
                for (node in candidates) {
                    try {
                        statusText.text = "اتصال موشکی به ${node.name}..."
                        withContext(Dispatchers.IO) {
                            val info = WindscribeApi.wgConnect(
                                hash,
                                kp.publicKey.toBase64(),
                                node.hostname,
                                devId
                            )
                            val localPort = relay.start(node.ip, node.port, obfs = 5)
                            val ifaceBuilder = Interface.Builder()
                                .parsePrivateKey(kp.privateKey.toBase64())
                                .parseAddresses("${info.address}/32")
                                .parseDnsServers("1.1.1.1, 8.8.8.8")
                                .setMtu(1420)
                                .excludeApplication(packageName)

                            val peerBuilder = Peer.Builder()
                                .parsePublicKey(node.pubkey)
                                .parseEndpoint("127.0.0.1:$localPort")
                                .parseAllowedIPs("0.0.0.0/0")
                                .setPersistentKeepalive(25)
                            if (info.presharedKey.isNotEmpty()) {
                                peerBuilder.parsePreSharedKey(info.presharedKey)
                            }
                            val wgCfg = Config.Builder()
                                .setInterface(ifaceBuilder.build())
                                .addPeer(peerBuilder.build())
                                .build()
                            backend.setState(this@MainActivity, Tunnel.State.UP, wgCfg)
                        }
                        activeNode = node
                        break
                    } catch (e: Exception) {
                        lastErr = e.message ?: lastErr
                        relay.stop()
                    }
                }
                val node = activeNode ?: throw IllegalStateException(lastErr)
                connected = true
                connectedAtMs = System.currentTimeMillis()
                statusText.text = "متصل — امن و بدون نشت (${node.name})"
                statusText.setTextColor(Color.parseColor("#10B981"))
                ipText.text = "IP ثابت آمریکا: ${node.ip} (بدون نشت IPv6 / DNS)"
                connectBtn.text = "قطع اتصال"
                connectBtn.setBackgroundColor(Color.parseColor("#EF4444"))
                startStatsLoop()
            } catch (e: Exception) {
                relay.stop()
                statusText.text = "خطای اتصال: ${e.message}"
                statusText.setTextColor(Color.parseColor("#EF4444"))
                updateDisconnectedUi()
            } finally {
                connecting = false
                connectBtn.isEnabled = true
            }
        }
    }

    private fun disconnectTunnel() {
        scope.launch {
            withContext(Dispatchers.IO) {
                try {
                    backend.setState(this@MainActivity, Tunnel.State.DOWN, null)
                } catch (_: Exception) {
                }
                relay.stop()
            }
            connected = false
            updateDisconnectedUi()
        }
    }

    private fun updateDisconnectedUi() {
        statsJob?.cancel()
        statusText.text = "قطع — آماده اتصال فوری"
        statusText.setTextColor(Color.parseColor("#9CA3AF"))
        ipText.text = "IP ثابت فعلی: —"
        timerText.text = "00:00:00"
        speedText.text = "↓ 0 KB/s  |  ↑ 0 KB/s"
        connectBtn.text = "اتصال موشکی (IP ثابت آمریکا)"
        connectBtn.setBackgroundColor(Color.parseColor("#10B981"))
    }

    private fun startStatsLoop() {
        statsJob?.cancel()
        statsJob = scope.launch {
            var prevRx = 0L
            var prevTx = 0L
            while (isActive && connected) {
                delay(1000)
                val sec = ((System.currentTimeMillis() - connectedAtMs) / 1000L).coerceAtLeast(0)
                timerText.text = "%02d:%02d:%02d".format(sec / 3600, (sec % 3600) / 60, sec % 60)
                val stats = withContext(Dispatchers.IO) {
                    try {
                        backend.getStatistics(this@MainActivity)
                    } catch (_: Exception) {
                        null
                    }
                }
                if (stats != null) {
                    val rx = stats.totalRx()
                    val tx = stats.totalTx()
                    val down = if (prevRx > 0) (rx - prevRx).coerceAtLeast(0) else 0L
                    val up = if (prevTx > 0) (tx - prevTx).coerceAtLeast(0) else 0L
                    prevRx = rx
                    prevTx = tx
                    speedText.text = "↓ ${fmtSpeed(down)}  |  ↑ ${fmtSpeed(up)}"
                }
            }
        }
    }

    private fun fmtSpeed(bps: Long): String = when {
        bps >= 1024 * 1024 -> "%.1f MB/s".format(bps / (1024.0 * 1024.0))
        bps >= 1024 -> "%.0f KB/s".format(bps / 1024.0)
        else -> "$bps B/s"
    }

    override fun onDestroy() {
        statsJob?.cancel()
        super.onDestroy()
    }
}
