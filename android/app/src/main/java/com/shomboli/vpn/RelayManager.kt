package com.shomboli.vpn

import android.content.Context
import java.io.File
import java.net.DatagramSocket

class RelayManager(private val context: Context) {
    private var proc: Process? = null

    fun start(remoteIp: String, remotePort: Int, obfs: Int = 5): Int {
        stop()
        val bin = File(context.applicationInfo.nativeLibraryDir, "libshombolicore.so")
        if (!bin.exists()) {
            throw IllegalStateException("فایل هسته بومی libshombolicore.so یافت نشد.")
        }
        val localPort = DatagramSocket(0).use { it.localPort }
        val pb = ProcessBuilder(
            bin.absolutePath,
            "relay",
            "-listen", "127.0.0.1:$localPort",
            "-remote", "$remoteIp:$remotePort",
            "-obfs", obfs.toString()
        )
        pb.environment()["GOGC"] = "200"
        pb.redirectErrorStream(true)
        val p = pb.start()
        proc = p
        val reader = p.inputStream.bufferedReader()
        val deadline = System.currentTimeMillis() + 3000L
        while (System.currentTimeMillis() < deadline) {
            if (reader.ready()) {
                val line = reader.readLine() ?: break
                if (line.startsWith("READY")) break
            }
            Thread.sleep(25)
        }
        return localPort
    }

    fun stop() {
        proc?.let {
            try {
                it.destroy()
            } catch (_: Exception) {
            }
        }
        proc = null
    }
}
