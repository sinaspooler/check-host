package net.checkhost.node

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import java.io.File

/**
 * Foreground service that keeps the Go node agent (packaged as
 * libclient.so under jniLibs, i.e. extracted to nativeLibraryDir) running.
 *
 * Android 10+ only allows executing binaries from the app's native library
 * directory, which is exactly why the Go agent ships under that name.
 */
class NodeService : Service() {

    private var process: Process? = null
    private var reader: Thread? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForegroundWithNotification()
        val url = intent?.getStringExtra("server") ?: "ws://127.0.0.1:8437/ws/node"
        startAgent(url)
        return START_STICKY
    }

    private fun startAgent(url: String) {
        stopAgent()
        val lib = File(applicationInfo.nativeLibraryDir, "libclient.so")
        if (!lib.exists()) {
            appendLog("libclient.so missing in ${applicationInfo.nativeLibraryDir}\n")
            return
        }
        appendLog("starting agent: ${lib.path} -server $url\n")
        try {
            process = ProcessBuilder(lib.path, "-server", url)
                .redirectErrorStream(true)
                .start()
        } catch (e: Exception) {
            appendLog("failed to start agent: ${e.message}\n")
            return
        }
        reader = Thread {
            try {
                val p = process ?: return@Thread
                p.inputStream.bufferedReader().forEachLine { appendLog(it + "\n") }
            } catch (_: Exception) {}
            appendLog("agent exited\n")
        }
        reader?.start()
    }

    private fun stopAgent() {
        reader?.interrupt()
        process?.destroy()
        process = null
    }

    override fun onDestroy() {
        stopAgent()
        super.onDestroy()
    }

    private fun startForegroundWithNotification() {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel("node", "Donated node", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val b = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, "node")
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        b.setContentTitle("Check-Host node running")
            .setContentText("This device is donating a node for community checks.")
            .setSmallIcon(android.R.drawable.stat_notify_sync)
        startForeground(1, b.build())
    }

    companion object {
        private const val MAX_LINES = 400
        private val buffer = StringBuilder()

        fun appendLog(line: String) {
            synchronized(buffer) {
                buffer.append(line)
                while (buffer.length > 32 * 1024) {
                    val nl = buffer.indexOf("\n")
                    if (nl < 0) break
                    buffer.delete(0, nl + 1)
                }
            }
        }

        fun logText(): String = synchronized(buffer) { buffer.toString() }
    }
}
