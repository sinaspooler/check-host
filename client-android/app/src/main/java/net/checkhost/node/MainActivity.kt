package net.checkhost.node

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast

class MainActivity : Activity() {

    private lateinit var serverUrl: EditText
    private lateinit var log: TextView
    private val handler = Handler(Looper.getMainLooper())
    private var running = false

    private val refresh = object : Runnable {
        override fun run() {
            log.text = NodeService.logText()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        serverUrl = findViewById(R.id.server_url)
        log = findViewById(R.id.log)
        serverUrl.setText(getSharedPreferences("node", MODE_PRIVATE)
            .getString("server", "ws://127.0.0.1:8437/ws/node"))

        findViewById<Button>(R.id.btn_start).setOnClickListener { startNode() }
        findViewById<Button>(R.id.btn_stop).setOnClickListener { stopNode() }
    }

    override fun onResume() {
        super.onResume()
        running = true
        handler.post(refresh)
    }

    override fun onPause() {
        super.onPause()
        running = false
        handler.removeCallbacks(refresh)
    }

    private fun startNode() {
        val url = serverUrl.text.toString().trim()
        if (url.isEmpty()) {
            Toast.makeText(this, "Server URL is empty", Toast.LENGTH_SHORT).show()
            return
        }
        getSharedPreferences("node", MODE_PRIVATE).edit().putString("server", url).apply()

        val intent = Intent(this, NodeService::class.java).putExtra("server", url)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        NodeService.appendLog("requested start\n")
    }

    private fun stopNode() {
        stopService(Intent(this, NodeService::class.java))
        NodeService.appendLog("requested stop\n")
    }
}
