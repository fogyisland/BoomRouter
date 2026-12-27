package com.boomingrouter.app

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

/**
 * 主界面：顶部状态栏 + 启停/配置按钮 + 内嵌 WebView 控制面板。
 *
 * WebView 直接加载 Rust 守护进程内置的控制面板（`http://127.0.0.1:9090/ui`），
 * 节点切换、测速、日志、连接列表等全部复用现有面板能力。
 */
class MainActivity : Activity() {
    companion object {
        private const val REQUEST_VPN = 1001
        private const val REQUEST_NOTIFICATIONS = 1002
        private const val PANEL_URL = "http://127.0.0.1:9090/ui"
    }

    private lateinit var statusView: TextView
    private lateinit var startButton: Button
    private lateinit var webView: WebView
    private val handler = Handler(Looper.getMainLooper())
    private var panelLoaded = false

    private val statusTicker = object : Runnable {
        override fun run() {
            refreshStatus()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ConfigStore.ensureExists(this)
        setContentView(buildContentView())
        requestNotificationPermissionIfNeeded()
        refreshStatus()
    }

    override fun onResume() {
        super.onResume()
        handler.removeCallbacks(statusTicker)
        handler.post(statusTicker)
    }

    override fun onPause() {
        handler.removeCallbacks(statusTicker)
        super.onPause()
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        webView.destroy()
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (::webView.isInitialized && webView.canGoBack()) {
            webView.goBack()
            return
        }
        super.onBackPressed()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_VPN) {
            return
        }
        if (resultCode == RESULT_OK) {
            startVpnService()
        } else {
            Toast.makeText(this, "未授予 VPN 权限", Toast.LENGTH_SHORT).show()
        }
    }

    /** 构建界面：状态栏、按钮行、WebView。 */
    private fun buildContentView(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xFFF5F6F8.toInt())
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(8))
        }
        statusView = TextView(this).apply {
            textSize = 15f
            setTextColor(0xFF1F2937.toInt())
        }
        header.addView(statusView)

        val buttons = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        startButton = Button(this).apply {
            text = "启动 VPN"
            setOnClickListener { onStartStopClicked() }
        }
        val configButton = Button(this).apply {
            text = "配置"
            setOnClickListener { showConfigDialog() }
        }
        val reloadButton = Button(this).apply {
            text = "刷新面板"
            setOnClickListener {
                panelLoaded = false
                refreshStatus()
            }
        }
        buttons.addView(startButton, weightedParams())
        buttons.addView(configButton, weightedParams())
        buttons.addView(reloadButton, weightedParams())
        header.addView(buttons)
        root.addView(header)

        webView = WebView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            webViewClient = WebViewClient()
        }
        root.addView(webView)
        return root
    }

    private fun weightedParams(): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)

    private fun dp(value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        resources.displayMetrics
    ).toInt()

    /** 每秒刷新状态文本；内核就绪后加载控制面板。 */
    private fun refreshStatus() {
        val running = BoomingVpnService.isRunning
        startButton.text = if (running) "停止 VPN" else "启动 VPN"
        statusView.text = when {
            running -> "运行中 · 本地代理 127.0.0.1:10808 · 面板 127.0.0.1:9090"
            BoomingVpnService.lastError.isNotEmpty() -> "已停止 · 上次失败：${BoomingVpnService.lastError}"
            else -> "已停止 · 点击「启动 VPN」开始代理"
        }
        if (running && !panelLoaded) {
            panelLoaded = true
            webView.loadUrl(PANEL_URL)
        }
    }

    private fun onStartStopClicked() {
        if (BoomingVpnService.isRunning) {
            stopVpnService()
            return
        }
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(prepareIntent, REQUEST_VPN)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, BoomingVpnService::class.java).apply {
            action = BoomingVpnService.ACTION_START
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        handler.postDelayed({ refreshStatus() }, 600)
    }

    private fun stopVpnService() {
        val intent = Intent(this, BoomingVpnService::class.java).apply {
            action = BoomingVpnService.ACTION_STOP
        }
        startService(intent)
        handler.postDelayed({ refreshStatus() }, 300)
    }

    /** 弹出配置编辑框；保存后若正在运行则自动重启内核。 */
    private fun showConfigDialog() {
        val editor = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            setText(ConfigStore.read(this@MainActivity))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = android.graphics.Typeface.MONOSPACE
            minLines = 12
            maxLines = 24
            setHorizontallyScrolling(false)
        }
        val container = LinearLayout(this).apply {
            setPadding(dp(20), dp(8), dp(20), 0)
            addView(
                editor,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
        }
        AlertDialog.Builder(this)
            .setTitle("编辑配置（BOOMRouter.conf）")
            .setView(container)
            .setNegativeButton("取消", null)
            .setPositiveButton("保存") { _, _ ->
                ConfigStore.write(this, editor.text.toString())
                Toast.makeText(this, "配置已保存", Toast.LENGTH_SHORT).show()
                if (BoomingVpnService.isRunning) {
                    stopVpnService()
                    handler.postDelayed({ startVpnService() }, 700)
                }
            }
            .show()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return
        }
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        requestPermissions(
            arrayOf(Manifest.permission.POST_NOTIFICATIONS),
            REQUEST_NOTIFICATIONS
        )
    }
}
