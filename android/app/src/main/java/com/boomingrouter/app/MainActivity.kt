package com.boomingrouter.app

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.DisplayMetrics
import android.util.Log
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.webkit.JavascriptInterface
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import java.net.HttpURLConnection
import java.net.URL

/**
 * 主界面。
 *
 * - **手机**（`smallestScreenWidthDp < 600`）：使用原生界面（[PhoneUi]），不加载任何网页。
 * - **平板与更大屏幕**：整屏加载守护进程内置的 Web 面板（`http://127.0.0.1:<api>/ui`），
 *   面板按宽度自适应（顶部导航 / 桌面侧栏）。
 *
 * 两种形态共用同一个内置守护进程：进程启动即运行内核（**不带 TUN**），
 * 因此节点、配置、日志随时可用；隧道（VPN）由用户点「连接代理」时才建立。
 */
class MainActivity : Activity() {

    companion object {
        private const val TAG = "BoomingRouter"
        private const val REQUEST_VPN = 1001
        private const val REQUEST_NOTIFICATIONS = 1002
        private const val BRIDGE_NAME = "BoomingAndroid"
        /** 面板底色（纯黑，与 Apple 深色系统 / 面板 CSS 的 `--bg` 保持一致，避免启动瞬间闪白）。 */
        private const val PANEL_BG = 0xFF000000.toInt()
        /** 等待内核就绪的最大重试次数（约 15 秒）。 */
        private const val MAX_WAIT_ATTEMPTS = 25
    }

    private lateinit var phoneUi: PhoneUi
    private var webView: WebView? = null
    private var overlay: LinearLayout? = null
    private var overlayTitle: TextView? = null
    private var overlayHint: TextView? = null
    private var overlayButton: Button? = null
    private var overlayAction: (() -> Unit)? = null
    private val handler = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ConfigStore.ensureExists(this)
        window.setBackgroundDrawable(ColorDrawable(PANEL_BG))
        applyEdgeToEdge()
        requestNotificationPermissionIfNeeded()
        if (isPhoneLayout()) {
            phoneUi = PhoneUi(this) { requestVpnStart() }
            // 原生界面的状态栏 / 手势条内边距由 PhoneUi 自己处理（标题区与底栏延伸进系统栏），
            // 这里不再给整屏加 padding，否则底部标签栏会在系统栏上方露出一条黑边。
            setContentView(phoneUi.view())
            // 支持用 intent extra 直接打开某个页面（桌面快捷方式 / 调试）。
            intent?.getStringExtra("page")?.let { phoneUi.openPage(it) }
        } else {
            setContentView(buildPanelView())
            loadPanel()
        }
        // 支持用 intent extra 直接连/断隧道（快捷方式 / 自动化）。
        when (intent?.getStringExtra("action")) {
            "connect" -> requestVpnStart()
            "disconnect" -> stopVpnService()
        }
    }

    override fun onResume() {
        super.onResume()
        if (::phoneUi.isInitialized) {
            phoneUi.setTunnelState(BoomingVpnService.isRunning)
        }
    }

    /**
     * Activity 已存在时，intent 从 onNewIntent 进来（不会重新走 onCreate）。
     *
     * 不处理的话，`am start --es action disconnect` 这类快捷方式/自动化指令会被忽略。
     */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        intent.getStringExtra("page")?.let { page ->
            if (::phoneUi.isInitialized) {
                phoneUi.openPage(page)
            }
        }
        when (intent.getStringExtra("action")) {
            "connect" -> requestVpnStart()
            "disconnect" -> stopVpnService()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_VPN) {
            return
        }
        if (resultCode == RESULT_OK) {
            startVpnService()
        } else {
            showOverlay("未获得 VPN 授权", "没有 VPN 权限就无法接管系统流量", "重试") { requestVpnStart() }
        }
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        if (::phoneUi.isInitialized) {
            phoneUi.stop()
        }
        webView?.let { view ->
            view.removeJavascriptInterface(BRIDGE_NAME)
            view.destroy()
        }
        webView = null
        super.onDestroy()
    }

    /**
     * 手机 / 平板判定：按**屏幕物理尺寸**算最小宽度（600dp 为平板分界）。
     *
     * 踩过的坑（都因为「小窗 / 分屏会改尺寸」）：
     * 1. `configuration.smallestScreenWidthDp`：MIUI 小窗下是**窗口**尺寸（420dp）→ 平板被误判成手机；
     * 2. `display.getMetrics()`：小窗下同样会被改成窗口尺寸 → 平板被误判成手机；
     * 3. `display.getRealMetrics()`：给的是物理像素 + 物理密度（某机型 1440×3200 @3.75 → 614dp）→ 手机被误判成平板；
     * 4. dp 换算必须用 `densityDpi`（450）而不是 `density`（缩放系数 2.8125），否则差 160 倍。
     *
     * 现在用 `Display.Mode.physicalWidth/Height`（面板原生分辨率，小窗不会改）+ 应用密度换算。
     */
    private fun isPhoneLayout(): Boolean {
        val density = resources.displayMetrics.density
        if (density <= 0f) {
            return resources.configuration.smallestScreenWidthDp < 600
        }
        val display = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            display
        } else {
            getSystemService(WindowManager::class.java)?.defaultDisplay
        }
        val mode = display?.mode
        val physicalWidth = mode?.physicalWidth ?: 0
        val physicalHeight = mode?.physicalHeight ?: 0
        val metrics = DisplayMetrics()
        display?.getMetrics(metrics)
        val smallestDp = if (physicalWidth > 0 && physicalHeight > 0) {
            minOf(physicalWidth, physicalHeight) / density
        } else {
            // 兜底：显示区逻辑尺寸（极端情况下仍会被小窗改写）。
            minOf(metrics.widthPixels, metrics.heightPixels) / density
        }
        Log.i(
            TAG,
            "layout check: metrics=${metrics.widthPixels}x${metrics.heightPixels} density=$density " +
                "physical=${physicalWidth}x$physicalHeight -> smallestDp=$smallestDp " +
                (if (smallestDp < 600f) "phone" else "tablet"),
        )
        return smallestDp < 600f
    }

    // ---------- 面板（平板及以上） ----------

    /** 构建面板界面：整屏 WebView + 引导遮罩。 */
    private fun buildPanelView(): View {
        val root = FrameLayout(this).apply { setBackgroundColor(PANEL_BG) }

        val view = WebView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            setBackgroundColor(PANEL_BG)
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            settings.setSupportZoom(false)
            settings.builtInZoomControls = false
            settings.displayZoomControls = false
            settings.setUseWideViewPort(false)
            settings.setLoadWithOverviewMode(false)
            settings.textZoom = 100
            webViewClient = PanelWebViewClient()
            addJavascriptInterface(AndroidBridge(), BRIDGE_NAME)
        }
        webView = view
        root.addView(view)
        root.addView(buildOverlay())
        applySystemBarInsets(root)
        return root
    }

    private fun buildOverlay(): LinearLayout {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(PANEL_BG)
            setPadding(dp(24), dp(24), dp(24), dp(24))
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }
        overlayTitle = TextView(this).apply {
            text = "BOOMRouter"
            textSize = 17f
            gravity = Gravity.CENTER
            setTextColor(0xFFE6EDF3.toInt())
        }
        box.addView(overlayTitle)
        overlayHint = TextView(this).apply {
            textSize = 13f
            gravity = Gravity.CENTER
            setTextColor(0xFF8B98A9.toInt())
            setPadding(0, dp(10), 0, dp(18))
        }
        box.addView(overlayHint)
        overlayButton = Button(this).apply {
            text = "连接"
            setOnClickListener { overlayAction?.invoke() }
        }
        box.addView(overlayButton)
        overlay = box
        return box
    }

    private fun showOverlay(title: String, hint: String, button: String, action: () -> Unit) {
        overlayTitle?.text = title
        overlayHint?.text = hint
        overlayButton?.text = button
        overlayAction = action
        overlay?.visibility = View.VISIBLE
    }

    private fun hideOverlay() {
        overlay?.visibility = View.GONE
    }

    /** 加载控制面板（地址取自配置文件的 `api`）。 */
    private fun loadPanel() {
        val address = ConfigStore.apiAddress(this)
        webView?.loadUrl("http://$address/ui")
    }

    /** 等待内核就绪后再加载面板（内核随应用进程启动，通常已就绪）。 */
    private fun waitForPanel(attempt: Int = 0) {
        val address = ConfigStore.apiAddress(this)
        Thread {
            val ready = probeStatus(address)
            handler.post {
                if (ready) {
                    loadPanel()
                } else if (attempt < MAX_WAIT_ATTEMPTS) {
                    handler.postDelayed({ waitForPanel(attempt + 1) }, 600)
                } else {
                    showOverlay("内核没有响应", "控制接口 $address 无响应，点击重试", "重试") {
                        startVpnService()
                    }
                }
            }
        }.start()
    }

    private fun probeStatus(address: String): Boolean {
        return try {
            val connection = URL("http://$address/status").openConnection() as HttpURLConnection
            connection.connectTimeout = 800
            connection.readTimeout = 800
            connection.requestMethod = "GET"
            connection.inputStream.use { it.readBytes() }
            connection.disconnect()
            true
        } catch (error: Exception) {
            false
        }
    }

    /** 面板的 WebView 客户端：本机控制接口内部跳转，外链（如关于页 GitHub 仓库）交给系统浏览器。 */
    private inner class PanelWebViewClient : WebViewClient() {
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val uri = request.url
            val host = uri.host
            if (host == "127.0.0.1" || host == "localhost" || host == "::1") {
                return false
            }
            val scheme = uri.scheme?.lowercase()
            if (scheme == "http" || scheme == "https") {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, uri))
                } catch (error: Exception) {
                    Log.w(TAG, "failed to open external url: $uri", error)
                    Toast.makeText(this@MainActivity, "无法打开链接：$uri", Toast.LENGTH_SHORT).show()
                }
            }
            return true
        }

        override fun onPageFinished(view: WebView, url: String) {
            hideOverlay()
        }

        override fun onReceivedError(
            view: WebView,
            request: WebResourceRequest,
            error: WebResourceError,
        ) {
            if (!request.isForMainFrame) {
                return
            }
            showOverlay("面板暂时无法访问", "内核还没就绪，点击重试", "重试") { waitForPanel() }
        }
    }

    // ---------- VPN 隧道 ----------

    /** 申请 VPN 权限并建立隧道（已授权则直接建立）。 */
    private fun requestVpnStart() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent == null) {
            startVpnService()
            return
        }
        try {
            startActivityForResult(prepareIntent, REQUEST_VPN)
        } catch (error: Exception) {
            Log.w(TAG, "failed to open the vpn permission dialog", error)
            showOverlay("无法弹出授权窗口", error.message ?: "请到系统设置里手动允许 VPN", "重试") {
                requestVpnStart()
            }
        }
    }

    /** 启动 VPN 前台服务（隧道挂到已运行的内核上）。 */
    private fun startVpnService() {
        val intent = Intent(this, BoomingVpnService::class.java).apply {
            action = BoomingVpnService.ACTION_START
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        showOverlay("正在建立隧道", "内核已就绪，稍候即可连接", "重试") { waitForPanel() }
        handler.postDelayed({ waitForPanel() }, 800)
    }

    /** 停止 VPN 前台服务（断开隧道，内核继续运行）。 */
    private fun stopVpnService() {
        val intent = Intent(this, BoomingVpnService::class.java).apply {
            action = BoomingVpnService.ACTION_STOP
        }
        startService(intent)
    }

    // ---------- 供面板调用的原生桥（平板形态） ----------

    /**
     * 暴露给面板的原生能力：读取隧道状态、启停隧道。
     *
     * 面板只在 `127.0.0.1` 上打开，且 WebView 拦截了外链跳转，
     * 因此这里的能力不会泄漏到第三方页面。
     */
    inner class AndroidBridge {
        @JavascriptInterface
        fun isRunning(): Boolean = BoomingVpnService.isRunning

        @JavascriptInterface
        fun lastError(): String = BoomingVpnService.lastError

        @JavascriptInterface
        fun version(): String = "1.1.0"

        @JavascriptInterface
        fun startVpn(): String {
            if (BoomingVpnService.isRunning) {
                return "already-running"
            }
            runOnUiThread { requestVpnStart() }
            return "starting"
        }

        @JavascriptInterface
        fun stopVpn(): String {
            runOnUiThread { stopVpnService() }
            return "stopping"
        }

        /** 已安装应用列表（分应用代理用）：JSON 数组字符串。 */
        @JavascriptInterface
        fun listApps(): String {
            val entries = AppRules.installedApps(this@MainActivity)
            val json = StringBuilder("[")
            for ((index, entry) in entries.withIndex()) {
                if (index > 0) {
                    json.append(',')
                }
                json.append("{\"label\":\"").append(escapeJson(entry.label))
                    .append("\",\"package\":\"").append(escapeJson(entry.packageName))
                    .append("\",\"mode\":\"").append(entry.mode).append("\"}")
            }
            json.append(']')
            return json.toString()
        }

        /** 设置某个应用的分应用模式：default / direct / proxy。 */
        @JavascriptInterface
        fun setAppMode(packageName: String, mode: String) {
            if (packageName.isEmpty()) {
                return
            }
            AppRules.setMode(this@MainActivity, packageName, mode)
        }

        /** 清空分应用规则。 */
        @JavascriptInterface
        fun clearAppModes() {
            AppRules.clear(this@MainActivity)
        }

        /** JSON 字符串转义。 */
        private fun escapeJson(text: String): String {
            val out = StringBuilder()
            for (character in text) {
                when (character) {
                    '\\' -> out.append("\\\\")
                    '"' -> out.append("\\\"")
                    '\n' -> out.append("\\n")
                    '\r' -> out.append("\\r")
                    '\t' -> out.append("\\t")
                    else -> if (character.code < 0x20) {
                        out.append("\\u").append(character.code.toString(16).padStart(4, '0'))
                    } else {
                        out.append(character)
                    }
                }
            }
            return out.toString()
        }
    }

    // ---------- 系统栏与杂项 ----------

    @Suppress("DEPRECATION")
    private fun applyEdgeToEdge() {
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS)
        // 系统栏全透明：页面底色（纯黑）一路延伸到屏幕边缘，内容由界面自己避让。
        window.statusBarColor = Color.TRANSPARENT
        window.navigationBarColor = Color.TRANSPARENT
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.isNavigationBarContrastEnforced = false
            window.isStatusBarContrastEnforced = false
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false)
        } else {
            window.decorView.systemUiVisibility =
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
                    View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                    View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
        }
    }

    private fun applySystemBarInsets(view: View) {
        view.setOnApplyWindowInsetsListener { target, insets ->
            val top: Int
            val bottom: Int
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val bars = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout(),
                )
                top = bars.top
                bottom = bars.bottom
            } else {
                @Suppress("DEPRECATION")
                top = insets.systemWindowInsetTop
                @Suppress("DEPRECATION")
                bottom = insets.systemWindowInsetBottom
            }
            target.setPadding(target.paddingLeft, top, target.paddingRight, bottom)
            insets
        }
        view.requestApplyInsets()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return
        }
        if (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        requestPermissions(
            arrayOf(android.Manifest.permission.POST_NOTIFICATIONS),
            REQUEST_NOTIFICATIONS,
        )
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }
}
