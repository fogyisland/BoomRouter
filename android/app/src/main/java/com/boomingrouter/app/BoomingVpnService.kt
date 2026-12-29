package com.boomingrouter.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log

/**
 * VPN 前台服务：建立 TUN 接口并把文件描述符交给 Rust 内核。
 *
 * - 内核（`BoomingCore.nativeStart`）随应用进程启动，**不带 TUN** 运行，
 *   因此控制接口、节点与配置随时可用；本服务只负责「隧道」这一层。
 * - `Builder.addDisallowedApplication(packageName)` 把本应用排除在 VPN 之外，
 *   这样 Rust 内核向代理服务器发起的连接不会再次进入 TUN，避免回环。
 * - 地址固定为 `10.0.0.1/24`，DNS 设为公共解析器（TUN 对 53 端口强制直连）。
 * - 内核停止通过关闭 TUN 描述符通知，守护进程随之退出 TUN 服务。
 */
class BoomingVpnService : VpnService() {
    companion object {
        private const val TAG = "BoomingVpn"
        const val ACTION_START = "com.boomingrouter.app.action.START"
        const val ACTION_STOP = "com.boomingrouter.app.action.STOP"
        private const val CHANNEL_ID = "boomingrouter_vpn"
        private const val NOTIFICATION_ID = 1001

        /** WiFi 状态轮询间隔（毫秒）。 */
        private const val WIFI_POLL_MS = 2000L

        /**
         * 内置默认的国内 DNS（配置里没写 `dns_domestic` 时使用）。
         *
         * 为什么默认不用 8.8.4.4：它在境内会被污染/劫持，解析出的地址是假的
         * （微信这类会拿到海外边缘 IP → 连不上）。
         * 用户可以在设置页改（`dns_domestic`），例如在欧洲换成当地解析器。
         */
        private val DEFAULT_DOMESTIC_DNS = listOf(
            "223.5.5.5",
            "119.29.29.29",
            "114.114.114.114",
            "180.76.76.76",
        )

        /** 隧道当前是否已建立（主界面轮询该状态刷新界面）。 */
        @Volatile
        var isRunning: Boolean = false
            private set

        /** 最近一次启动失败的原因。 */
        @Volatile
        var lastError: String = ""
            private set
    }

    private var tunInterface: ParcelFileDescriptor? = null
    private val wifiHandler = Handler(Looper.getMainLooper())
    private var lastWifiState: Boolean? = null

    /**
     * WiFi 状态轮询任务：把系统判定结果同步给内核。
     *
     * 节点池（跳板）只允许在 WiFi 下注册；状态变化时立即通知内核，
     * 让内核及时注销或重新注册。
     */
    private val wifiWatcher = object : Runnable {
        override fun run() {
            updateWifiState()
            wifiHandler.postDelayed(this, WIFI_POLL_MS)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                if (!startVpn()) {
                    stopVpn()
                    stopSelf()
                }
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN permission revoked by the system")
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    /**
     * 读取配置里的国内 DNS（`dns_domestic <ip>` 行，可多条）。
     *
     * 配置里没写时用内置默认 [DEFAULT_DOMESTIC_DNS]。
     */
    private fun domesticDnsServers(): List<String> {
        val servers = try {
            ConfigStore.configFile(this).readLines()
                .map { it.trim() }
                .filter { it.startsWith("dns_domestic ") }
                .map { it.removePrefix("dns_domestic ").trim() }
                .filter { server -> server.isNotEmpty() && server.all { ch -> ch.isDigit() || ch == '.' || ch == ':' } }
        } catch (error: Exception) {
            Log.w(TAG, "failed to read dns_domestic from the config", error)
            emptyList()
        }
        return if (servers.isEmpty()) DEFAULT_DOMESTIC_DNS else servers
    }

    /** 建立 TUN 并挂到内核上；失败时把原因写入 [lastError]。 */
    private fun startVpn(): Boolean {
        if (isRunning) {
            return true
        }
        createNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification())

        val builder = Builder()
            .setSession("BOOMRouter")
            .setMtu(1500)
            .addAddress("10.0.0.1", 24)
            .addRoute("0.0.0.0", 0)
        // 系统把 DNS 查询发给 VPN 指定的 DNS 服务器；这些查询会被内核劫持
        // （UDP 53）按路由规则应答（respect-rules）。
        //
        // 这里用**国内 DNS**（用户可在设置页配置 `dns_domestic`）：系统查询
        // 走的是物理网络（不穿隧道）时也能拿到未被污染的答案；隧道内的查询
        // 则由内核自己解析，目标地址只是「名义上的服务器」。
        for (server in domesticDnsServers()) {
            builder.addDnsServer(server)
        }
        // IPv6 双栈：配置里 `ipv6 on` 时给接口加 ULA 地址并接管 ::/0 路由；
        // 地址必须与内核 network.rs 的 IPV6_ADDRESS 保持一致。
        val ipv6Enabled = try {
            ConfigStore.configFile(this).readLines().any { line ->
                line.trim().equals("ipv6 on", ignoreCase = true) ||
                    line.trim().equals("ipv6 1", ignoreCase = true) ||
                    line.trim().equals("ipv6 true", ignoreCase = true)
            }
        } catch (error: Exception) {
            Log.w(TAG, "failed to read the config for the ipv6 flag", error)
            false
        }
        if (ipv6Enabled) {
            builder.addAddress("fd00:4242:4242::1", 64)
            builder.addRoute("::", 0)
            Log.i(TAG, "ipv6 dual-stack enabled on the vpn interface")
        }
        // 分应用代理（银行 / 政务类 App 需要直连，或只让某些 App 走代理）：
        // Android 的 addAllowedApplication 与 addDisallowedApplication **互斥**，
        // 所以有「强制走代理」的应用时用白名单模式，否则把「直连」的应用排除掉。
        val proxyApps = AppRules.proxyPackages(this)
        val directApps = AppRules.directPackages(this)
        if (proxyApps.isNotEmpty()) {
            for (appPackage in proxyApps) {
                try {
                    builder.addAllowedApplication(appPackage)
                } catch (error: Exception) {
                    Log.w(TAG, "failed to add $appPackage to the VPN allow list", error)
                }
            }
            Log.i(TAG, "vpn allow-list mode: ${proxyApps.size} app(s) go through the tunnel")
        } else {
            try {
                builder.addDisallowedApplication(packageName)
            } catch (error: Exception) {
                // 排除自身失败会导致代理回环，但不同 ROM 行为不一致，记录后继续
                Log.w(TAG, "failed to exclude this app from the VPN", error)
            }
            for (appPackage in directApps) {
                try {
                    builder.addDisallowedApplication(appPackage)
                } catch (error: Exception) {
                    Log.w(TAG, "failed to exclude $appPackage from the VPN", error)
                }
            }
            if (directApps.isNotEmpty()) {
                Log.i(TAG, "vpn direct mode: ${directApps.size} app(s) bypass the tunnel")
            }
        }

        val descriptor = try {
            builder.establish()
        } catch (error: Exception) {
            lastError = "建立 VPN 接口失败：${error.message}"
            Log.e(TAG, lastError, error)
            return false
        }
        if (descriptor == null) {
            lastError = "建立 VPN 接口失败：establish() 返回 null（可能未授权 VPN）"
            Log.e(TAG, lastError)
            return false
        }

        // 内核通常已随应用进程启动；这里用「幂等启动」兜底（进程被回收后重建的情况）——
        // 已经在跑就什么都不做，避免重复启动打断运行中的隧道。
        val configPath = ConfigStore.configFile(this).absolutePath
        val startCode = BoomingCore.nativeEnsureStarted(configPath)
        if (startCode != 0) {
            lastError = BoomingCore.nativeLastError().ifEmpty { "内核启动失败（code=$startCode）" }
            Log.e(TAG, lastError)
            descriptor.close()
            return false
        }

        // 把 TUN 描述符挂到运行中的内核上（内核其余功能不受影响）。
        val attachCode = BoomingCore.nativeAttachTun(descriptor.fd)
        if (attachCode != 0) {
            lastError = BoomingCore.nativeLastError().ifEmpty { "挂载 TUN 失败（code=$attachCode）" }
            Log.e(TAG, lastError)
            descriptor.close()
            return false
        }

        tunInterface = descriptor
        isRunning = true
        lastError = ""
        // 隧道就绪后立即同步一次 WiFi 状态，并开始轮询。
        updateWifiState()
        wifiHandler.postDelayed(wifiWatcher, WIFI_POLL_MS)
        Log.i(TAG, "BOOMRouter tunnel attached")
        return true
    }

    /**
     * 读取当前是否存在 WiFi 网络，并同步给内核。
     *
     * VPN 建立后默认网络是隧道本身，因此这里遍历全部网络寻找
     * `TRANSPORT_WIFI`，而不是只看默认网络。
     */
    private fun updateWifiState() {
        val manager = getSystemService(ConnectivityManager::class.java)
        if (manager == null) {
            return
        }
        var onWifi = false
        try {
            for (network in manager.allNetworks) {
                val capabilities = manager.getNetworkCapabilities(network) ?: continue
                if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                    onWifi = true
                    break
                }
            }
        } catch (error: Exception) {
            Log.w(TAG, "failed to read the network state", error)
            return
        }
        if (lastWifiState == onWifi) {
            return
        }
        lastWifiState = onWifi
        try {
            BoomingCore.nativeSetWifiConnected(onWifi)
            Log.i(TAG, "wifi state changed: $onWifi")
        } catch (error: Throwable) {
            Log.w(TAG, "failed to notify the kernel about the wifi state", error)
        }
    }

    /** 断开隧道：关闭 TUN 描述符，内核随之停止 TUN 服务（内核其余功能继续运行）。 */
    private fun stopVpn() {
        wifiHandler.removeCallbacks(wifiWatcher)
        if (!isRunning && tunInterface == null) {
            return
        }
        // 先让内核摘掉 TUN：Rust 侧持有的是 dup 出来的描述符，
        // 只关 Java 侧的话 VPN 接口不会消失（状态栏图标一直挂着）。
        try {
            BoomingCore.nativeDetachTun()
        } catch (error: Throwable) {
            Log.w(TAG, "failed to detach the tun device", error)
        }
        try {
            tunInterface?.close()
        } catch (error: Exception) {
            Log.w(TAG, "closing the tun descriptor failed", error)
        }
        tunInterface = null
        isRunning = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        Log.i(TAG, "BOOMRouter tunnel detached")
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return
        }
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) {
            return
        }
        val channel = NotificationChannel(
            CHANNEL_ID,
            "BOOMRouter VPN",
            NotificationManager.IMPORTANCE_LOW
        )
        channel.description = "代理运行状态通知"
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val contentIntent = PendingIntent.getActivity(this, 0, openIntent, flags)

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("BOOMRouter 正在运行")
            .setContentText("点击打开控制面板")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(contentIntent)
            .setOngoing(true)
            .build()
    }
}
