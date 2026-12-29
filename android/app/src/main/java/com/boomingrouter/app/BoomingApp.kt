package com.boomingrouter.app

import android.app.Application

/**
 * 应用入口：进程启动即拉起内置守护进程。
 *
 * 守护进程**不带 TUN** 运行 —— 控制接口（节点、配置、日志、流量）立即可用，
 * 手机端界面因此不必等 VPN 授权；隧道由 [BoomingVpnService] 在用户连接时挂载。
 */
class BoomingApp : Application() {
    override fun onCreate() {
        super.onCreate()
        ConfigStore.ensureExists(this)
        // 时区：Android 的 C 库默认是 UTC，用系统时区把权威偏移交给内核。
        val offsetSeconds = java.util.TimeZone.getDefault()
            .getOffset(System.currentTimeMillis()) / 1000L
        BoomingCore.nativeSetLocalOffset(offsetSeconds)
        val configPath = ConfigStore.configFile(this).absolutePath
        val code = BoomingCore.nativeStart(configPath)
        if (code != 0) {
            android.util.Log.e(
                "BoomingRouter",
                "failed to start the embedded daemon (code=$code): ${BoomingCore.nativeLastError()}",
            )
        }
    }
}
