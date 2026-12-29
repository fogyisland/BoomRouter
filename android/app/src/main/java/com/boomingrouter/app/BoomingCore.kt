package com.boomingrouter.app

/**
 * Rust 内核的 JNI 入口。
 *
 * 对应 `crates/br-android/src/lib.rs` 中的导出函数，
 * 动态库文件名固定为 `libbr_android.so`。
 */
object BoomingCore {
    init {
        System.loadLibrary("br_android")
    }

    /**
     * 启动进程内守护进程（**不带 TUN**）；返回 0 表示成功。
     *
     * 控制接口、节点与配置立即可用，手机端界面不必等 VPN 授权；
     * 隧道由 [nativeAttachTun] 稍后挂载。
     */
    external fun nativeStart(configPath: String): Int

    /**
     * 把 TUN 设备挂到运行中的守护进程上；返回 0 表示成功。
     *
     * 关闭 fd 即表示断开隧道（内核其余功能继续运行）。
     */
    external fun nativeAttachTun(tunFd: Int): Int

    /**
     * 设置本地时区偏移（秒，东为正）。
     *
     * Android 的 C 库时区常常是 UTC（`TZ` 环境变量没设），
     * 这里用系统时区（`TimeZone.getDefault()`）算出权威偏移交给内核，
     * 日志时间才与手机时钟一致。
     */
    external fun nativeSetLocalOffset(offsetSeconds: Long)

    /** 停止守护进程；返回是否有实例在运行。 */
    external fun nativeStop(): Boolean

    /** 守护进程当前是否在运行。 */
    external fun nativeIsRunning(): Boolean

    /** 最近一次失败原因。 */
    external fun nativeLastError(): String

    /**
     * 把系统判定的 WiFi 状态注入内核。
     *
     * 节点池（跳板）只允许在 WiFi 下注册，Android 侧通过
     * `ConnectivityManager` 取得权威结果，避免内核依赖受限的 `/sys` 路径。
     */
    external fun nativeSetWifiConnected(connected: Boolean)
}
