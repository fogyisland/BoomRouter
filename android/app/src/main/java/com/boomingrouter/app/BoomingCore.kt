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
     * 确保内核在跑：已经在跑则什么都不做（不会重复启动、不会打断运行中的隧道）。
     *
     * 与 [nativeStart] 的区别：[nativeStart] 是「重启」语义（先停旧实例再拉起新的）。
     */
    external fun nativeEnsureStarted(configPath: String): Int

    /**
     * 把 TUN 设备挂到运行中的守护进程上；返回 0 表示成功。
     *
     * 关闭 fd 即表示断开隧道（内核其余功能继续运行）。
     */
    external fun nativeAttachTun(tunFd: Int): Int

    /**
     * 断开 TUN 隧道（摘掉 VPN 接口），内核其余功能继续运行。
     *
     * 必须在关闭 `ParcelFileDescriptor` **之前**调用：Rust 侧持有的是 `dup` 出来的
     * 描述符，只关 Java 侧不会让内核摘掉 VPN 接口（VPN 图标会一直挂着）。
     */
    external fun nativeDetachTun()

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
     * 取微信赞赏收款码的 PNG 字节。
     *
     * 收款码以**密文**形式内嵌在动态库里，原生侧在进程内解密后返回；
     * 因此不依赖控制接口的端口与令牌，安装包里也没有明文图片。
     * 解密失败时返回 `null`。
     */
    external fun nativeDonateQr(): ByteArray?

    /**
     * 把系统判定的 WiFi 状态注入内核。
     *
     * 节点池（跳板）只允许在 WiFi 下注册，Android 侧通过
     * `ConnectivityManager` 取得权威结果，避免内核依赖受限的 `/sys` 路径。
     */
    external fun nativeSetWifiConnected(connected: Boolean)
}
