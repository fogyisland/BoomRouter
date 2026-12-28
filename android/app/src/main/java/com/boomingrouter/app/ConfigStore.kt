package com.boomingrouter.app

import android.content.Context
import java.io.File

/**
 * 配置文件读写：配置存放在应用私有目录 `files/BOOMRouter.conf`。
 *
 * 首次启动时写入示例配置，用户可以在主界面「配置」里编辑节点与规则。
 */
object ConfigStore {
    private const val FILE_NAME = "BOOMRouter.conf"

    private val SAMPLE = """
        # BOOMRouter Android 配置
        # 本地混合入站（SOCKS5 + HTTP 代理）
        listen 127.0.0.1:10808
        # 本地控制接口（Web 面板 http://127.0.0.1:9090/ui）
        api 127.0.0.1:9090
        default proxy
        strategy manual
        history_days 7
        probe_target www.gstatic.com:80
        probe_interval 60
        probe_timeout 8
        # 在这里填入你的节点（去掉行首的 #），例如：
        # node vless://uuid@host:443?encryption=none&security=tls&sni=example.com&type=tcp#示例节点
        # 规则示例：
        # rule domain:example.com direct
    """.trimIndent() + "\n"

    /** 配置文件对象。 */
    fun configFile(context: Context): File = File(context.filesDir, FILE_NAME)

    /** 确保配置文件存在；返回是否新建了文件。 */
    fun ensureExists(context: Context): Boolean {
        val file = configFile(context)
        migrateLegacyConfig(context)
        if (file.exists()) {
            return false
        }
        file.writeText(SAMPLE, Charsets.UTF_8)
        return true
    }

    /** 把改名前的 br.conf 迁移到 BOOMRouter.conf（避免用户配置看起来「消失」）。 */
    private fun migrateLegacyConfig(context: Context) {
        val legacy = File(context.filesDir, "br.conf")
        val target = configFile(context)
        if (legacy.exists() && !target.exists()) {
            legacy.renameTo(target)
        }
    }

    /** 读取配置文本（不存在时返回示例配置）。 */
    fun read(context: Context): String {
        ensureExists(context)
        return configFile(context).readText(Charsets.UTF_8)
    }

    /** 写入配置文本。 */
    fun write(context: Context, text: String) {
        configFile(context).writeText(text, Charsets.UTF_8)
    }

    /**
     * 从配置里解析控制接口地址（默认 `127.0.0.1:9090`）。
     *
     * 通配地址（`0.0.0.0` / `::`）会被映射成回环地址——面板只能走本机访问，
     * 用通配地址打开 WebView 会打不开。
     */
    fun apiAddress(context: Context): String {
        val text = read(context)
        val configured = Regex("(?im)^\\s*api\\s+(\\S+)")
            .find(text)
            ?.groupValues
            ?.getOrNull(1)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: return DEFAULT_API
        val separator = configured.lastIndexOf(':')
        if (separator <= 0) {
            return configured
        }
        val host = configured.substring(0, separator)
        val port = configured.substring(separator + 1)
        val normalized = when (host) {
            "0.0.0.0", "::", "[::]", "*" -> "127.0.0.1"
            else -> host
        }
        return "$normalized:$port"
    }

    /** 控制接口的默认地址。 */
    const val DEFAULT_API: String = "127.0.0.1:9090"
}
