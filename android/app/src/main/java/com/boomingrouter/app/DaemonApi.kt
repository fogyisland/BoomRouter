package com.boomingrouter.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL

/**
 * 手机端原生界面的控制接口客户端。
 *
 * 直接访问守护进程内置的 HTTP 接口（`http://127.0.0.1:<api>`），
 * 与 Web 面板共用同一套端点，因此两端行为完全一致。
 */
object DaemonApi {
    private const val CONNECT_TIMEOUT_MS = 4000

    /** 常规读取超时（状态、节点、日志等秒级响应）。 */
    const val READ_TIMEOUT_MS = 8000

    /** 长耗时操作超时（订阅更新 / 测速，可能要几十秒）。 */
    const val LONG_TIMEOUT_MS = 180000

    /** 控制接口根地址（取自配置文件的 `api`，通配地址会映射成回环）。 */
    fun baseUrl(context: Context): String = "http://${ConfigStore.apiAddress(context)}"

    /** 发起 GET 请求并解析 JSON。 */
    fun get(context: Context, path: String, timeoutMs: Int = READ_TIMEOUT_MS): JSONObject =
        request(context, "GET", path, null, timeoutMs)

    /** 发起 POST 请求并解析 JSON（`body` 可为空）。 */
    fun post(
        context: Context,
        path: String,
        body: String? = null,
        timeoutMs: Int = READ_TIMEOUT_MS,
    ): JSONObject = request(context, "POST", path, body, timeoutMs)

    /** 发起 GET 请求并解析 JSON 数组（只有接口直接返回数组时才用；多数端点返回对象）。 */
    private fun getArray(context: Context, path: String, timeoutMs: Int = READ_TIMEOUT_MS): JSONArray {
        val text = raw(context, "GET", path, null, timeoutMs)
        return if (text.isBlank()) JSONArray() else JSONArray(text)
    }

    private fun request(
        context: Context,
        method: String,
        path: String,
        body: String?,
        timeoutMs: Int,
    ): JSONObject {
        val text = raw(context, method, path, body, timeoutMs)
        return if (text.isBlank()) JSONObject() else JSONObject(text)
    }

    private fun raw(
        context: Context,
        method: String,
        path: String,
        body: String?,
        timeoutMs: Int,
    ): String {
        val connection = (URL(baseUrl(context) + path).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = timeoutMs
            setRequestProperty("Accept", "application/json")
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "text/plain; charset=utf-8")
            }
        }
        try {
            if (body != null) {
                connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
            val code = connection.responseCode
            if (code !in 200..299) {
                val error = connection.errorStream?.bufferedReader()?.use { it.readText() }.orEmpty()
                throw IOException("HTTP $code${if (error.isBlank()) "" else ": $error"}")
            }
            return connection.inputStream.bufferedReader().use { it.readText() }
        } catch (timeout: SocketTimeoutException) {
            throw IOException(
                "操作超时（${timeoutMs / 1000} 秒）：$path。订阅更新 / 测速会访问外网，" +
                    "请确认节点可用、网络通畅；也可能是代理节点握手慢，可稍后重试。",
            )
        } finally {
            connection.disconnect()
        }
    }

    /** 读取节点列表（`/nodes` 返回的是对象，节点数组在 `nodes` 字段里）。 */
    fun nodes(context: Context): JSONArray = try {
        get(context, "/nodes").optJSONArray("nodes") ?: JSONArray()
    } catch (error: Exception) {
        JSONArray()
    }

    /** 读取最近日志（`/logs` 返回的是对象，记录数组在 `records` 字段里）。 */
    fun logs(context: Context, since: Long, limit: Int): JSONArray = try {
        get(context, "/logs?since=$since&limit=$limit").optJSONArray("records") ?: JSONArray()
    } catch (error: Exception) {
        JSONArray()
    }
}
