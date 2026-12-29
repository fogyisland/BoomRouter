package com.boomingrouter.app

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import java.text.Collator
import java.util.Locale

/**
 * 分应用代理规则。
 *
 * 每个已安装应用可设为：
 * - `default`：跟随全局（默认都进隧道）；
 * - `direct`：这个 App 的流量**不进隧道**，直接走本机网络
 *   （银行 / 政务类 App 会检测代理与 VPN 特征，这类必须直连）；
 * - `proxy`：这个 App 的流量**必须进隧道**（其余 App 走直连时用它）。
 *
 * 实现用的是 Android 官方能力：`VpnService.Builder.addDisallowedApplication`（排除）
 * 与 `addAllowedApplication`（白名单）。**两者互斥**，所以：
 * - 存在「强制走代理」的应用 → 白名单模式（只有这些应用进隧道）；
 * - 否则 → 默认模式，把「直连」的应用排除掉。
 *
 * 规则存在应用自己的 SharedPreferences 里（不写进守护进程配置：
 * 这是宿主侧（Android）的策略，内核不需要知道）。
 */
object AppRules {
    private const val PREFS = "app_rules"
    private const val KEY_DIRECT = "direct_apps"
    private const val KEY_PROXY = "proxy_apps"

    /** 跟随全局（默认进隧道）。 */
    const val MODE_DEFAULT = "default"

    /** 直连：不进隧道。 */
    const val MODE_DIRECT = "direct"

    /** 强制走代理：必须进隧道。 */
    const val MODE_PROXY = "proxy"

    /** 一个已安装应用的展示信息。 */
    data class AppEntry(val label: String, val packageName: String, val mode: String)

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** 设为「直连」的应用包名。 */
    fun directPackages(context: Context): Set<String> =
        prefs(context).getStringSet(KEY_DIRECT, emptySet())?.toSet() ?: emptySet()

    /** 设为「强制走代理」的应用包名。 */
    fun proxyPackages(context: Context): Set<String> =
        prefs(context).getStringSet(KEY_PROXY, emptySet())?.toSet() ?: emptySet()

    /** 某个包当前的模式。 */
    fun modeOf(context: Context, packageName: String): String = when {
        directPackages(context).contains(packageName) -> MODE_DIRECT
        proxyPackages(context).contains(packageName) -> MODE_PROXY
        else -> MODE_DEFAULT
    }

    /** 设置某个包的模式（直连与强制代理互斥）。 */
    fun setMode(context: Context, packageName: String, mode: String) {
        val editor = prefs(context).edit()
        val direct = directPackages(context).toMutableSet()
        val proxy = proxyPackages(context).toMutableSet()
        direct.remove(packageName)
        proxy.remove(packageName)
        when (mode) {
            MODE_DIRECT -> direct.add(packageName)
            MODE_PROXY -> proxy.add(packageName)
        }
        editor.putStringSet(KEY_DIRECT, direct)
        editor.putStringSet(KEY_PROXY, proxy)
        editor.apply()
    }

    /** 清空所有分应用规则。 */
    fun clear(context: Context) {
        prefs(context).edit().clear().apply()
    }

    /**
     * 已安装的第三方应用（系统应用不参与分应用代理）。
     *
     * 按中文习惯排序（Collator），方便找微信 / 支付宝这类。
     */
    fun installedApps(context: Context): List<AppEntry> {
        val manager = context.packageManager
        val ownPackage = context.packageName
        val entries = mutableListOf<AppEntry>()
        val installed = try {
            manager.getInstalledApplications(PackageManager.GET_META_DATA)
        } catch (error: Exception) {
            emptyList<ApplicationInfo>()
        }
        for (info in installed) {
            val packageName = info.packageName
            if (packageName == ownPackage || !info.enabled) continue
            // 系统应用通常不需要单独设置。
            if (info.flags and ApplicationInfo.FLAG_SYSTEM != 0) continue
            val label = try {
                manager.getApplicationLabel(info).toString()
            } catch (error: Exception) {
                packageName
            }
            entries.add(AppEntry(label, packageName, modeOf(context, packageName)))
        }
        val collator = Collator.getInstance(Locale.CHINA)
        entries.sortWith { left, right -> collator.compare(left.label, right.label) }
        return entries
    }
}
