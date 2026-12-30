package com.boomingrouter.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

/** 项目仓库地址（关于页外链与复制）。 */
private const val ABOUT_REPO = "https://github.com/fogyisland/BoomRouter"

/** 作者信息（与桌面端 / Web 面板保持一致）。 */
private const val ABOUT_AUTHOR = "fogyisland (10853913@qq.com)"

/** 日志标签（与 Activity 保持一致）。 */
private const val TAG = "BoomingRouter"

/**
 * 手机端原生界面：状态 / 节点 / 日志 / 设置 / 关于 五个页面。
 *
 * 数据全部来自内置守护进程的控制接口（与 Web 面板同一套端点），
 * 不加载任何网页；后台线程轮询、主线程刷新。
 *
 * @param vpnStarter 请求建立 VPN 隧道（由 Activity 负责系统授权弹窗）。
 */
class PhoneUi(
    private val activity: Activity,
    private val vpnStarter: () -> Unit,
) {

    private val context: Context = activity
    private val handler = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()

    /** 分应用代理列表一次最多渲染多少行（应用太多时避免卡顿）。 */
    private val appListLimit = 50

    private val root = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setBackgroundColor(UiKit.BG)
    }
    private val pageHost = UiKit.column(context)
    private val navBar = UiKit.row(context)
    private val pages = linkedMapOf<String, View>()
    private val navIcons = linkedMapOf<String, TextView>()
    private val navLabels = linkedMapOf<String, TextView>()
    private val heroModeButtons = linkedMapOf<String, TextView>()
    private val emptyHint = UiKit.card(context)

    private val statusNode = UiKit.text(context, "当前节点", 12f, UiKit.MUTED)
    private val statusValue = UiKit.text(context, "-", 19f, UiKit.TEXT, bold = true)
    private val statusHint = UiKit.text(context, "", 12f, UiKit.MUTED)
    private val trafficUp = UiKit.text(context, "-", 15f, UiKit.TEXT, bold = true)
    private val trafficDown = UiKit.text(context, "-", 15f, UiKit.TEXT, bold = true)
    private val trafficConn = UiKit.text(context, "-", 15f, UiKit.TEXT, bold = true)
    private val trafficMeta = UiKit.text(context, "", 12f, UiKit.MUTED)
    private val connectButton = UiKit.button(context, "连接代理", primary = true)

    /** 长耗时操作的提示条（订阅更新 / 测速可能几十秒，Toast 太短）。 */
    private val busyText = UiKit.text(context, "", 12f, UiKit.ACCENT).apply {
        visibility = View.GONE
    }

    private val nodeSearch = input("按名称 / 地址筛选")
    private val nodeList = UiKit.column(context)

    /** 节点排序方式：false = 按名称（自然序），true = 按延迟。 */
    private var sortByLatency = false
    private val nodeSortButton: TextView = UiKit.button(context, "按名称").apply {
        setOnClickListener {
            sortByLatency = !sortByLatency
            text = if (sortByLatency) "按延迟" else "按名称"
            // 排序方式变了：让节点列表整体重建。
            nodeSignature = ""
            refreshOnce()
        }
    }
    private val nodeSummary = UiKit.text(context, "", 12f, UiKit.MUTED)
    /** 分应用代理：搜索框 / 摘要 / 列表容器。 */
    private val appSearch = input("按应用名或包名筛选")
    private val appSummary = UiKit.text(context, "", 12f, UiKit.MUTED)
    private val appList = UiKit.column(context)
    private val subscriptionUrlInput = input("https://example.com/sub")
    private val subscriptionList = UiKit.column(context)

    private val logView = UiKit.text(context, "", 11f, UiKit.MUTED).apply {
        typeface = android.graphics.Typeface.MONOSPACE
        setTextIsSelectable(true)
    }
    private val logCount = UiKit.text(context, "0 条", 12f, UiKit.MUTED)

    private val listenInput = input("127.0.0.1:10808")
    private val apiInput = input("127.0.0.1:9090")
    private val dnsInput = input("国际 DNS，如 8.8.4.4,1.1.1.1")
    private val domesticDnsInput = input("国内 DNS，如 223.5.5.5,114.114.114.114")
    private val subscriptionInput = input("订阅地址（可留空）")
    private val strategyManual = UiKit.button(context, "手动")
    private val strategyAuto = UiKit.button(context, "自动")
    private val modeDirect = UiKit.button(context, "直连")
    private val modeRules = UiKit.button(context, "规则")
    private val modeGlobal = UiKit.button(context, "全局")
    private val modeGeo = UiKit.button(context, "非国内")
    private val dnsAuto = UiKit.button(context, "自动")
    private val dnsOn = UiKit.button(context, "走代理")
    private val dnsOff = UiKit.button(context, "直连")
    private val bypassInput = input("example.com 或 ip:10.0.0.0/8")
    private val bypassList = UiKit.column(context)
    private val rawText = UiKit.text(context, "", 12f, UiKit.TEXT).apply {
        typeface = android.graphics.Typeface.MONOSPACE
    }
    private val rawToggle = UiKit.button(context, "展开编辑")
    private val rawPath = UiKit.text(context, "", 11f, UiKit.MUTED)
    /** 关于页：版本号与微信赞赏收款码。 */
    private val aboutVersion = UiKit.text(context, "-", 14f, UiKit.TEXT)
    private val aboutQr = ImageView(context).apply {
        adjustViewBounds = true
        scaleType = ImageView.ScaleType.FIT_CENTER
        layoutParams = LinearLayout.LayoutParams(
            UiKit.dp(context, 220),
            ViewGroup.LayoutParams.WRAP_CONTENT,
        )
    }

    private var currentPage = "status"
    private var logSeq = 0L
    private val logBuffer = ArrayDeque<String>()
    private var nodeSignature = ""
    private var polling = false
    private var tunnelAttached = false

    /** 构建整屏视图。 */
    fun view(): View {
        buildHeader()
        buildPages()
        buildNav()
        root.addView(
            ScrollView(context).apply {
                isFillViewport = true
                addView(pageHost)
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    0,
                    1f,
                )
            },
        )
        root.addView(navBar)
        showPage("status")
        startPolling()
        return root
    }

    // ---------- 头部 ----------

    private fun buildHeader() {
        val header = UiKit.column(context).apply {
            setPadding(UiKit.dp(context, 16), UiKit.dp(context, 12), UiKit.dp(context, 16), UiKit.dp(context, 8))
        }
        val titleRow = UiKit.row(context)
        // 头部品牌 Logo（与桌面端 / 启动图标同一套设计）。
        val logoSize = UiKit.dp(context, 28)
        val logo = ImageView(context).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.FIT_CENTER
        }
        titleRow.addView(
            logo,
            LinearLayout.LayoutParams(logoSize, logoSize).apply {
                gravity = Gravity.CENTER_VERTICAL
                setMargins(0, 0, UiKit.dp(context, 8), 0)
            },
        )
        titleRow.addView(
            UiKit.text(context, "BOOMRouter", 18f, UiKit.TEXT, bold = true),
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f),
        )
        titleRow.addView(statusNode)
        header.addView(titleRow)

        val card = UiKit.card(context)
        card.addView(statusValue)
        card.addView(statusHint)
        card.addView(UiKit.spaced(context, busyText, top = 6))
        card.addView(UiKit.spaced(context, connectButton, top = 10))
        connectButton.setOnClickListener { toggleTunnel() }
        header.addView(card)

        root.addView(header)
    }

    // ---------- 页面 ----------

    private fun buildPages() {
        pages["status"] = buildStatusPage()
        pages["nodes"] = buildNodesPage()
        pages["logs"] = buildLogsPage()
        pages["settings"] = buildSettingsPage()
        pages["about"] = buildAboutPage()
        for (page in pages.values) {
            pageHost.addView(page)
        }
    }

    private fun buildStatusPage(): View {
        val column = UiKit.column(context).apply {
            setPadding(UiKit.dp(context, 16), 0, UiKit.dp(context, 16), UiKit.dp(context, 24))
        }

        // 代理模式快捷切换（当前节点与连接按钮在顶部卡片里，全页面可见）
        val hero = UiKit.card(context)
        hero.addView(UiKit.text(context, "代理模式", 13f, UiKit.MUTED))
        val modeRow = UiKit.row(context)
        for ((key, label) in listOf(
            "direct" to "直连",
            "rules" to "规则",
            "global" to "全局",
            "geo" to "非国内",
        )) {
            val button = UiKit.button(context, label).apply {
                setOnClickListener { setMode(key) }
            }
            heroModeButtons[key] = button
            modeRow.addView(button, weight(1))
        }
        hero.addView(UiKit.spaced(context, modeRow, top = 8))
        column.addView(hero)

        // 实时流量
        val traffic = UiKit.card(context)
        traffic.addView(UiKit.text(context, "实时流量", 13f, UiKit.MUTED))
        val grid = UiKit.row(context)
        grid.addView(metric(trafficUp, "上传"), weight(1))
        grid.addView(metric(trafficDown, "下载"), weight(1))
        grid.addView(metric(trafficConn, "活跃连接"), weight(1))
        traffic.addView(UiKit.spaced(context, grid, top = 8))
        traffic.addView(UiKit.spaced(context, trafficMeta, top = 8))
        column.addView(traffic)

        // 还没有节点时的引导
        emptyHint.addView(UiKit.text(context, "还没有节点", 14f, UiKit.TEXT, bold = true))
        emptyHint.addView(
            UiKit.spaced(
                context,
                UiKit.text(context, "添加订阅地址或导入节点链接后即可开始代理。", 12f, UiKit.MUTED),
                top = 4,
            ),
        )
        val emptyRow = UiKit.row(context)
        emptyRow.addView(UiKit.button(context, "添加节点") { showPage("nodes") }, weight(1))
        emptyRow.addView(UiKit.button(context, "添加订阅") { showPage("nodes") }, weight(1))
        emptyHint.addView(UiKit.spaced(context, emptyRow, top = 10))
        emptyHint.visibility = View.GONE
        column.addView(emptyHint)

        // 快速操作
        val actions = UiKit.card(context)
        actions.addView(UiKit.text(context, "快速操作", 13f, UiKit.MUTED))
        val buttonRow = UiKit.row(context)
        buttonRow.addView(
            UiKit.button(context, "立即测速") { probeNodes() },
            weight(1),
        )
        buttonRow.addView(
            UiKit.button(context, "更新订阅") { updateSubscription() },
            weight(1),
        )
        actions.addView(UiKit.spaced(context, buttonRow, top = 8))
        val buttonRow2 = UiKit.row(context)
        buttonRow2.addView(
            UiKit.button(context, "重载配置") { action("重载配置…") { DaemonApi.post(context, "/reload") } },
            weight(1),
        )
        buttonRow2.addView(
            UiKit.button(context, "重启内核") { restartDaemon() },
            weight(1),
        )
        actions.addView(UiKit.spaced(context, buttonRow2, top = 8))
        column.addView(actions)
        return column
    }

    private fun buildNodesPage(): View {
        val column = UiKit.column(context).apply {
            setPadding(UiKit.dp(context, 16), 0, UiKit.dp(context, 16), UiKit.dp(context, 24))
        }
        val card = UiKit.card(context)
        val filterRow = UiKit.row(context)
        filterRow.addView(nodeSearch, weight(1))
        filterRow.addView(nodeSortButton)
        filterRow.addView(
            UiKit.button(context, "测速", primary = true) { probeNodes() },
        )
        card.addView(filterRow)
        card.addView(UiKit.spaced(context, nodeSummary, top = 8))
        column.addView(card)

        val listCard = UiKit.card(context)
        listCard.addView(nodeList)
        column.addView(listCard)

        val actions = UiKit.card(context)
        val row = UiKit.row(context)
        row.addView(
            UiKit.button(context, "添加节点") { prompt("粘贴节点链接") { link -> addNode(link) } },
            weight(1),
        )
        row.addView(
            UiKit.button(context, "批量导入") {
                prompt("粘贴节点内容（链接 / base64 / Clash YAML）") { body -> importNodes(body) }
            },
            weight(1),
        )
        actions.addView(row)
        column.addView(actions)

        // 订阅：可添加多个来源，逐个更新或删除。
        val subscription = UiKit.card(context)
        subscription.addView(UiKit.text(context, "订阅", 13f, UiKit.MUTED))
        subscription.addView(UiKit.spaced(context, subscriptionList, top = 8))
        val subscriptionRow = UiKit.row(context)
        subscriptionRow.addView(subscriptionUrlInput, weight(1))
        subscriptionRow.addView(UiKit.button(context, "添加") { addSubscription() })
        subscription.addView(UiKit.spaced(context, subscriptionRow, top = 8))
        subscription.addView(
            UiKit.spaced(context, UiKit.button(context, "更新全部订阅") { updateSubscription() }, top = 8),
        )
        column.addView(subscription)
        return column
    }

    private fun buildLogsPage(): View {
        val column = UiKit.column(context).apply {
            setPadding(UiKit.dp(context, 16), 0, UiKit.dp(context, 16), UiKit.dp(context, 24))
        }
        val card = UiKit.card(context)
        val head = UiKit.row(context)
        head.addView(UiKit.text(context, "运行日志", 13f, UiKit.MUTED), weight(1))
        head.addView(logCount)
        card.addView(head)
        card.addView(UiKit.spaced(context, logView, top = 8))
        column.addView(card)
        return column
    }

    private fun buildSettingsPage(): View {
        val column = UiKit.column(context).apply {
            setPadding(UiKit.dp(context, 16), 0, UiKit.dp(context, 16), UiKit.dp(context, 24))
        }

        val basic = UiKit.card(context)
        basic.addView(UiKit.text(context, "基础配置", 13f, UiKit.MUTED))
        val modeRow = UiKit.row(context)
        modeRow.addView(modeDirect, weight(1))
        modeRow.addView(modeRules, weight(1))
        modeRow.addView(modeGlobal, weight(1))
        modeRow.addView(modeGeo, weight(1))
        modeDirect.setOnClickListener { setMode("direct") }
        modeRules.setOnClickListener { setMode("rules") }
        modeGlobal.setOnClickListener { setMode("global") }
        modeGeo.setOnClickListener { setMode("geo") }
        basic.addView(UiKit.spaced(context, field("代理模式", modeRow), top = 10))
        basic.addView(UiKit.spaced(context, field("本地监听", listenInput), top = 10))
        basic.addView(UiKit.spaced(context, field("控制接口", apiInput), top = 10))
        val strategyRow = UiKit.row(context)
        strategyRow.addView(strategyManual, weight(1))
        strategyRow.addView(strategyAuto, weight(1))
        strategyManual.setOnClickListener { setStrategy("manual") }
        strategyAuto.setOnClickListener { setStrategy("auto") }
        basic.addView(UiKit.spaced(context, field("选路策略", strategyRow), top = 10))
        basic.addView(UiKit.spaced(context, field("国际 DNS（走代理时使用）", dnsInput), top = 10))
        basic.addView(UiKit.spaced(context, field("国内 DNS（直连解析 / 系统 DNS）", domesticDnsInput), top = 10))
        basic.addView(
            UiKit.spaced(
                context,
                UiKit.text(
                    context,
                    "多个用逗号分隔；留空用内置默认（国内 223.5.5.5 等，国际 8.8.4.4 / 1.1.1.1）。境外使用时把国内 DNS 换成当地解析器。",
                    12f,
                    UiKit.MUTED,
                ),
                top = 4,
            ),
        )
        val dnsRow = UiKit.row(context)
        dnsRow.addView(dnsAuto, weight(1))
        dnsRow.addView(dnsOn, weight(1))
        dnsRow.addView(dnsOff, weight(1))
        dnsAuto.setOnClickListener { setDnsProxy("auto") }
        dnsOn.setOnClickListener { setDnsProxy("on") }
        dnsOff.setOnClickListener { setDnsProxy("off") }
        basic.addView(
            UiKit.spaced(
                context,
                field("DNS 查询", dnsRow),
                top = 10,
            ),
        )
        basic.addView(
            UiKit.spaced(
                context,
                UiKit.text(
                    context,
                    "自动 = 除直连模式外都让节点代理解析（国内直连 DNS 会被污染，域名会被解析到错误 IP）。",
                    12f,
                    UiKit.MUTED,
                ),
                top = 4,
            ),
        )
        basic.addView(
            UiKit.spaced(
                context,
                UiKit.button(context, "保存基础配置", primary = true) { saveBasic() },
                top = 12,
            ),
        )
        column.addView(basic)

        val subscription = UiKit.card(context)
        subscription.addView(UiKit.text(context, "主订阅地址", 13f, UiKit.MUTED))
        subscription.addView(
            UiKit.spaced(
                context,
                UiKit.text(context, "节点页的「订阅」可添加多个来源；这里改的是主订阅。", 12f, UiKit.MUTED),
                top = 4,
            ),
        )
        subscription.addView(UiKit.spaced(context, field("订阅地址", subscriptionInput), top = 10))
        subscription.addView(
            UiKit.spaced(
                context,
                UiKit.button(context, "保存订阅") { saveSubscription() },
                top = 12,
            ),
        )
        column.addView(subscription)

        val bypass = UiKit.card(context)
        bypass.addView(UiKit.text(context, "例外规则（命中即直连）", 13f, UiKit.MUTED))
        bypass.addView(UiKit.spaced(context, bypassList, top = 8))
        val bypassRow = UiKit.row(context)
        bypassRow.addView(bypassInput, weight(1))
        bypassRow.addView(UiKit.button(context, "添加") { addBypass() })
        bypass.addView(UiKit.spaced(context, bypassRow, top = 8))
        column.addView(bypass)

        // 分应用代理：银行 / 政务类 App 可单独直连（或反过来只让某些 App 走代理）。
        val apps = UiKit.card(context)
        apps.addView(UiKit.text(context, "分应用代理", 13f, UiKit.MUTED))
        apps.addView(
            UiKit.spaced(
                context,
                UiKit.text(
                    context,
                    "默认所有应用都进隧道。设为「直连」的应用不进隧道（银行 / 政务类会检测代理特征）；" +
                        "只要有应用设为「走代理」，就切成「只有这些应用进隧道」。",
                    12f,
                    UiKit.MUTED,
                ),
                top = 4,
            ),
        )
        apps.addView(UiKit.spaced(context, appSearch, top = 8))
        apps.addView(UiKit.spaced(context, appSummary, top = 6))
        apps.addView(UiKit.spaced(context, appList, top = 6))
        appSearch.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(text: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(text: CharSequence?, start: Int, before: Int, count: Int) {
                loadAppRules()
            }
            override fun afterTextChanged(editable: android.text.Editable?) = Unit
        })
        column.addView(apps)

        val raw = UiKit.card(context)
        raw.addView(UiKit.text(context, "原始配置", 13f, UiKit.MUTED))
        raw.addView(UiKit.spaced(context, rawPath, top = 4))
        raw.addView(UiKit.spaced(context, rawToggle, top = 8))
        rawToggle.setOnClickListener { toggleRaw() }
        raw.addView(UiKit.spaced(context, rawText, top = 8))
        raw.addView(
            UiKit.spaced(
                context,
                UiKit.button(context, "保存并重载", primary = true) { saveRaw() },
                top = 12,
            ),
        )
        column.addView(raw)
        return column
    }

    /** 载入并渲染分应用代理列表。 */
    private fun loadAppRules() {
        val filter = appSearch.text.toString().trim()
        val all = try {
            AppRules.installedApps(context)
        } catch (error: Exception) {
            emptyList()
        }
        val matched = if (filter.isEmpty()) {
            all
        } else {
            all.filter {
                it.label.contains(filter, ignoreCase = true) ||
                    it.packageName.contains(filter, ignoreCase = true)
            }
        }
        val directCount = all.count { it.mode == AppRules.MODE_DIRECT }
        val proxyCount = all.count { it.mode == AppRules.MODE_PROXY }
        appSummary.text = "共 ${all.size} 个应用 · 直连 ${directCount} · 强制走代理 ${proxyCount}" +
            if (matched.size > appListLimit) " · 显示前 ${appListLimit} 个" else ""

        appList.removeAllViews()
        for (entry in matched.take(appListLimit)) {
            appList.addView(appRuleRow(entry))
        }
        if (matched.isEmpty()) {
            appList.addView(
                UiKit.text(
                    context,
                    if (all.isEmpty()) "没有可设置的应用。" else "没有匹配的应用。",
                    12f,
                    UiKit.MUTED,
                ),
            )
        }
    }

    /** 一行分应用规则：应用名 + 默认 / 直连 / 走代理 三档。 */
    private fun appRuleRow(entry: AppRules.AppEntry): View {
        val row = UiKit.row(context).apply {
            setPadding(0, UiKit.dp(context, 4), 0, UiKit.dp(context, 4))
        }
        val name = UiKit.text(context, entry.label, 14f, UiKit.TEXT)
        name.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        row.addView(name)
        val options = UiKit.row(context)
        val buttons = mutableMapOf<String, android.widget.TextView>()
        for (pair in listOf(
            AppRules.MODE_DEFAULT to "默认",
            AppRules.MODE_DIRECT to "直连",
            AppRules.MODE_PROXY to "代理",
        )) {
            val mode = pair.first
            val button = UiKit.button(context, pair.second)
            buttons[mode] = button
            button.setOnClickListener {
                AppRules.setMode(context, entry.packageName, mode)
                loadAppRules()
            }
            options.addView(button)
        }
        row.addView(options)
        // 高亮当前模式。
        for (pair in buttons) {
            pair.value.setTextColor(if (pair.key == entry.mode) UiKit.ACCENT else UiKit.TEXT)
        }
        return row
    }

    private fun buildAboutPage(): View {
        val column = UiKit.column(context).apply {
            setPadding(UiKit.dp(context, 16), 0, UiKit.dp(context, 16), UiKit.dp(context, 24))
        }

        val info = UiKit.card(context)
        info.addView(UiKit.text(context, "关于 BOOMRouter", 13f, UiKit.MUTED))
        info.addView(
            UiKit.spaced(
                context,
                UiKit.text(
                    context,
                    "轻量级全自研 Rust 代理客户端（Windows 桌面 / Linux 路由器 / Android）。",
                    12f,
                    UiKit.MUTED,
                ),
                top = 4,
            ),
        )
        info.addView(
            UiKit.spaced(
                context,
                field("项目名称", UiKit.text(context, "BOOMRouter", 14f, UiKit.TEXT, bold = true)),
                top = 10,
            ),
        )
        info.addView(UiKit.spaced(context, field("当前版本", aboutVersion), top = 10))
        info.addView(
            UiKit.spaced(
                context,
                field("作者", UiKit.text(context, ABOUT_AUTHOR, 14f, UiKit.TEXT)),
                top = 10,
            ),
        )
        info.addView(
            UiKit.spaced(
                context,
                field("项目仓库", UiKit.text(context, ABOUT_REPO, 13f, UiKit.ACCENT)),
                top = 10,
            ),
        )
        info.addView(
            UiKit.spaced(
                context,
                UiKit.button(context, "打开 GitHub 仓库", primary = true) { openExternal(ABOUT_REPO) },
                top = 10,
            ),
        )
        column.addView(info)

        val donate = UiKit.card(context)
        donate.addView(UiKit.text(context, "支持与赞赏", 13f, UiKit.MUTED))
        donate.addView(
            UiKit.spaced(
                context,
                UiKit.text(
                    context,
                    "如果 BOOMRouter 对你有帮助，欢迎到 GitHub 点亮 Star，或通过微信小额赞赏支持作者持续维护。金额随意，心意最重要。",
                    12f,
                    UiKit.MUTED,
                ),
                top = 4,
            ),
        )
        donate.addView(
            UiKit.spaced(
                context,
                UiKit.button(context, "★ 去 GitHub Star 项目") { openExternal(ABOUT_REPO) },
                top = 10,
            ),
        )
        donate.addView(UiKit.spaced(context, aboutQr, top = 12))
        donate.addView(
            UiKit.spaced(
                context,
                UiKit.text(context, "微信赞赏 · 小额收款（微信扫一扫上方收款码）", 12f, UiKit.MUTED),
                top = 8,
            ),
        )
        column.addView(donate)
        loadDonateQr()
        return column
    }

    /** 后台加载微信赞赏码：从内置守护进程的 `/ui/wechat-pay.png` 拉取，失败只记日志不阻塞界面。 */
    private fun loadDonateQr() {
        worker.execute {
            val bitmap = try {
                val connection = URL(DaemonApi.baseUrl(context) + "/ui/wechat-pay.png")
                    .openConnection() as HttpURLConnection
                connection.connectTimeout = 4000
                connection.readTimeout = 8000
                try {
                    if (connection.responseCode == HttpURLConnection.HTTP_OK) {
                        connection.inputStream.use { BitmapFactory.decodeStream(it) }
                    } else {
                        Log.w(TAG, "donate qr http ${connection.responseCode}")
                        null
                    }
                } finally {
                    connection.disconnect()
                }
            } catch (error: Exception) {
                Log.w(TAG, "failed to load donate qr", error)
                null
            }
            if (bitmap != null) {
                handler.post { aboutQr.setImageBitmap(bitmap) }
            }
        }
    }

    /** 用系统浏览器打开外部链接；没有可用浏览器时提示用户。 */
    private fun openExternal(url: String) {
        try {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (error: Exception) {
            Log.w(TAG, "failed to open external url: $url", error)
            Toast.makeText(context, "无法打开链接：$url", Toast.LENGTH_SHORT).show()
        }
    }

    private fun buildNav() {
        // 底栏：顶部分隔线 + 略亮的底色，选中项用图标底色块标出（文字不用整条高亮）。
        // 注意分隔线必须放在**竖向**容器里：横向 LinearLayout 里 MATCH_PARENT 宽会把整行占满。
        navBar.setBackgroundColor(UiKit.PANEL)
        navBar.elevation = UiKit.dp(context, 12).toFloat()
        navBar.orientation = LinearLayout.VERTICAL
        navBar.addView(
            View(context).apply {
                setBackgroundColor(UiKit.BORDER)
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    UiKit.dp(context, 1),
                )
            },
        )
        val itemsRow = UiKit.row(context).apply {
            setPadding(0, UiKit.dp(context, 6), 0, UiKit.dp(context, 6))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }
        for ((key, icon, label) in listOf(
            Triple("status", "◈", "状态"),
            Triple("nodes", "≣", "节点"),
            Triple("logs", "≡", "日志"),
            Triple("settings", "⚙", "设置"),
            Triple("about", "ℹ", "关于"),
        )) {
            itemsRow.addView(navItem(key, icon, label), weight(1))
        }
        navBar.addView(itemsRow)
    }

    /** 底栏单项：图标 + 文字，选中时图标带底色块。 */
    private fun navItem(key: String, icon: String, label: String): View {
        val item = UiKit.column(context).apply {
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            minimumHeight = UiKit.dp(context, 48)
            setOnClickListener { showPage(key) }
        }
        val iconView = UiKit.text(context, icon, 17f, UiKit.MUTED).apply {
            gravity = Gravity.CENTER
            minWidth = UiKit.dp(context, 40)
            setPadding(UiKit.dp(context, 6), UiKit.dp(context, 4), UiKit.dp(context, 6), UiKit.dp(context, 4))
        }
        val labelView = UiKit.text(context, label, 11f, UiKit.MUTED).apply {
            gravity = Gravity.CENTER
            setPadding(0, UiKit.dp(context, 2), 0, 0)
        }
        item.addView(iconView)
        item.addView(labelView)
        navIcons[key] = iconView
        navLabels[key] = labelView
        return item
    }

    private fun showPage(key: String) {
        currentPage = key
        for ((name, page) in pages) {
            page.visibility = if (name == key) View.VISIBLE else View.GONE
        }
        for ((name, icon) in navIcons) {
            val active = name == key
            icon.setTextColor(if (active) UiKit.ACCENT else UiKit.MUTED)
            icon.background = if (active) UiKit.rounded(0x334C8DFF.toInt(), null, 10) else null
            navLabels[name]?.setTextColor(if (active) UiKit.ACCENT else UiKit.MUTED)
        }
        if (key == "settings") {
            loadAppRules()
        }
        refreshOnce()
    }

    // ---------- 轮询 ----------

    private fun startPolling() {
        if (polling) {
            return
        }
        polling = true
        Thread {
            while (polling) {
                val snapshot = fetch()
                handler.post {
                    if (polling && snapshot != null) {
                        apply(snapshot)
                    }
                }
                try {
                    Thread.sleep(2500)
                } catch (interrupted: InterruptedException) {
                    return@Thread
                }
            }
        }.apply {
            isDaemon = true
            start()
        }
    }

    /** 停止轮询（界面销毁时调用）。 */
    fun stop() {
        polling = false
        worker.shutdownNow()
        handler.removeCallbacksAndMessages(null)
    }

    private data class Snapshot(
        val status: JSONObject?,
        val stats: JSONObject?,
        val nodes: JSONArray?,
        val logs: JSONArray?,
        val config: JSONObject?,
        val subscriptions: JSONObject?,
        val error: String?,
    )

    private fun fetch(): Snapshot? {
        return try {
            val status = DaemonApi.get(context, "/status")
            val stats = DaemonApi.get(context, "/stats")
            val nodes = if (currentPage == "nodes") DaemonApi.nodes(context) else null
            val logs = if (currentPage == "logs") DaemonApi.logs(context, logSeq, 200) else null
            val config = if (currentPage == "settings") DaemonApi.get(context, "/config") else null
            val subscriptions = if (currentPage == "nodes") {
                DaemonApi.get(context, "/subscriptions")
            } else {
                null
            }
            Snapshot(status, stats, nodes, logs, config, subscriptions, null)
        } catch (error: Exception) {
            Snapshot(null, null, null, null, null, null, error.message ?: "无法连接控制接口")
        }
    }

    private fun refreshOnce() {
        worker.execute {
            val snapshot = fetch()
            handler.post {
                if (snapshot != null) {
                    apply(snapshot)
                }
            }
        }
    }

    private fun apply(snapshot: Snapshot) {
        val running = BoomingVpnService.isRunning
        connectButton.text = if (running) "断开代理" else "连接代理"
        connectButton.background = if (running) {
            UiKit.rounded(0x33F85149.toInt(), UiKit.BAD, 12)
        } else {
            UiKit.rounded(UiKit.ACCENT, UiKit.ACCENT, 12)
        }
        connectButton.setTextColor(if (running) UiKit.BAD else 0xFFFFFFFF.toInt())
        if (snapshot.error != null) {
            statusHint.text = snapshot.error
            statusValue.text = "内核未就绪"
            connectButton.text = if (tunnelAttached) "断开代理" else "连接代理"
            return
        }
        snapshot.status?.let { status ->
            val selected = status.optString("effective").takeIf { it.isNotEmpty() && it != "null" }
            statusValue.text = selected ?: "未选择"
            val strategy = if (status.optString("strategy") == "auto") "自动选路" else "手动选路"
            statusHint.text = "${modeLabel(status.optString("mode"))} · $strategy · " +
                "监听 ${status.optString("listen")} · 节点 ${status.optInt("nodes")} / 规则 ${status.optInt("rules")}"
            statusNode.text = "v" + status.optString("version")
            aboutVersion.text = "v" + status.optString("version")
            trafficMeta.text = "累计 上 ${UiKit.fmtBytes(snapshot.stats?.optLong("up") ?: 0)}" +
                " · 下 ${UiKit.fmtBytes(snapshot.stats?.optLong("down") ?: 0)}" +
                " · 配置代次 ${status.optInt("generation")}"
            // 一个节点都没有时，给出「去添加」的引导。
            emptyHint.visibility = if (status.optInt("nodes") == 0) View.VISIBLE else View.GONE
            val mode = status.optString("mode").ifEmpty { "rules" }
            for ((key, button) in heroModeButtons) {
                val active = key == mode
                button.setTextColor(if (active) UiKit.ACCENT else UiKit.TEXT)
                button.background = if (active) {
                    UiKit.rounded(0x334C8DFF.toInt(), UiKit.ACCENT, 10)
                } else {
                    UiKit.rounded(UiKit.PANEL_2, UiKit.BORDER, 10)
                }
            }
        }
        snapshot.stats?.let { stats ->
            trafficUp.text = UiKit.fmtBytes(stats.optLong("up_rate")) + "/s"
            trafficDown.text = UiKit.fmtBytes(stats.optLong("down_rate")) + "/s"
            trafficConn.text = stats.optInt("conns_active").toString()
        }
        snapshot.nodes?.let { renderNodes(it) }
        snapshot.subscriptions?.let { renderSubscriptions(it) }
        snapshot.logs?.let { renderLogs(it) }
        snapshot.config?.let { renderConfig(it) }
    }

    // ---------- 节点页 ----------

    private fun renderNodes(nodes: JSONArray) {
        val filter = nodeSearch.text.toString().trim()
        val rows = mutableListOf<String>()
        val items = mutableListOf<JSONObject>()
        var total = 0
        for (index in 0 until nodes.length()) {
            val node = nodes.optJSONObject(index) ?: continue
            val name = node.optString("name")
            total++
            val signature = buildString {
                append(name).append('|').append(node.optString("server"))
                append('|').append(node.optInt("port")).append('|').append(node.optDouble("latency_ms", -1.0))
                append('|').append(node.optBoolean("effective"))
            }
            rows.add(signature)
            items.add(node)
        }
        // 排序：按名称（自然序，数字按数值比：B02 < B10）或按延迟（没测速的排最后）。
        if (sortByLatency) {
            items.sortWith { left, right ->
                val byLatency = latencyKey(left).compareTo(latencyKey(right))
                if (byLatency != 0) {
                    byLatency
                } else {
                    compareNatural(left.optString("name"), right.optString("name"))
                }
            }
        } else {
            items.sortWith { left, right ->
                compareNatural(left.optString("name"), right.optString("name"))
            }
        }
        val container = UiKit.column(context)
        for (node in items) {
            val name = node.optString("name")
            if (filter.isNotEmpty() &&
                !name.contains(filter, ignoreCase = true) &&
                !node.optString("server").contains(filter, ignoreCase = true)
            ) {
                continue
            }
            container.addView(nodeRow(node))
        }
        nodeSummary.text = "共 $total 个节点" + if (filter.isEmpty()) "" else " · 命中 ${container.childCount} 个"
        val signature = (if (sortByLatency) "lat" else "name") + "|" + rows.joinToString(";")
        if (signature != nodeSignature) {
            nodeSignature = signature
            nodeList.removeAllViews()
            if (total == 0) {
                nodeList.addView(
                    UiKit.text(
                        context,
                        if (filter.isEmpty()) "还没有节点，添加订阅或导入节点链接即可。" else "没有匹配的节点。",
                        12f,
                        UiKit.MUTED,
                    ),
                )
            } else {
                nodeList.addView(container)
            }
        }
    }

    /** 延迟排序键：没测速（-1）的排最后。 */
    private fun latencyKey(node: JSONObject): Double {
        val latency = node.optDouble("latency_ms", -1.0)
        return if (latency < 0) Double.MAX_VALUE else latency
    }

    /** 自然序比较：数字段按数值比较，其余按字符比较（B02 排在 B10 前面）。 */
    private fun compareNatural(left: String, right: String): Int {
        var indexLeft = 0
        var indexRight = 0
        while (indexLeft < left.length && indexRight < right.length) {
            val charLeft = left[indexLeft]
            val charRight = right[indexRight]
            if (charLeft.isDigit() && charRight.isDigit()) {
                var endLeft = indexLeft
                while (endLeft < left.length && left[endLeft].isDigit()) {
                    endLeft++
                }
                var endRight = indexRight
                while (endRight < right.length && right[endRight].isDigit()) {
                    endRight++
                }
                val numberLeft = left.substring(indexLeft, endLeft).trimStart('0').ifEmpty { "0" }
                val numberRight = right.substring(indexRight, endRight).trimStart('0').ifEmpty { "0" }
                if (numberLeft.length != numberRight.length) {
                    return numberLeft.length - numberRight.length
                }
                val compared = numberLeft.compareTo(numberRight)
                if (compared != 0) {
                    return compared
                }
                indexLeft = endLeft
                indexRight = endRight
                continue
            }
            if (charLeft != charRight) {
                return charLeft.compareTo(charRight)
            }
            indexLeft++
            indexRight++
        }
        return (left.length - indexLeft) - (right.length - indexRight)
    }

    private fun nodeRow(node: JSONObject): View {
        val card = UiKit.card(context).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = UiKit.dp(context, 6) }
        }
        val head = UiKit.row(context)
        val name = UiKit.text(context, node.optString("name"), 15f, UiKit.TEXT, bold = true)
        head.addView(name, weight(1))
        val latency = node.optDouble("latency_ms", -1.0)
        val ok = node.optBoolean("ok")
        val chip = when {
            node.optBoolean("effective") -> UiKit.chip(context, "使用中", UiKit.OK)
            latency >= 0 -> UiKit.chip(context, String.format("%.0f ms", latency), UiKit.MUTED)
            !ok -> UiKit.chip(context, "不可用", UiKit.BAD)
            else -> UiKit.chip(context, "未测速", UiKit.MUTED)
        }
        head.addView(chip)
        card.addView(head)
        card.addView(
            UiKit.spaced(
                context,
                UiKit.text(
                    context,
                    "${node.optString("server")}:${node.optInt("port")} · " +
                        "${node.optString("protocol")}/${node.optString("transport")}",
                    12f,
                    UiKit.MUTED,
                ),
                top = 4,
            ),
        )
        val error = node.optString("last_error")
        if (error.isNotEmpty() && error != "null") {
            card.addView(UiKit.spaced(context, UiKit.text(context, error, 12f, UiKit.BAD), top = 4))
        }
        val actions = UiKit.row(context)
        actions.gravity = Gravity.END
        actions.addView(
            UiKit.button(context, "选用", primary = node.optBoolean("effective")) {
                action("切换节点…") { DaemonApi.post(context, "/select?name=" + encode(node.optString("name"))) }
            },
        )
        card.addView(UiKit.spaced(context, actions, top = 8))
        return card
    }

    // ---------- 订阅 ----------

    /** 渲染订阅来源列表（URL + 节点数 + 删除）。 */
    private fun renderSubscriptions(data: JSONObject) {
        subscriptionList.removeAllViews()
        val items = data.optJSONArray("subscriptions") ?: JSONArray()
        if (items.length() == 0) {
            subscriptionList.addView(UiKit.text(context, "暂无订阅，可在下面粘贴订阅地址", 12f, UiKit.MUTED))
            return
        }
        for (index in 0 until items.length()) {
            val item = items.optJSONObject(index) ?: continue
            val url = item.optString("url")
            val nodes = item.optInt("nodes")
            val row = UiKit.row(context)
            row.addView(
                UiKit.text(context, "$url（$nodes 个节点）", 12f, UiKit.TEXT),
                weight(1),
            )
            row.addView(UiKit.button(context, "删除", danger = true) { removeSubscription(url) })
            subscriptionList.addView(row)
        }
    }

    /** 添加订阅来源。 */
    private fun addSubscription() {
        val url = subscriptionUrlInput.text.toString().trim()
        if (url.isEmpty()) {
            toast("请输入订阅地址")
            return
        }
        actionWithResult("添加订阅…") {
            val result = DaemonApi.post(context, "/subscriptions/add?url=" + encode(url))
            val count = result.optJSONArray("subscriptions")?.length() ?: 0
            "已添加订阅（当前 $count 个来源）"
        }
        subscriptionUrlInput.setText("")
    }

    /** 删除订阅来源。 */
    private fun removeSubscription(url: String) {
        actionWithResult("删除订阅…") {
            DaemonApi.post(context, "/subscriptions/remove?url=" + encode(url))
            "已删除订阅"
        }
    }

    // ---------- 日志页 ----------
    private fun renderLogs(records: JSONArray) {
        for (index in 0 until records.length()) {
            val record = records.optJSONObject(index) ?: continue
            logSeq = maxOf(logSeq, record.optLong("seq"))
            // 时间用本地时区：优先接口给的本地时间串，没有就用纪元毫秒按设备时区格式化。
            val stamp = record.optString("time_local").ifEmpty {
                record.optString("time")
            }.ifEmpty { formatLocalMillis(record.optLong("time_ms")) }
            val line = "$stamp ${record.optString("level")} " +
                "${record.optString("target")} ${record.optString("message")}"
            logBuffer.addLast(line)
        }
        while (logBuffer.size > 300) {
            logBuffer.removeFirst()
        }
        logCount.text = "${logBuffer.size} 条 · seq $logSeq"
        logView.text = logBuffer.joinToString("\n")
    }

    /** 按设备时区格式化纪元毫秒（`yyyy-MM-dd HH:mm:ss.SSS`）。 */
    private fun formatLocalMillis(timeMs: Long): String {
        if (timeMs <= 0) return ""
        return try {
            val format = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", java.util.Locale.US)
            format.format(java.util.Date(timeMs))
        } catch (error: Exception) {
            ""
        }
    }

    // ---------- 设置页 ----------

    private fun renderConfig(config: JSONObject) {
        if (listenInput.text.isNullOrBlank() || !listenInput.hasFocus()) {
            listenInput.setText(config.optString("listen"))
        }
        if (!apiInput.hasFocus()) {
            apiInput.setText(config.optString("api"))
        }
        if (!dnsInput.hasFocus()) {
            val servers = config.optJSONArray("dns_servers") ?: JSONArray()
            val text = (0 until servers.length()).joinToString(",") { servers.optString(it) }
            dnsInput.setText(text)
        }
        if (!domesticDnsInput.hasFocus()) {
            val servers = config.optJSONArray("dns_domestic") ?: JSONArray()
            val text = (0 until servers.length()).joinToString(",") { servers.optString(it) }
            domesticDnsInput.setText(text)
        }
        if (!subscriptionInput.hasFocus()) {
            subscriptionInput.setText(config.optString("subscription"))
        }
        val strategy = config.optString("strategy")
        strategyManual.setTextColor(if (strategy == "manual") UiKit.ACCENT else UiKit.TEXT)
        strategyAuto.setTextColor(if (strategy == "auto") UiKit.ACCENT else UiKit.TEXT)
        val mode = config.optString("mode").ifEmpty { "rules" }
        modeDirect.setTextColor(if (mode == "direct") UiKit.ACCENT else UiKit.TEXT)
        modeRules.setTextColor(if (mode == "rules") UiKit.ACCENT else UiKit.TEXT)
        modeGlobal.setTextColor(if (mode == "global") UiKit.ACCENT else UiKit.TEXT)
        modeGeo.setTextColor(if (mode == "geo") UiKit.ACCENT else UiKit.TEXT)
        val dnsProxy = config.optString("dns_proxy").ifEmpty { "auto" }
        dnsAuto.setTextColor(if (dnsProxy == "auto") UiKit.ACCENT else UiKit.TEXT)
        dnsOn.setTextColor(if (dnsProxy == "on") UiKit.ACCENT else UiKit.TEXT)
        dnsOff.setTextColor(if (dnsProxy == "off") UiKit.ACCENT else UiKit.TEXT)
        renderBypass(config.optJSONArray("bypass") ?: JSONArray())
        if (rawText.text.isNullOrBlank()) {
            rawPath.text = config.optString("config_path")
        }
    }

    private fun renderBypass(entries: JSONArray) {
        bypassList.removeAllViews()
        if (entries.length() == 0) {
            bypassList.addView(UiKit.text(context, "暂无例外条目", 12f, UiKit.MUTED))
            return
        }
        for (index in 0 until entries.length()) {
            val entry = entries.optString(index)
            val row = UiKit.row(context)
            row.addView(UiKit.text(context, entry, 13f, UiKit.TEXT), weight(1))
            row.addView(
                UiKit.button(context, "删除", danger = true) { removeBypass(entry) },
            )
            bypassList.addView(row)
        }
    }

    // ---------- 操作 ----------

    private fun toggleTunnel() {
        if (BoomingVpnService.isRunning) {
            context.startService(
                android.content.Intent(context, BoomingVpnService::class.java).apply {
                    action = BoomingVpnService.ACTION_STOP
                },
            )
            return
        }
        // 建立隧道需要系统授权，由 Activity 统一处理（弹窗 + 启动服务）。
        vpnStarter()
    }

    /** 重启内核（配置与节点全部保留，隧道需要重新连接）。 */
    private fun restartDaemon() {
        action("重启内核…") {
            val code = BoomingCore.nativeStart(ConfigStore.configFile(context).absolutePath)
            if (code != 0) {
                throw IllegalStateException(
                    BoomingCore.nativeLastError().ifEmpty { "内核启动失败（code=$code）" },
                )
            }
        }
    }

    private fun setStrategy(value: String) {
        action("切换策略…") { DaemonApi.post(context, "/strategy?value=$value") }
    }

    /** 切换代理模式（直连 / 规则分流 / 全局代理 / 非国内）。 */
    private fun setMode(value: String) {        val labels = mapOf(
            "direct" to "直连",
            "rules" to "规则分流",
            "global" to "全局代理",
            "geo" to "非国内",
        )
        actionWithResult("切换代理模式…") {
            val result = DaemonApi.post(context, "/config/set?key=mode&value=$value")
            "代理模式：" + (labels[result.optString("mode")] ?: value)
        }
    }

    /** 切换 DNS 查询方式（auto / on / off）。 */
    private fun setDnsProxy(value: String) {
        val labels = mapOf("auto" to "自动", "on" to "走代理", "off" to "直连")
        actionWithResult("切换 DNS 查询方式…") {
            val result = DaemonApi.post(context, "/config/set?key=dns_proxy&value=$value")
            "DNS 查询：" + (labels[result.optString("dns_proxy")] ?: value)
        }
    }

    private fun saveBasic() {        val listen = listenInput.text.toString().trim()
        val api = apiInput.text.toString().trim()
        val dns = dnsInput.text.toString().trim()
        val domesticDns = domesticDnsInput.text.toString().trim()
        action("保存中…") {
            if (listen.isNotEmpty()) {
                DaemonApi.post(context, "/listen/set?address=" + encode(listen))
            }
            if (api.isNotEmpty()) {
                DaemonApi.post(context, "/config/set?key=api&value=" + encode(api))
            }
            // 空值也要发：清空配置后回退内置默认。
            DaemonApi.post(context, "/config/set?key=dns&value=" + encode(dns))
            DaemonApi.post(context, "/config/set?key=dns_domestic&value=" + encode(domesticDns))
        }
    }

    private fun saveSubscription() {
        val value = subscriptionInput.text.toString().trim()
        action("保存中…") {
            DaemonApi.post(context, "/config/set?key=subscription&value=" + encode(value))
        }
    }

    private fun addBypass() {
        val entry = bypassInput.text.toString().trim()
        if (entry.isEmpty()) {
            toast("请输入例外条目")
            return
        }
        action("添加中…") {
            val current = DaemonApi.get(context, "/proxy-bypass").optJSONArray("bypass") ?: JSONArray()
            val items = (0 until current.length()).map { current.optString(it) }.toMutableList()
            if (!items.contains(entry)) {
                items.add(entry)
            }
            DaemonApi.post(context, "/proxy-bypass/set?items=" + encode(items.joinToString(",")))
        }
        bypassInput.setText("")
    }

    private fun removeBypass(entry: String) {
        action("删除中…") {
            val current = DaemonApi.get(context, "/proxy-bypass").optJSONArray("bypass") ?: JSONArray()
            val items = (0 until current.length())
                .map { current.optString(it) }
                .filter { it != entry }
            DaemonApi.post(context, "/proxy-bypass/set?items=" + encode(items.joinToString(",")))
        }
    }

    private fun toggleRaw() {
        if (rawText.text.isNullOrBlank()) {
            action("读取配置…") {
                val data = DaemonApi.get(context, "/config/raw")
                rawPath.text = data.optString("path")
                rawText.text = data.optString("text")
            }
            rawToggle.text = "收起编辑"
        } else {
            rawText.text = ""
            rawToggle.text = "展开编辑"
        }
    }

    private fun saveRaw() {
        val text = rawText.text.toString()
        if (text.isBlank()) {
            toast("请先展开编辑")
            return
        }
        action("保存中…") {
            DaemonApi.post(context, "/config/raw", text)
        }
    }

    private fun addNode(link: String) {
        action("添加中…") {
            DaemonApi.post(context, "/nodes/add?uri=" + encode(link))
        }
    }

    private fun importNodes(body: String) {
        action("导入中…") {
            DaemonApi.post(context, "/nodes/import", body)
        }
    }

    /** 后台执行一次控制接口调用，结束后回到主线程提示结果。 */
    private fun action(progress: String, block: () -> Unit) {
        toast(progress)
        showBusy(progress)
        worker.execute {
            val message = try {
                block()
                "完成"
            } catch (error: Exception) {
                error.message ?: "操作失败"
            }
            handler.post {
                showBusy(null)
                toast(message)
                refreshOnce()
            }
        }
    }

    /** 同上，但由回调返回给用户看的提示文案。 */
    private fun actionWithResult(progress: String, block: () -> String) {
        toast(progress)
        showBusy(progress)
        worker.execute {
            val message = try {
                block()
            } catch (error: Exception) {
                error.message ?: "操作失败"
            }
            handler.post {
                showBusy(null)
                toast(message)
                refreshOnce()
            }
        }
    }

    /** 显示 / 隐藏长耗时操作提示条。 */
    private fun showBusy(message: String?) {
        if (message == null) {
            busyText.visibility = View.GONE
            busyText.text = ""
        } else {
            busyText.visibility = View.VISIBLE
            busyText.text = message
        }
    }

    /** 立即测速（要访问每个节点，可能耗时几十秒）。 */
    private fun probeNodes() {
        actionWithResult("测速中，可能需要几十秒…") {
            val result = DaemonApi.post(context, "/probe", null, DaemonApi.LONG_TIMEOUT_MS)
            "测速完成：${result.optInt("probed")} 个节点"
        }
    }

    /** 更新订阅（要访问订阅服务器，可能耗时几十秒）。 */
    private fun updateSubscription() {
        actionWithResult("更新订阅中，可能需要几十秒…") {
            val result = DaemonApi.post(context, "/subscription/update", null, DaemonApi.LONG_TIMEOUT_MS)
            "订阅已更新：${result.optInt("nodes")} 个节点"
        }
    }

    /** 弹一个输入框（手机端没有多行编辑控件时用系统对话框代替）。 */
    private fun prompt(title: String, onConfirm: (String) -> Unit) {
        val editor = android.widget.EditText(context).apply {
            setTextColor(UiKit.TEXT)
            setHintTextColor(UiKit.MUTED)
            minLines = 3
            maxLines = 8
            setPadding(UiKit.dp(context, 12), UiKit.dp(context, 10), UiKit.dp(context, 12), UiKit.dp(context, 10))
        }
        android.app.AlertDialog.Builder(context)
            .setTitle(title)
            .setView(editor)
            .setNegativeButton("取消", null)
            .setPositiveButton("确定") { _, _ ->
                onConfirm(editor.text.toString().trim())
            }
            .show()
    }

    private fun toast(message: String) {
        Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
    }

    /** 代理模式的中文名。 */
    private fun modeLabel(mode: String): String = when (mode) {
        "direct" -> "直连"
        "global" -> "全局代理"
        "geo" -> "非国内"
        else -> "规则分流"
    }

    // ---------- 小组件 ----------

    private fun metric(value: TextView, label: String): View = UiKit.column(context).apply {
        addView(value)
        addView(UiKit.text(context, label, 12f, UiKit.MUTED))
    }

    private fun field(label: String, editor: View): View = UiKit.column(context).apply {
        addView(UiKit.text(context, label, 12f, UiKit.MUTED))
        addView(UiKit.spaced(context, editor, top = 4))
    }

    private fun input(hintText: String): EditText = EditText(context).apply {
        hint = hintText
        setHintTextColor(UiKit.MUTED)
        setTextColor(UiKit.TEXT)
        textSize = 14f
        background = UiKit.rounded(UiKit.PANEL_2, UiKit.BORDER, 8)
        setPadding(UiKit.dp(context, 12), UiKit.dp(context, 8), UiKit.dp(context, 12), UiKit.dp(context, 8))
        minHeight = UiKit.dp(context, 44)
        inputType = InputType.TYPE_CLASS_TEXT
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        )
    }

    private fun weight(value: Int): LinearLayout.LayoutParams = LinearLayout.LayoutParams(
        0,
        LinearLayout.LayoutParams.WRAP_CONTENT,
        value.toFloat(),
    )

    private fun encode(value: String): String =
        java.net.URLEncoder.encode(value, "UTF-8")

    /** 隧道状态（供 Activity 同步按钮文案）。 */
    fun setTunnelState(attached: Boolean) {
        tunnelAttached = attached
        connectButton.text = if (attached) "断开代理" else "连接代理"
    }

    /** 当前是否停在日志页（供 Activity 判断是否需要立刻刷新）。 */
    fun currentPageName(): String = currentPage

    /** 直接打开某个页面（非法名字忽略；供 intent extra / 快捷方式使用）。 */
    fun openPage(name: String) {
        if (pages.containsKey(name)) {
            showPage(name)
        }
    }
}
