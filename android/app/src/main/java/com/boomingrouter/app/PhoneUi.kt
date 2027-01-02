package com.boomingrouter.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.animation.DecelerateInterpolator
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
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/** 项目仓库地址（关于页外链与复制）。 */
private const val ABOUT_REPO = "https://github.com/fogyisland/BoomRouter"

/** 作者信息（与桌面端 / Web 面板保持一致）。 */
private const val ABOUT_AUTHOR = "fogyisland (10853913@qq.com)"

/** 日志标签（与 Activity 保持一致）。 */
private const val TAG = "BoomingRouter"

/** 状态轮询间隔（毫秒）。 */
private const val POLL_INTERVAL_MS = 2500L

/** 节点列表一次最多渲染多少行（其余用「显示更多」翻页，避免一屏塞几百个 View）。 */
private const val NODE_PAGE_SIZE = 60

/** 日志缓冲区最多保留多少行。 */
private const val LOG_BUFFER_LIMIT = 200

/** AI 可用性评估的超时（逐节点模拟真实 HTTPS，147 个节点可能跑几分钟）。 */
private const val REGION_PROBE_TIMEOUT_MS = 300000

/** 搜索框输入防抖（毫秒）。 */
private const val SEARCH_DEBOUNCE_MS = 220L

/**
 * 手机端原生界面：状态 / 节点 / 日志 / 设置 / 关于 五个页面。
 *
 * 数据全部来自内置守护进程的控制接口（与 Web 面板同一套端点），
 * 不加载任何网页；后台线程轮询、主线程刷新。
 *
 * 稳定性约定（历史上踩过的坑）：
 * 1. **只有一个轮询调度**（`handler.postDelayed`），不再另起裸线程；上一轮没回来时不叠加请求；
 * 2. **节点列表增量更新**：结构（排序 / 筛选 / 行数）没变时只改单元格文字，不重建 View；
 * 3. **耗时操作一律离开主线程**：已安装应用扫描、配置读取、长耗时接口调用都走 worker；
 * 4. **搜索框带防抖**，输入即生效（旧版没有监听，要等下一轮轮询才刷新）。
 *
 * @param vpnStarter 请求建立 VPN 隧道（由 Activity 负责系统授权弹窗）。
 */
class PhoneUi(
    private val activity: Activity,
    private val vpnStarter: () -> Unit,
) {

    private val context: Context = activity
    private val handler = Handler(Looper.getMainLooper())

    /** 后台线程池：2 条线程，长耗时操作（测速 / 评估）不会把轮询刷新堵死。 */
    private val worker = Executors.newFixedThreadPool(2) { runnable ->
        Thread(runnable, "br-phone-ui").apply { isDaemon = true }
    }

    /** 分应用代理列表一次最多渲染多少行（应用太多时避免卡顿）。 */
    private val appListLimit = 50

    private val root = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setBackgroundColor(UiKit.BG)
    }
    private val pageHost = UiKit.column(context)
    private val navBar = UiKit.column(context)
    private val navItemsRow = UiKit.row(context)
    private val header = UiKit.column(context)
    private val pages = linkedMapOf<String, View>()
    private val navIcons = linkedMapOf<String, ImageView>()
    private val navLabels = linkedMapOf<String, TextView>()
    private val emptyHint = UiKit.card(context)

    /** 顶栏：状态点 + 连接按钮（所有页面常驻，只占一行）。 */
    private val statusDot = UiKit.dot(context, UiKit.MUTED, 8)
    private val connectButton = UiKit.button(context, "连接代理", primary = true)

    private val statusNode = UiKit.text(context, "当前节点", 12f, UiKit.MUTED, bold = true)
    private val statusValue = UiKit.text(context, "-", 24f, UiKit.TEXT, bold = true).apply {
        fontFeatureSettings = "tnum"
        maxLines = 2
    }
    private val statusHint = UiKit.text(context, "", 12f, UiKit.MUTED).apply {
        setLineSpacing(0f, 1.15f)
    }
    private val trafficUp = UiKit.text(context, "-", 17f, UiKit.TEXT, bold = true).apply {
        fontFeatureSettings = "tnum"
    }
    private val trafficDown = UiKit.text(context, "-", 17f, UiKit.TEXT, bold = true).apply {
        fontFeatureSettings = "tnum"
    }
    private val trafficConn = UiKit.text(context, "-", 17f, UiKit.TEXT, bold = true).apply {
        fontFeatureSettings = "tnum"
    }
    private val trafficMeta = UiKit.text(context, "", 12f, UiKit.MUTED)
    private val trafficChart = TrafficChart(context)

    /** 长耗时操作的提示条（订阅更新 / 测速可能几十秒，Toast 太短）。 */
    private val busyText = UiKit.text(context, "", 13f, UiKit.ACCENT).apply {
        visibility = View.GONE
    }

    /** AI 可用性评估：五项服务的可用节点数芯片 + 评估按钮。 */
    private val aiChips = linkedMapOf<String, TextView>()
    private val aiDetail = UiKit.text(context, "尚未评估。点击下方按钮，逐节点模拟连接后判定出口地区与各项 AI 服务可用性。", 12f, UiKit.MUTED).apply {
        setLineSpacing(0f, 1.15f)
    }
    private val aiButton = UiKit.button(context, "开始 AI 可用性评估")

    /** 分段控件：状态页的代理模式快捷切换、设置页的模式 / 策略 / DNS 选择。 */
    private val statusModeSeg = UiKit.Segmented(
        context,
        listOf("direct" to "直连", "rules" to "规则", "global" to "全局", "geo" to "非国内"),
    ) { setMode(it) }
    private val settingsModeSeg = UiKit.Segmented(
        context,
        listOf("direct" to "直连", "rules" to "规则", "global" to "全局", "geo" to "非国内"),
    ) { setMode(it) }
    private val strategySeg = UiKit.Segmented(
        context,
        listOf("manual" to "手动", "auto" to "自动"),
    ) { setStrategy(it) }
    private val dnsSeg = UiKit.Segmented(
        context,
        listOf("auto" to "自动", "on" to "走代理", "off" to "直连"),
    ) { setDnsProxy(it) }

    private val nodeSearch = input("按名称 / 地址筛选")
    private val nodeList = UiKit.column(context)
    private val nodeMoreButton = UiKit.button(context, "显示更多")

    /** 节点排序方式：false = 按名称（自然序），true = 按延迟。 */
    private var sortByLatency = false
    private val nodeSortButton: TextView = UiKit.button(context, "按名称").apply {
        setOnClickListener {
            sortByLatency = !sortByLatency
            text = if (sortByLatency) "按延迟" else "按名称"
            nodeRenderLimit = NODE_PAGE_SIZE
            nodeStructureSignature = ""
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
        typeface = Typeface.MONOSPACE
        setTextIsSelectable(true)
        setLineSpacing(0f, 1.2f)
    }
    private val logCount = UiKit.text(context, "0 条", 12f, UiKit.MUTED)

    private val listenInput = input("127.0.0.1:10808")
    private val apiInput = input("127.0.0.1:9090")
    private val dnsInput = input("国际 DNS，如 8.8.4.4,1.1.1.1")
    private val domesticDnsInput = input("国内 DNS，如 223.5.5.5,114.114.114.114")
    private val subscriptionInput = input("订阅地址（可留空）")
    private val bypassInput = input("example.com 或 ip:10.0.0.0/8")
    private val bypassList = UiKit.column(context)
    private val rawText = UiKit.text(context, "", 12f, UiKit.TEXT).apply {
        typeface = Typeface.MONOSPACE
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
    private var logRendered = ""
    private var polling = false
    private var refreshing = false
    private var tunnelAttached = false

    /** 节点列表状态：结构签名（变了才重建）+ 行视图缓存。 */
    private var nodeStructureSignature = ""
    private var nodeRenderLimit = NODE_PAGE_SIZE
    private val nodeRowHolders = HashMap<String, NodeRowViews>()

    /** AI 可用性判定结果（按节点名）。 */
    private var regionMap: Map<String, RegionInfo> = emptyMap()

    /** 已安装应用扫描结果缓存（PackageManager 查询离开主线程）。 */
    private var installedAppsCache: List<AppRules.AppEntry>? = null

    /** 搜索框防抖用的可取消任务。 */
    private val nodeFilterTask = Runnable { refreshOnce() }
    private val appFilterTask = Runnable { loadAppRules() }

    /** 日志时间格式化（复用一个实例，避免每行新建）。 */
    private val logTimeFormat = SimpleDateFormat("MM-dd HH:mm:ss", Locale.US)

    /** 构建整屏视图。 */
    fun view(): View {
        buildHeader()
        buildPages()
        buildNav()
        root.addView(
            ScrollView(context).apply {
                isFillViewport = true
                overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
                addView(pageHost)
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    0,
                    1f,
                )
            },
        )
        root.addView(navBar)
        applyWindowInsets()
        showPage("status")
        startPolling()
        return root
    }

    /**
     * 系统栏内边距：顶栏延伸进状态栏（底色连续，不再被切出一条），
     * 底栏背景延伸进手势导航条、只给内容留高度——这是「整块 App」的观感来源。
     */
    private fun applyWindowInsets() {
        root.setOnApplyWindowInsetsListener { _, insets ->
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
            header.setPadding(0, top, 0, 0)
            navItemsRow.setPadding(
                UiKit.dp(context, 8),
                UiKit.dp(context, 4),
                UiKit.dp(context, 8),
                UiKit.dp(context, 4) + bottom,
            )
            insets
        }
        root.requestApplyInsets()
    }

    // ---------- 顶栏 ----------

    /**
     * 顶栏只占一行：Logo + 标题 + 状态点 + 连接按钮。
     *
     * 旧版把「当前节点」整张卡片钉在顶栏里（约 200dp），小屏上滚不动内容；
     * 现在节点信息回到状态页，连接按钮仍然所有页面可达。
     */
    private fun buildHeader() {
        val bar = UiKit.row(context).apply {
            setPadding(UiKit.dp(context, 16), UiKit.dp(context, 8), UiKit.dp(context, 16), UiKit.dp(context, 8))
            minimumHeight = UiKit.dp(context, 56)
        }
        val logoSize = UiKit.dp(context, 26)
        val logo = ImageView(context).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.FIT_CENTER
        }
        bar.addView(
            logo,
            LinearLayout.LayoutParams(logoSize, logoSize).apply {
                gravity = Gravity.CENTER_VERTICAL
                marginEnd = UiKit.dp(context, 10)
            },
        )
        bar.addView(
            UiKit.text(context, "BOOMRouter", 18f, UiKit.TEXT, bold = true),
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f),
        )
        bar.addView(
            statusDot,
            LinearLayout.LayoutParams(UiKit.dp(context, 8), UiKit.dp(context, 8)).apply {
                marginEnd = UiKit.dp(context, 10)
            },
        )
        connectButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        connectButton.minHeight = UiKit.dp(context, 38)
        connectButton.setPadding(
            UiKit.dp(context, 14),
            UiKit.dp(context, 8),
            UiKit.dp(context, 14),
            UiKit.dp(context, 8),
        )
        connectButton.setOnClickListener {
            it.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
            toggleTunnel()
        }
        styleConnectButton(BoomingVpnService.isRunning)
        bar.addView(
            connectButton,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )
        header.addView(
            bar,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )
        header.addView(UiKit.hairline(context))
        root.addView(header)
    }

    /** 连接按钮的双态样式：未连接 = 系统蓝实心；已连接 = 红色 tinted。 */
    private fun styleConnectButton(running: Boolean) {
        connectButton.text = if (running) "断开代理" else "连接代理"
        connectButton.background = if (running) {
            UiKit.ripple(context, UiKit.rounded(context, UiKit.soft(UiKit.BAD), null, 10), 10)
        } else {
            UiKit.ripple(context, UiKit.rounded(context, UiKit.ACCENT, null, 10), 10)
        }
        connectButton.setTextColor(if (running) UiKit.BAD else Color.WHITE)
        statusDot.background = UiKit.rounded(
            context,
            if (running) UiKit.OK else UiKit.MUTED,
            null,
            999,
        )
    }

    // ---------- 页面 ----------

    private fun pageColumn(): LinearLayout = UiKit.column(context).apply {
        setPadding(UiKit.dp(context, 16), 0, UiKit.dp(context, 16), UiKit.dp(context, 28))
    }

    private fun cardTitle(value: String): TextView =
        UiKit.text(context, value, 12f, UiKit.MUTED, bold = true)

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
        val column = pageColumn()

        // 当前节点（顶栏只放按钮，节点信息在这里展开）
        val nodeCard = UiKit.card(context)
        nodeCard.addView(statusNode)
        nodeCard.addView(UiKit.spaced(context, statusValue, top = 4))
        nodeCard.addView(UiKit.spaced(context, statusHint, top = 6))
        nodeCard.addView(UiKit.spaced(context, busyText, top = 8))
        column.addView(nodeCard)

        // 代理模式快捷切换
        val mode = UiKit.card(context)
        mode.addView(cardTitle("代理模式"))
        mode.addView(UiKit.spaced(context, statusModeSeg.view, top = 8))
        column.addView(mode)

        // 实时流量：三个读数 + 吞吐曲线
        val traffic = UiKit.card(context)
        traffic.addView(cardTitle("实时流量"))
        val grid = UiKit.row(context)
        grid.addView(metric(trafficUp, "上传"), weight(1))
        grid.addView(metric(trafficDown, "下载"), weight(1))
        grid.addView(metric(trafficConn, "活跃连接"), weight(1))
        traffic.addView(UiKit.spaced(context, grid, top = 10))
        traffic.addView(
            UiKit.spaced(
                context,
                trafficChart,
                top = 12,
            ),
        )
        traffic.addView(UiKit.divider(context))
        traffic.addView(trafficMeta)
        column.addView(traffic)

        // AI 可用性（与 Web 面板 / 桌面端一致的五项服务）
        val ai = UiKit.card(context)
        ai.addView(cardTitle("AI 可用性"))
        val rowOne = UiKit.row(context)
        rowOne.addView(aiChip("gemini", "Gemini"), weight(1))
        rowOne.addView(aiChip("antigravity", "Antigravity"), weight(1))
        rowOne.addView(aiChip("chatgpt", "ChatGPT"), weight(1))
        ai.addView(UiKit.spaced(context, rowOne, top = 8))
        val rowTwo = UiKit.row(context)
        rowTwo.addView(aiChip("claude", "Claude"), weight(1))
        rowTwo.addView(aiChip("grok", "Grok"), weight(1))
        rowTwo.addView(View(context), weight(1))
        ai.addView(UiKit.spaced(context, rowTwo, top = 6))
        ai.addView(UiKit.spaced(context, aiDetail, top = 8))
        aiButton.setOnClickListener {
            it.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
            probeAi()
        }
        ai.addView(UiKit.spaced(context, aiButton, top = 10))
        column.addView(ai)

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
        actions.addView(cardTitle("快速操作"))
        val buttonRow = UiKit.row(context)
        buttonRow.addView(UiKit.button(context, "立即测速") { probeNodes() }, weight(1))
        buttonRow.addView(UiKit.button(context, "更新订阅") { updateSubscription() }, weight(1))
        actions.addView(UiKit.spaced(context, buttonRow, top = 8))
        val buttonRow2 = UiKit.row(context)
        buttonRow2.addView(
            UiKit.button(context, "重载配置") { action("重载配置…") { DaemonApi.post(context, "/reload") } },
            weight(1),
        )
        buttonRow2.addView(UiKit.button(context, "重启内核") { restartDaemon() }, weight(1))
        actions.addView(UiKit.spaced(context, buttonRow2, top = 8))
        column.addView(actions)
        return column
    }

    /** AI 服务芯片（服务名 + 可用节点数）。 */
    private fun aiChip(key: String, label: String): TextView {
        val view = UiKit.text(context, "$label -", 11f, UiKit.MUTED, bold = true).apply {
            gravity = Gravity.CENTER
            background = UiKit.rounded(context, UiKit.PANEL_2, null, 8)
            setPadding(UiKit.dp(context, 4), UiKit.dp(context, 7), UiKit.dp(context, 4), UiKit.dp(context, 7))
            maxLines = 1
        }
        aiChips[key] = view
        return view
    }

    private fun buildNodesPage(): View {
        val column = pageColumn()
        val card = UiKit.card(context)
        val filterRow = UiKit.row(context)
        filterRow.addView(nodeSearch, weight(1))
        filterRow.addView(nodeSortButton, widthWrap())
        filterRow.addView(UiKit.button(context, "测速", primary = true) { probeNodes() }, widthWrap())
        card.addView(filterRow)
        card.addView(UiKit.spaced(context, nodeSummary, top = 8))
        column.addView(card)

        nodeSearch.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(text: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(text: CharSequence?, start: Int, before: Int, count: Int) {
                handler.removeCallbacks(nodeFilterTask)
                handler.postDelayed(nodeFilterTask, SEARCH_DEBOUNCE_MS)
            }
            override fun afterTextChanged(editable: android.text.Editable?) = Unit
        })

        val listCard = UiKit.surface(context)
        listCard.addView(nodeList)
        nodeMoreButton.visibility = View.GONE
        nodeMoreButton.setOnClickListener {
            nodeRenderLimit += NODE_PAGE_SIZE
            nodeStructureSignature = ""
            refreshOnce()
        }
        listCard.addView(UiKit.spaced(context, nodeMoreButton, top = 4, bottom = 10, start = 16))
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
        subscription.addView(cardTitle("订阅"))
        subscription.addView(UiKit.spaced(context, subscriptionList, top = 8))
        val subscriptionRow = UiKit.row(context)
        subscriptionRow.addView(subscriptionUrlInput, weight(1))
        subscriptionRow.addView(UiKit.button(context, "添加") { addSubscription() }, widthWrap())
        subscription.addView(UiKit.spaced(context, subscriptionRow, top = 8))
        subscription.addView(
            UiKit.spaced(context, UiKit.button(context, "更新全部订阅") { updateSubscription() }, top = 8),
        )
        column.addView(subscription)
        return column
    }

    private fun buildLogsPage(): View {
        val column = pageColumn()
        val card = UiKit.card(context)
        val head = UiKit.row(context)
        head.addView(cardTitle("运行日志"), weight(1))
        head.addView(logCount)
        head.addView(
            UiKit.button(context, "清空") {
                logBuffer.clear()
                logRendered = ""
                logView.text = ""
                logCount.text = "0 条"
            },
            widthWrap(),
        )
        card.addView(head)
        card.addView(UiKit.spaced(context, logView, top = 8))
        column.addView(card)
        return column
    }

    private fun buildSettingsPage(): View {
        val column = pageColumn()

        val basic = UiKit.card(context)
        basic.addView(cardTitle("基础配置"))
        basic.addView(UiKit.spaced(context, field("代理模式", settingsModeSeg.view), top = 10))
        basic.addView(UiKit.spaced(context, field("本地监听", listenInput), top = 10))
        basic.addView(UiKit.spaced(context, field("控制接口", apiInput), top = 10))
        basic.addView(UiKit.spaced(context, field("选路策略", strategySeg.view), top = 10))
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
        basic.addView(UiKit.spaced(context, field("DNS 查询", dnsSeg.view), top = 10))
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
        subscription.addView(cardTitle("主订阅地址"))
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
        bypass.addView(cardTitle("例外规则（命中即直连）"))
        bypass.addView(UiKit.spaced(context, bypassList, top = 8))
        val bypassRow = UiKit.row(context)
        bypassRow.addView(bypassInput, weight(1))
        bypassRow.addView(UiKit.button(context, "添加") { addBypass() }, widthWrap())
        bypass.addView(UiKit.spaced(context, bypassRow, top = 8))
        column.addView(bypass)

        // 分应用代理：银行 / 政务类 App 可单独直连（或反过来只让某些 App 走代理）。
        val apps = UiKit.card(context)
        apps.addView(cardTitle("分应用代理"))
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
                handler.removeCallbacks(appFilterTask)
                handler.postDelayed(appFilterTask, SEARCH_DEBOUNCE_MS)
            }
            override fun afterTextChanged(editable: android.text.Editable?) = Unit
        })
        column.addView(apps)

        val raw = UiKit.card(context)
        raw.addView(cardTitle("原始配置"))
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

    /**
     * 载入并渲染分应用代理列表。
     *
     * PackageManager 的扫描放到 worker（应用多的机型上主线程会卡），结果缓存；
     * 搜索只做内存过滤，不再重复扫描。
     */
    private fun loadAppRules() {
        val cached = installedAppsCache
        if (cached != null) {
            renderAppRules(cached)
            return
        }
        appSummary.text = "正在读取已安装应用…"
        worker.execute {
            val all = try {
                AppRules.installedApps(context)
            } catch (error: Exception) {
                Log.w(TAG, "failed to list installed apps", error)
                emptyList()
            }
            handler.post {
                installedAppsCache = all
                renderAppRules(all)
            }
        }
    }

    /** 渲染已安装应用（内存过滤 + 前 N 个）。 */
    private fun renderAppRules(all: List<AppRules.AppEntry>) {
        val filter = appSearch.text.toString().trim()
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
        appSummary.text = "共 ${all.size} 个应用 · 直连 $directCount · 强制走代理 $proxyCount" +
            if (matched.size > appListLimit) " · 显示前 $appListLimit 个" else ""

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
        val name = UiKit.text(context, entry.label, 14f, UiKit.TEXT).apply {
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        name.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        row.addView(name)
        val options = UiKit.row(context)
        val buttons = mutableMapOf<String, TextView>()
        for (pair in listOf(
            AppRules.MODE_DEFAULT to "默认",
            AppRules.MODE_DIRECT to "直连",
            AppRules.MODE_PROXY to "代理",
        )) {
            val mode = pair.first
            val active = entry.mode == mode
            val button = UiKit.text(context, pair.second, 12f, if (active) UiKit.ACCENT else UiKit.TEXT, bold = true).apply {
                gravity = Gravity.CENTER
                minHeight = UiKit.dp(context, 36)
                minWidth = UiKit.dp(context, 44)
                setPadding(UiKit.dp(context, 8), UiKit.dp(context, 6), UiKit.dp(context, 8), UiKit.dp(context, 6))
                background = UiKit.ripple(
                    context,
                    UiKit.rounded(context, if (active) UiKit.soft(UiKit.ACCENT) else UiKit.PANEL_2, null, 8),
                    8,
                )
                isClickable = true
                isFocusable = true
                setOnClickListener {
                    it.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                    AppRules.setMode(context, entry.packageName, mode)
                    installedAppsCache = installedAppsCache?.map { item ->
                        if (item.packageName == entry.packageName) item.copy(mode = mode) else item
                    }
                    loadAppRules()
                }
            }
            buttons[mode] = button
            options.addView(button, widthWrapWithMargin())
        }
        row.addView(options)
        return row
    }

    private fun buildAboutPage(): View {
        val column = pageColumn()

        val info = UiKit.card(context)
        info.addView(cardTitle("关于 BOOMRouter"))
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
        donate.addView(cardTitle("支持与赞赏"))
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
                UiKit.button(context, "去 GitHub Star 项目") { openExternal(ABOUT_REPO) },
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

    /**
     * 后台加载微信赞赏码。
     *
     * 首选**进程内解密**：收款码以密文形式内嵌在原生库里，`nativeDonateQr()` 直接
     * 返回 PNG 字节，不受控制接口端口 / 令牌影响，也不需要联网。
     * 原生库不可用时才退回 HTTP 拉取；两条路都失败只记日志，不阻塞界面。
     */
    private fun loadDonateQr() {
        worker.execute {
            val bitmap = decodeDonateQrNative() ?: loadDonateQrOverHttp()
            if (bitmap != null) {
                handler.post { aboutQr.setImageBitmap(bitmap) }
            }
        }
    }

    /** 进程内解密收款码；原生库缺失或解密失败时返回 `null`。 */
    private fun decodeDonateQrNative(): Bitmap? {
        val bytes = try {
            BoomingCore.nativeDonateQr()
        } catch (error: Throwable) {
            // 原生库加载失败会抛 UnsatisfiedLinkError（Error 而非 Exception），这里一并兜住。
            Log.w(TAG, "native donate qr unavailable", error)
            null
        } ?: return null
        if (bytes.isEmpty()) {
            Log.w(TAG, "native donate qr returned empty payload")
            return null
        }
        val bitmap = BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
        if (bitmap == null) {
            Log.w(TAG, "native donate qr payload is not a decodable image")
        }
        return bitmap
    }

    /** 兜底：从内置守护进程的控制接口拉取收款码图片。 */
    private fun loadDonateQrOverHttp(): Bitmap? {
        return try {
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
        // iOS 风格标签栏：微透底 + 顶部发丝线 + 图标 / 文字选中态。
        navBar.setBackgroundColor(0xF21C1C1E.toInt())
        navBar.elevation = UiKit.dp(context, 12).toFloat()
        navBar.addView(UiKit.hairline(context))
        navItemsRow.apply {
            setPadding(UiKit.dp(context, 8), UiKit.dp(context, 4), UiKit.dp(context, 8), UiKit.dp(context, 4))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }
        for ((key, iconRes, label) in listOf(
            Triple("status", R.drawable.ic_tab_status, "状态"),
            Triple("nodes", R.drawable.ic_tab_nodes, "节点"),
            Triple("logs", R.drawable.ic_tab_logs, "日志"),
            Triple("settings", R.drawable.ic_tab_settings, "设置"),
            Triple("about", R.drawable.ic_tab_about, "关于"),
        )) {
            navItemsRow.addView(navItem(key, iconRes, label), weight(1))
        }
        navBar.addView(navItemsRow)
    }

    /** 底栏单项：矢量图标 + 文字，带水波纹与触感反馈。 */
    private fun navItem(key: String, iconRes: Int, label: String): View {
        val item = UiKit.column(context).apply {
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            minimumHeight = UiKit.dp(context, 54)
            setPadding(0, UiKit.dp(context, 5), 0, UiKit.dp(context, 5))
            background = UiKit.ripple(context, ColorDrawable(Color.TRANSPARENT), 12, 0x26FFFFFF)
            setOnClickListener {
                it.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                showPage(key)
            }
        }
        val iconView = ImageView(context).apply {
            setImageResource(iconRes)
            scaleType = ImageView.ScaleType.FIT_CENTER
            setColorFilter(UiKit.MUTED)
        }
        item.addView(
            iconView,
            LinearLayout.LayoutParams(UiKit.dp(context, 25), UiKit.dp(context, 25)),
        )
        val labelView = UiKit.text(context, label, 10f, UiKit.MUTED).apply {
            gravity = Gravity.CENTER
        }
        item.addView(
            labelView,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = UiKit.dp(context, 3) },
        )
        navIcons[key] = iconView
        navLabels[key] = labelView
        return item
    }

    private fun showPage(key: String) {
        if (!pages.containsKey(key)) {
            return
        }
        val isSame = key == currentPage
        currentPage = key
        for ((name, page) in pages) {
            page.visibility = if (name == key) View.VISIBLE else View.GONE
        }
        for ((name, icon) in navIcons) {
            val active = name == key
            val tint = if (active) UiKit.ACCENT else UiKit.MUTED
            icon.setColorFilter(tint)
            navLabels[name]?.setTextColor(tint)
        }
        // 选中图标轻弹一下（标签栏的触感反馈）。
        navIcons[key]?.animate()?.scaleX(1.16f)?.scaleY(1.16f)?.setDuration(110)?.withEndAction {
            navIcons[key]?.animate()?.scaleX(1f)?.scaleY(1f)?.setDuration(150)?.start()
        }?.start()
        // 页面切换动画：淡入 + 轻微上移，避免「纸片直接翻面」的突兀感。
        if (!isSame) {
            pages[key]?.let { page ->
                page.alpha = 0f
                page.translationY = UiKit.dp(context, 10).toFloat()
                page.animate()
                    .alpha(1f)
                    .translationY(0f)
                    .setDuration(220)
                    .setInterpolator(DecelerateInterpolator())
                    .start()
            }
        }
        if (key == "settings") {
            loadAppRules()
        }
        refreshOnce()
    }

    // ---------- 轮询 ----------

    /**
     * 单一轮询调度：上一轮请求没回来时不叠加请求，回来后隔一个间隔再发下一轮。
     *
     * 旧版是一条 `Thread` 死循环 sleep，和 `refreshOnce` 的 worker 会同时打接口；
     * 现在统一走主线程 Handler 排期，`stop()` 一次就能停干净。
     */
    private val pollTask: Runnable = object : Runnable {
        override fun run() {
            if (!polling || refreshing) {
                return
            }
            refreshing = true
            worker.execute {
                val snapshot = fetch()
                handler.post {
                    refreshing = false
                    if (polling) {
                        if (snapshot != null) {
                            apply(snapshot)
                        }
                        handler.postDelayed(this, POLL_INTERVAL_MS)
                    }
                }
            }
        }
    }

    private fun startPolling() {
        if (polling) {
            return
        }
        polling = true
        handler.post(pollTask)
    }

    /** 停止轮询（界面销毁时调用）。 */
    fun stop() {
        polling = false
        handler.removeCallbacksAndMessages(null)
        worker.shutdownNow()
    }

    private data class Snapshot(
        val status: JSONObject?,
        val stats: JSONObject?,
        val nodes: JSONArray?,
        val logs: JSONArray?,
        val config: JSONObject?,
        val subscriptions: JSONObject?,
        val region: JSONObject?,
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
                try {
                    DaemonApi.get(context, "/subscriptions")
                } catch (error: Exception) {
                    Log.w(TAG, "subscriptions fetch failed", error)
                    null
                }
            } else {
                null
            }
            // AI 地区判定结果只存在内核内存里，取不到不影响其它数据。
            val region = if (currentPage == "nodes" || currentPage == "status") {
                try {
                    DaemonApi.get(context, "/probe/region")
                } catch (error: Exception) {
                    Log.w(TAG, "region fetch failed", error)
                    null
                }
            } else {
                null
            }
            Snapshot(status, stats, nodes, logs, config, subscriptions, region, null)
        } catch (error: Exception) {
            Snapshot(null, null, null, null, null, null, null, error.message ?: "无法连接控制接口")
        }
    }

    /** 立即刷新一次（用户操作后调用；不打断轮询节奏）。 */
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
        styleConnectButton(running)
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
            aboutVersion.text = "v" + status.optString("version")
            trafficMeta.text = "累计 上 ${UiKit.fmtBytes(snapshot.stats?.optLong("up") ?: 0)}" +
                " · 下 ${UiKit.fmtBytes(snapshot.stats?.optLong("down") ?: 0)}" +
                " · 配置代次 ${status.optInt("generation")}"
            // 一个节点都没有时，给出「去添加」的引导。
            emptyHint.visibility = if (status.optInt("nodes") == 0) View.VISIBLE else View.GONE
            val mode = status.optString("mode").ifEmpty { "rules" }
            statusModeSeg.select(mode)
            settingsModeSeg.select(mode)
        }
        snapshot.stats?.let { stats ->
            val upRate = stats.optLong("up_rate")
            val downRate = stats.optLong("down_rate")
            trafficUp.text = UiKit.fmtBytes(upRate) + "/s"
            trafficDown.text = UiKit.fmtBytes(downRate) + "/s"
            trafficConn.text = stats.optInt("conns_active").toString()
            trafficChart.push(upRate, downRate)
        }
        snapshot.region?.let { region -> applyRegion(region) }
        snapshot.nodes?.let { renderNodes(it) }
        snapshot.subscriptions?.let { renderSubscriptions(it) }
        snapshot.logs?.let { renderLogs(it) }
        snapshot.config?.let { renderConfig(it) }
    }

    // ---------- AI 可用性 ----------

    /** 单个节点的 AI 判定结果。 */
    private data class RegionInfo(
        val region: String,
        val gemini: Boolean,
        val antigravity: Boolean,
        val chatgpt: Boolean,
        val claude: Boolean,
        val grok: Boolean,
        /** IPv6 出口的判定结果；节点没有 IPv6 出口时为 null。 */
        val v6: RegionFamily? = null,
        /** IPv4 与 IPv6 两族结论是否不同。 */
        val familyDiff: Boolean = false,
    ) {
        fun allOk(): Boolean = gemini && antigravity && chatgpt && claude && grok

        fun noneOk(): Boolean = !gemini && !antigravity && !chatgpt && !claude && !grok

        fun flag(key: String): Boolean = when (key) {
            "gemini" -> gemini
            "antigravity" -> antigravity
            "chatgpt" -> chatgpt
            "claude" -> claude
            else -> grok
        }
    }

    /** 某个地址族出口的判定结果（IPv6 用）。 */
    private data class RegionFamily(
        val region: String,
        val gemini: Boolean,
        val antigravity: Boolean,
        val chatgpt: Boolean,
        val claude: Boolean,
        val grok: Boolean,
    ) {
        fun flag(key: String): Boolean = when (key) {
            "gemini" -> gemini
            "antigravity" -> antigravity
            "chatgpt" -> chatgpt
            "claude" -> claude
            else -> grok
        }
    }

    private fun parseRegionFamily(item: JSONObject?): RegionFamily? {
        if (item == null || item == JSONObject.NULL) return null
        return RegionFamily(
            region = item.optString("region").takeIf { it.isNotEmpty() && it != "null" } ?: "??",
            gemini = item.optBoolean("gemini"),
            antigravity = item.optBoolean("antigravity"),
            chatgpt = item.optBoolean("chatgpt"),
            claude = item.optBoolean("claude"),
            grok = item.optBoolean("grok"),
        )
    }

    private fun applyRegion(payload: JSONObject) {
        val list = payload.optJSONArray("nodes") ?: JSONArray()
        val map = HashMap<String, RegionInfo>(list.length())
        for (index in 0 until list.length()) {
            val item = list.optJSONObject(index) ?: continue
            val node = item.optString("node")
            if (node.isEmpty()) {
                continue
            }
            map[node] = RegionInfo(
                region = item.optString("region").takeIf { it.isNotEmpty() && it != "null" } ?: "??",
                gemini = item.optBoolean("gemini"),
                antigravity = item.optBoolean("antigravity"),
                chatgpt = item.optBoolean("chatgpt"),
                claude = item.optBoolean("claude"),
                grok = item.optBoolean("grok"),
                v6 = parseRegionFamily(item.optJSONObject("v6")),
                familyDiff = item.optBoolean("family_diff"),
            )
        }
        regionMap = map
        val total = map.size
        val v6Total = map.values.count { it.v6 != null }
        for ((key, chip) in aiChips) {
            val label = when (key) {
                "gemini" -> "Gemini"
                "antigravity" -> "Antigravity"
                "chatgpt" -> "ChatGPT"
                "claude" -> "Claude"
                else -> "Grok"
            }
            val count = map.values.count { it.flag(key) }
            val v6Count = map.values.count { it.v6?.flag(key) == true }
            val color = when {
                total == 0 -> UiKit.MUTED
                count == total -> UiKit.OK
                count == 0 -> UiKit.BAD
                else -> UiKit.WARN
            }
            val labelText = when {
                total == 0 -> "$label -"
                v6Total > 0 -> "$label $count/$total · v6 $v6Count/$v6Total"
                else -> "$label $count/$total"
            }
            if (chip.text.toString() != labelText) {
                chip.text = labelText
                chip.setTextColor(color)
                chip.background = UiKit.rounded(context, UiKit.soft(color), null, 8)
            }
        }
        val diffCount = map.values.count { it.familyDiff }
        aiDetail.text = if (total == 0) {
            "尚未评估。点击下方按钮，逐节点模拟连接后判定出口地区与各项 AI 服务可用性。"
        } else {
            buildString {
                append("已评估 $total 个节点")
                if (v6Total > 0) append(" · IPv6 出口 $v6Total 个")
                if (diffCount > 0) append(" · 两族结论不同 $diffCount 个")
                append(" · 结果只存在内核内存里，重启内核后需重新评估。")
            }
        }
    }

    /** 发起一轮 AI 可用性评估（逐节点真实 HTTPS 请求，可能耗时几分钟）。 */
    private fun probeAi() {
        actionWithResult("AI 可用性评估中，逐节点模拟连接，可能需要几分钟…") {
            val result = DaemonApi.post(context, "/probe/region", null, REGION_PROBE_TIMEOUT_MS)
            "评估完成：Gemini ${result.optInt("gemini")} · AG ${result.optInt("antigravity")} · " +
                "ChatGPT ${result.optInt("chatgpt")} · Claude ${result.optInt("claude")} · " +
                "Grok ${result.optInt("grok")} / ${result.optInt("nodes")} 个节点"
        }
    }

    // ---------- 节点页 ----------

    /** 节点列表的一行数据（从 `/nodes` 解析出来，避免反复读 JSONObject）。 */
    private data class NodeItem(
        val name: String,
        val server: String,
        val port: Int,
        val protocol: String,
        val transport: String,
        val security: String,
        val latencyMs: Double,
        val ok: Boolean,
        val effective: Boolean,
        val lastError: String,
    )

    /** 节点行里需要原地更新的 View。 */
    private class NodeRowViews(
        val name: TextView,
        val status: TextView,
        val meta: TextView,
        val ai: TextView,
        val error: TextView,
        val select: TextView,
    )

    private fun parseNodes(nodes: JSONArray): List<NodeItem> {
        val items = ArrayList<NodeItem>(nodes.length())
        for (index in 0 until nodes.length()) {
            val node = nodes.optJSONObject(index) ?: continue
            val name = node.optString("name")
            if (name.isEmpty()) {
                continue
            }
            items.add(
                NodeItem(
                    name = name,
                    server = node.optString("server"),
                    port = node.optInt("port"),
                    protocol = node.optString("protocol"),
                    transport = node.optString("transport"),
                    security = node.optString("security"),
                    latencyMs = node.optDouble("latency_ms", -1.0),
                    ok = node.optBoolean("ok"),
                    effective = node.optBoolean("effective"),
                    lastError = node.optString("last_error").takeIf { it.isNotEmpty() && it != "null" } ?: "",
                ),
            )
        }
        return items
    }

    private fun renderNodes(nodes: JSONArray) {
        val filter = nodeSearch.text.toString().trim()
        val parsed = parseNodes(nodes)
        // 排序：按名称（自然序，数字按数值比：B02 < B10）或按延迟（没测速的排最后）。
        val sorted = if (sortByLatency) {
            parsed.sortedWith { left, right ->
                val byLatency = latencyKey(left).compareTo(latencyKey(right))
                if (byLatency != 0) {
                    byLatency
                } else {
                    compareNatural(left.name, right.name)
                }
            }
        } else {
            parsed.sortedWith { left, right -> compareNatural(left.name, right.name) }
        }
        val matched = if (filter.isEmpty()) {
            sorted
        } else {
            sorted.filter {
                it.name.contains(filter, ignoreCase = true) || it.server.contains(filter, ignoreCase = true)
            }
        }
        val visible = matched.take(nodeRenderLimit)

        // 结构签名只包含「行集合与顺序」：延迟变化不会触发重建。
        val signature = (if (sortByLatency) "lat" else "name") + "|" + filter + "|" +
            visible.joinToString(",") { it.name }
        if (signature != nodeStructureSignature) {
            nodeStructureSignature = signature
            rebuildNodeList(visible)
        } else {
            for (item in visible) {
                nodeRowHolders[item.name]?.let { bindNodeRow(it, item) }
            }
        }
        val remaining = matched.size - visible.size
        nodeMoreButton.visibility = if (remaining > 0) View.VISIBLE else View.GONE
        nodeMoreButton.text = "显示更多（还有 $remaining 个）"
        nodeSummary.text = "共 ${parsed.size} 个节点" +
            if (filter.isEmpty()) "" else " · 命中 ${matched.size} 个"
    }

    /** 重建节点列表（只在排序 / 筛选 / 分页变化时发生）。 */
    private fun rebuildNodeList(items: List<NodeItem>) {
        nodeRowHolders.clear()
        nodeList.removeAllViews()
        if (items.isEmpty()) {
            val hint = if (nodeSearch.text.isNullOrEmpty()) {
                "还没有节点，添加订阅或导入节点链接即可。"
            } else {
                "没有匹配的节点。"
            }
            nodeList.addView(
                UiKit.text(context, hint, 12f, UiKit.MUTED).apply {
                    setPadding(UiKit.dp(context, 16), UiKit.dp(context, 16), UiKit.dp(context, 16), UiKit.dp(context, 16))
                },
            )
            return
        }
        for ((index, item) in items.withIndex()) {
            if (index > 0) {
                nodeList.addView(UiKit.hairline(context))
            }
            nodeList.addView(buildNodeRow(item))
        }
    }

    /** 延迟排序键：没测速（-1）的排最后。 */
    private fun latencyKey(node: NodeItem): Double =
        if (node.latencyMs < 0) Double.MAX_VALUE else node.latencyMs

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

    /** 节点行：分组面里的一行（不是一张卡片）。 */
    private fun buildNodeRow(item: NodeItem): View {
        val row = UiKit.column(context).apply {
            setPadding(UiKit.dp(context, 16), UiKit.dp(context, 12), UiKit.dp(context, 16), UiKit.dp(context, 12))
        }
        val head = UiKit.row(context)
        val name = UiKit.text(context, item.name, 15f, UiKit.TEXT, bold = true).apply {
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        head.addView(name, weight(1))
        val status = UiKit.text(context, "", 11f, UiKit.MUTED, bold = true).apply {
            setPadding(UiKit.dp(context, 8), UiKit.dp(context, 3), UiKit.dp(context, 8), UiKit.dp(context, 3))
        }
        head.addView(status, widthWrap())
        row.addView(head)

        val meta = UiKit.text(context, "", 12f, UiKit.MUTED)
        row.addView(UiKit.spaced(context, meta, top = 4))
        val ai = UiKit.text(context, "", 12f, UiKit.MUTED)
        row.addView(UiKit.spaced(context, ai, top = 4))
        val error = UiKit.text(context, "", 12f, UiKit.BAD)
        row.addView(UiKit.spaced(context, error, top = 4))

        val actions = UiKit.row(context).apply { gravity = Gravity.END }
        val select = UiKit.text(context, "选用", 12f, UiKit.TEXT, bold = true).apply {
            gravity = Gravity.CENTER
            minHeight = UiKit.dp(context, 34)
            setPadding(UiKit.dp(context, 12), UiKit.dp(context, 6), UiKit.dp(context, 12), UiKit.dp(context, 6))
            background = UiKit.ripple(context, UiKit.rounded(context, UiKit.PANEL_2, null, 8), 8)
            isClickable = true
            isFocusable = true
            setOnClickListener {
                it.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                action("切换节点…") { DaemonApi.post(context, "/select?name=" + encode(item.name)) }
            }
        }
        actions.addView(select, widthWrap())
        row.addView(UiKit.spaced(context, actions, top = 8))

        val views = NodeRowViews(name, status, meta, ai, error, select)
        nodeRowHolders[item.name] = views
        bindNodeRow(views, item)
        return row
    }

    /** 原地更新一行的文字（不动 View 结构）。 */
    private fun bindNodeRow(views: NodeRowViews, item: NodeItem) {
        setTextIfChanged(views.name, item.name)
        val (label, color) = when {
            item.effective -> "使用中" to UiKit.OK
            item.latencyMs >= 0 -> String.format(Locale.US, "%.0f ms", item.latencyMs) to UiKit.MUTED
            !item.ok -> "不可用" to UiKit.BAD
            else -> "未测速" to UiKit.MUTED
        }
        setTextIfChanged(views.status, label)
        if (views.status.currentTextColor != color) {
            views.status.setTextColor(color)
            views.status.background = UiKit.rounded(context, UiKit.soft(color), null, 999)
        }
        setTextIfChanged(
            views.meta,
            "${item.server}:${item.port} · ${item.protocol}/${item.transport}/${item.security}",
        )
        val info = regionMap[item.name]
        if (info == null) {
            views.ai.visibility = View.GONE
        } else {
            views.ai.visibility = View.VISIBLE
            views.ai.text = aiLine(info)
        }
        if (item.lastError.isEmpty()) {
            views.error.visibility = View.GONE
        } else {
            views.error.visibility = View.VISIBLE
            setTextIfChanged(views.error, item.lastError)
        }
        setTextIfChanged(views.select, if (item.effective) "已选用" else "选用")
        val selectColor = if (item.effective) UiKit.ACCENT else UiKit.TEXT
        if (views.select.currentTextColor != selectColor) {
            views.select.setTextColor(selectColor)
        }
    }

    /** AI 可用性一行：`G✓ A✓ GPT✗ C✗ X✗ · HK`，可用项绿色、不可用红色。 */
    private fun aiLine(info: RegionInfo): CharSequence {
        val builder = SpannableStringBuilder()
        appendFamilyLine(builder, info)
        builder.append(" · ").append(info.region)
        // IPv6 出口结论不同时再起一行（`v6 G✓ A✓ GPT✗ C✗ X✗ · JP`）。
        val v6 = info.v6
        if (v6 != null && info.familyDiff) {
            builder.append("\n")
            builder.append("v6 ")
            appendFamilyLine(builder, v6)
            builder.append(" · ").append(v6.region)
        }
        return builder
    }

    private fun appendFamilyLine(builder: SpannableStringBuilder, info: RegionInfo) {
        val entries = listOf(
            "G" to info.gemini,
            "A" to info.antigravity,
            "GPT" to info.chatgpt,
            "C" to info.claude,
            "X" to info.grok,
        )
        appendEntries(builder, entries)
    }

    private fun appendFamilyLine(builder: SpannableStringBuilder, info: RegionFamily) {
        val entries = listOf(
            "G" to info.gemini,
            "A" to info.antigravity,
            "GPT" to info.chatgpt,
            "C" to info.claude,
            "X" to info.grok,
        )
        appendEntries(builder, entries)
    }

    private fun appendEntries(builder: SpannableStringBuilder, entries: List<Pair<String, Boolean>>) {
        for ((index, entry) in entries.withIndex()) {
            if (index > 0) {
                builder.append(" ")
            }
            val (label, ok) = entry
            val start = builder.length
            builder.append(label).append(if (ok) "✓" else "✗")
            builder.setSpan(
                ForegroundColorSpan(if (ok) UiKit.OK else UiKit.BAD),
                start + label.length,
                builder.length,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
            )
        }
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
                UiKit.text(context, "$url（$nodes 个节点）", 12f, UiKit.TEXT).apply {
                    maxLines = 1
                    ellipsize = android.text.TextUtils.TruncateAt.MIDDLE
                },
                weight(1),
            )
            row.addView(UiKit.button(context, "删除", danger = true) { removeSubscription(url) }, widthWrap())
            subscriptionList.addView(UiKit.spaced(context, row, top = 4))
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
        var appended = false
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
            appended = true
        }
        if (!appended) {
            return
        }
        while (logBuffer.size > LOG_BUFFER_LIMIT) {
            logBuffer.removeFirst()
        }
        logCount.text = "${logBuffer.size} 条 · seq $logSeq"
        val text = logBuffer.joinToString("\n")
        if (text != logRendered) {
            logRendered = text
            logView.text = text
        }
    }

    /** 按设备时区格式化纪元毫秒（`MM-dd HH:mm:ss`）。 */
    private fun formatLocalMillis(timeMs: Long): String {
        if (timeMs <= 0) return ""
        return try {
            logTimeFormat.format(Date(timeMs))
        } catch (error: Exception) {
            Log.w(TAG, "failed to format time", error)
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
        if (strategy.isNotEmpty()) {
            strategySeg.select(strategy)
        }
        val mode = config.optString("mode").ifEmpty { "rules" }
        settingsModeSeg.select(mode)
        statusModeSeg.select(mode)
        val dnsProxy = config.optString("dns_proxy").ifEmpty { "auto" }
        dnsSeg.select(dnsProxy)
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
            row.addView(UiKit.button(context, "删除", danger = true) { removeBypass(entry) }, widthWrap())
            bypassList.addView(UiKit.spaced(context, row, top = 4))
        }
    }

    // ---------- 操作 ----------

    private fun toggleTunnel() {
        if (BoomingVpnService.isRunning) {
            context.startService(
                Intent(context, BoomingVpnService::class.java).apply {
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
            // 内核重启后内存态全部清空：本地缓存也跟着清。
            installedAppsCache = null
            regionMap = emptyMap()
        }
    }

    private fun setStrategy(value: String) {
        action("切换策略…") { DaemonApi.post(context, "/strategy?value=$value") }
    }

    /** 切换代理模式（直连 / 规则分流 / 全局代理 / 非国内）。 */
    private fun setMode(value: String) {
        val labels = mapOf(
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

    private fun saveBasic() {
        val listen = listenInput.text.toString().trim()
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
        val editor = EditText(context).apply {
            setTextColor(UiKit.TEXT)
            setHintTextColor(UiKit.MUTED)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            background = UiKit.rounded(context, UiKit.PANEL_2, null, 10)
            setPadding(UiKit.dp(context, 14), UiKit.dp(context, 12), UiKit.dp(context, 14), UiKit.dp(context, 12))
            minLines = 3
            maxLines = 8
        }
        val dialog = android.app.AlertDialog.Builder(context)
            .setTitle(title)
            .setView(editor)
            .setNegativeButton("取消", null)
            .setPositiveButton("确定") { _, _ ->
                onConfirm(editor.text.toString().trim())
            }
            .show()
        dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE)?.setTextColor(UiKit.ACCENT)
        dialog.getButton(android.app.AlertDialog.BUTTON_NEGATIVE)?.setTextColor(UiKit.MUTED)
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

    /** 只在文字真的变了才 setText（避免每轮轮询都触发一次重排）。 */
    private fun setTextIfChanged(view: TextView, value: String) {
        if (view.text.toString() != value) {
            view.text = value
        }
    }

    private fun metric(value: TextView, label: String): View = UiKit.column(context).apply {
        addView(value)
        addView(UiKit.text(context, label, 12f, UiKit.MUTED))
    }

    private fun field(label: String, editor: View): View = UiKit.column(context).apply {
        addView(UiKit.text(context, label, 12f, UiKit.MUTED))
        addView(UiKit.spaced(context, editor, top = 4))
    }

    private fun input(hintText: String): EditText = UiKit.input(context, hintText)

    private fun weight(value: Int): LinearLayout.LayoutParams = LinearLayout.LayoutParams(
        0,
        LinearLayout.LayoutParams.WRAP_CONTENT,
        value.toFloat(),
    )

    /** 不拉伸的按钮（放在行尾，宽度随文字）。 */
    private fun widthWrap(): LinearLayout.LayoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.WRAP_CONTENT,
        ViewGroup.LayoutParams.WRAP_CONTENT,
    )

    /** 行内小按钮：宽度随文字，与左侧控件留一点间距。 */
    private fun widthWrapWithMargin(): LinearLayout.LayoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.WRAP_CONTENT,
        ViewGroup.LayoutParams.WRAP_CONTENT,
    ).apply { marginStart = UiKit.dp(context, 6) }

    private fun encode(value: String): String =
        java.net.URLEncoder.encode(value, "UTF-8")

    /** 隧道状态（供 Activity 同步按钮文案）。 */
    fun setTunnelState(attached: Boolean) {
        tunnelAttached = attached
        styleConnectButton(attached)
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
