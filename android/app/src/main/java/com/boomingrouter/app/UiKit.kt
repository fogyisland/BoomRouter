package com.boomingrouter.app

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView

/**
 * 手机端原生界面的 Apple 风格深色设计系统。
 *
 * 取色与层级遵循 iOS 深色系统的语义色：纯黑页面底、抬升的 1C1C1E 分组卡片、
 * 2C2C2E 控件底与系统蓝 0A84FF 强调色；所有控件都用平台自带 View 实现，
 * 不引入任何第三方依赖。
 *
 * 「有分量」的关键不只是配色，而是按压反馈（水波纹 + 轻微缩放 + 触感）、
 * 卡片层级（圆角裁剪 + 轻阴影）与分段控件这类系统级控件的完整还原。
 */
object UiKit {
    /** 页面底色（systemBackground · dark）。 */
    const val BG = 0xFF000000.toInt()

    /** 分组卡片底色（secondarySystemGroupedBackground · dark）。 */
    const val GROUPED = 0xFF1C1C1E.toInt()

    /** 卡片底色（与 GROUPED 相同，保留旧命名兼容）。 */
    const val PANEL = GROUPED

    /** 控件底 / 输入框底色（tertiarySystemFill · dark）。 */
    const val PANEL_2 = 0xFF2C2C2E.toInt()

    /** 抬升控件 / 分段控件选中块。 */
    const val PANEL_3 = 0xFF3A3A3C.toInt()

    /** 分段控件选中块（比 PANEL_3 略亮，贴合 iOS 深色分段控件）。 */
    const val SEGMENT_ACTIVE = 0xFF636366.toInt()

    /** 发丝线分隔色（separator · dark）。 */
    const val BORDER = 0xFF38383A.toInt()

    /** 主文字（label · dark）。 */
    const val TEXT = 0xFFFFFFFF.toInt()

    /** 次要文字（secondaryLabel · dark）。 */
    const val MUTED = 0xFF8E8E93.toInt()

    /** 主题色（systemBlue · dark）。 */
    const val ACCENT = 0xFF0A84FF.toInt()

    /** 成功色（systemGreen · dark）。 */
    const val OK = 0xFF30D158.toInt()

    /** 危险色（systemRed · dark）。 */
    const val BAD = 0xFFFF453A.toInt()

    /** 警告色（systemOrange · dark）。 */
    const val WARN = 0xFFFF9F0A.toInt()

    /** 靛蓝色（systemIndigo · dark）。 */
    const val INDIGO = 0xFF5E5CE6.toInt()

    /** 青色（systemTeal · dark）。 */
    const val TEAL = 0xFF64D2FF.toInt()

    /** 紫色（systemPurple · dark）。 */
    const val PURPLE = 0xFFBF5AF2.toInt()

    /** 触摸目标最小高度（dp）。 */
    const val TOUCH = 48

    /** 水波纹默认颜色（白色 20%）。 */
    private const val RIPPLE = 0x33FFFFFF

    /** dp 转 px。 */
    fun dp(context: Context, value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        context.resources.displayMetrics,
    ).toInt()

    /** sp 转 px。 */
    fun sp(context: Context, value: Float): Float = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_SP,
        value,
        context.resources.displayMetrics,
    )

    /** 取同色系的低透明度底色（iOS 的 tinted fill：quaternarySystemFill 等）。 */
    fun soft(color: Int, alpha: Int = 0x2E): Int =
        Color.argb(alpha, Color.red(color), Color.green(color), Color.blue(color))

    /** 统一的字体：bold 用 medium 字重（接近 SF Pro Semibold 的观感）。 */
    fun typeface(bold: Boolean): Typeface =
        Typeface.create(if (bold) "sans-serif-medium" else "sans-serif", Typeface.NORMAL)

    /** 圆角背景（半径单位为 dp）。 */
    fun rounded(
        context: Context,
        fill: Int,
        stroke: Int? = null,
        radiusDp: Int = 16,
    ): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = dp(context, radiusDp).toFloat()
        setColor(fill)
        if (stroke != null) {
            setStroke(1, stroke)
        }
    }

    /** 给背景套一层水波纹（按压反馈），圆角与底层一致。 */
    fun ripple(
        context: Context,
        content: Drawable,
        radiusDp: Int = 12,
        color: Int = RIPPLE,
    ): Drawable {
        val mask = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(context, radiusDp).toFloat()
            setColor(Color.WHITE)
        }
        return RippleDrawable(ColorStateList.valueOf(color), content, mask)
    }

    /** 给任意可点控件加触感反馈（键盘轻击级别，不扰民）。 */
    fun haptic(view: View) {
        try {
            view.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
        } catch (error: Exception) {
            // 部分定制 ROM 关闭了触感服务：忽略即可，不影响点击。
        }
    }

    /**
     * 按压时轻微缩放 + 抬起的触感（iOS 控件按下去「沉」一下的手感）。
     *
     * 只监听触摸事件、不消费事件，所以不会影响原有的点击回调。
     */
    fun withPressScale(view: View, scale: Float = 0.97f) {
        view.setOnTouchListener { target, event ->
            when (event.action) {
                MotionEvent.ACTION_DOWN -> target.animate().scaleX(scale).scaleY(scale).setDuration(80).start()
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL ->
                    target.animate().scaleX(1f).scaleY(1f).setDuration(140).start()
            }
            false
        }
    }

    /**
     * 分组卡片（iOS inset grouped cell）：16dp 圆角、1C1C1E 底色、无描边，
     * 靠圆角裁剪 + 轻阴影与纯黑背景拉开层次。
     */
    fun card(context: Context, radiusDp: Int = 16): LinearLayout = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(context, GROUPED, null, radiusDp)
        clipToOutline = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            elevation = dp(context, 2).toFloat()
        }
        setPadding(dp(context, 16), dp(context, 14), dp(context, 16), dp(context, 14))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(context, 12) }
    }

    /** 竖直容器。 */
    fun column(context: Context): LinearLayout = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
    }

    /**
     * 分组面（iOS inset grouped list）：16dp 圆角、1C1C1E 底色、无内边距，
     * 里面直接放「自带内边距的行」，行与行之间用 [hairline] 分隔。
     *
     * 与 [card] 的区别：卡片是「一块内容」（图表、表单），分组面是「一组同类条目」
     * （节点列表、订阅来源）。一屏里只有少数几块内容用卡片，列表用分组面，
     * 层级才不会糊成一片。
     */
    fun surface(context: Context, radiusDp: Int = 16): LinearLayout = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(context, GROUPED, null, radiusDp)
        clipToOutline = true
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(context, 8) }
    }

    /** 水平容器（垂直居中）。 */
    fun row(context: Context): LinearLayout = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }

    /** 文本控件。 */
    fun text(
        context: Context,
        value: String,
        size: Float = 15f,
        color: Int = TEXT,
        bold: Boolean = false,
    ): TextView = TextView(context).apply {
        text = value
        setTextSize(TypedValue.COMPLEX_UNIT_SP, size)
        setTextColor(color)
        typeface = UiKit.typeface(bold)
        includeFontPadding = false
    }

    /**
     * 按钮：主按钮为系统蓝实心胶囊（带轻阴影），危险为红色 tinted 底，
     * 其余为 2C2C2E 填充；全部带水波纹、按压缩放手感与触感反馈。
     */
    fun button(
        context: Context,
        label: String,
        primary: Boolean = false,
        danger: Boolean = false,
        onClick: (() -> Unit)? = null,
    ): TextView {
        val fill = when {
            primary -> ACCENT
            danger -> soft(BAD)
            else -> PANEL_2
        }
        val textColor = when {
            primary -> Color.WHITE
            danger -> BAD
            else -> TEXT
        }
        val view = TextView(context).apply {
            text = label
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            gravity = Gravity.CENTER
            typeface = UiKit.typeface(bold = true)
            includeFontPadding = false
            minHeight = dp(context, TOUCH)
            setPadding(dp(context, 16), dp(context, 10), dp(context, 16), dp(context, 10))
            background = ripple(context, rounded(context, fill, null, 12), 12)
            setTextColor(textColor)
            isClickable = true
            isFocusable = true
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP && primary) {
                elevation = dp(context, 3).toFloat()
            }
            if (onClick != null) {
                setOnClickListener {
                    it.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                    onClick()
                }
            }
        }
        withPressScale(view)
        return view
    }

    /** 胶囊标签（状态 / 延迟 / 协议）。 */
    fun chip(context: Context, label: String, color: Int = MUTED): TextView =
        text(context, label, 12f, color, bold = true).apply {
            background = rounded(context, soft(color), null, 999)
            setPadding(dp(context, 9), dp(context, 4), dp(context, 9), dp(context, 4))
        }

    /**
     * 分组标题：卡片外的小字标签（分组列表的 section header）。
     *
     * 与卡片内那种「13f MUTED」的说明文字不同，它标的是**这一组是什么**，
     * 放在卡片外面，让一屏里出现多个分组时结构一眼可辨。
     */
    fun sectionLabel(context: Context, value: String): TextView =
        text(context, value, 12f, MUTED, bold = true).apply {
            setPadding(dp(context, 4), dp(context, 14), dp(context, 4), dp(context, 2))
        }

    /** 状态圆点（连接状态指示）。 */
    fun dot(context: Context, color: Int, sizeDp: Int = 8): View = View(context).apply {
        background = rounded(context, color, null, 999)
        layoutParams = LinearLayout.LayoutParams(dp(context, sizeDp), dp(context, sizeDp))
    }

    /** 发丝分隔线。 */
    fun divider(context: Context): View = View(context).apply {
        setBackgroundColor(BORDER)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            maxOf(1, (dp(context, 1) * 0.5f).toInt()),
        ).apply { topMargin = dp(context, 12); bottomMargin = dp(context, 12) }
    }

    /** 卡片内行间的发丝分隔线（无外边距，用于密集列表）。 */
    fun hairline(context: Context): View = View(context).apply {
        setBackgroundColor(BORDER)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            maxOf(1, (dp(context, 1) * 0.5f).toInt()),
        )
    }

    /** 输入框：填充式圆角框（iOS 表单样式），不带描边。 */
    fun input(context: Context, hintText: String): EditText = EditText(context).apply {
        hint = hintText
        setHintTextColor(MUTED)
        setTextColor(TEXT)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        typeface = UiKit.typeface(bold = false)
        background = ripple(context, rounded(context, PANEL_2, null, 10), 10, 0x1FFFFFFF)
        setPadding(dp(context, 14), dp(context, 10), dp(context, 14), dp(context, 10))
        minHeight = dp(context, 46)
        inputType = InputType.TYPE_CLASS_TEXT
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        )
    }

    /** 给子视图加间距。 */
    fun spaced(context: Context, view: View, top: Int = 6, bottom: Int = 0, start: Int = 0): View {
        val params = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        )
        params.topMargin = dp(context, top)
        params.bottomMargin = dp(context, bottom)
        params.marginStart = dp(context, start)
        view.layoutParams = params
        return view
    }

    /** 人类可读的字节数。 */
    fun fmtBytes(value: Long): String {
        if (value < 1024) return "$value B"
        val units = arrayOf("KB", "MB", "GB", "TB")
        var size = value.toDouble() / 1024
        var index = 0
        while (size >= 1024 && index < units.size - 1) {
            size /= 1024
            index++
        }
        return String.format("%.1f %s", size, units[index])
    }

    /**
     * 分段控件（iOS UISegmentedControl 的还原）：轨道 2C2C2E，选中块 636366，
     * 切换时高亮整块并回调，用于替代一排散装按钮。
     */
    class Segmented(
        private val context: Context,
        options: List<Pair<String, String>>,
        private val onSelect: (String) -> Unit,
    ) {
        private val buttons = linkedMapOf<String, TextView>()
        private var selectedKey: String? = null

        val view: LinearLayout = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            background = UiKit.rounded(context, PANEL_2, null, 10)
            setPadding(UiKit.dp(context, 2), UiKit.dp(context, 2), UiKit.dp(context, 2), UiKit.dp(context, 2))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            )
        }

        init {
            for ((key, label) in options) {
                val button = UiKit.text(context, label, 13f, MUTED, bold = true).apply {
                    gravity = Gravity.CENTER
                    includeFontPadding = false
                    minHeight = UiKit.dp(context, 38)
                    isClickable = true
                    isFocusable = true
                    background = UiKit.ripple(context, ColorDrawable(Color.TRANSPARENT), 8, 0x26FFFFFF)
                    setOnClickListener {
                        it.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                        select(key)
                        onSelect(key)
                    }
                }
                buttons[key] = button
                view.addView(
                    button,
                    LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f),
                )
            }
        }

        /** 高亮某一项（不会触发回调）。 */
        fun select(key: String) {
            if (selectedKey == key && buttons.containsKey(key)) {
                return
            }
            selectedKey = key
            for ((name, button) in buttons) {
                val active = name == key
                button.setTextColor(if (active) TEXT else MUTED)
                val content = if (active) {
                    UiKit.rounded(context, SEGMENT_ACTIVE, null, 8)
                } else {
                    ColorDrawable(Color.TRANSPARENT)
                }
                button.background = UiKit.ripple(context, content, 8, 0x26FFFFFF)
            }
        }

        /** 当前选中项。 */
        fun selected(): String? = selectedKey
    }
}
