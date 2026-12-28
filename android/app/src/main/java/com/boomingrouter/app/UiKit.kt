package com.boomingrouter.app

import android.content.Context
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView

/**
 * 手机端原生界面的深色主题与常用控件构造。
 *
 * 配色与 Web 面板保持一致（同一套视觉语言），但全部用平台自带的 View 实现，
 * 不引入任何第三方依赖。
 */
object UiKit {
    /** 页面底色。 */
    const val BG = 0xFF0A0E13.toInt()

    /** 卡片底色。 */
    const val PANEL = 0xFF121821.toInt()

    /** 次级底色（输入框、分段控件）。 */
    const val PANEL_2 = 0xFF161D28.toInt()

    /** 边框色。 */
    const val BORDER = 0xFF1F2937.toInt()

    /** 主文字色。 */
    const val TEXT = 0xFFE6EDF3.toInt()

    /** 次要文字色。 */
    const val MUTED = 0xFF8B98A9.toInt()

    /** 主题色。 */
    const val ACCENT = 0xFF4C8DFF.toInt()

    /** 成功色。 */
    const val OK = 0xFF3FB950.toInt()

    /** 危险色。 */
    const val BAD = 0xFFF85149.toInt()

    /** 警告色。 */
    const val WARN = 0xFFD29922.toInt()

    /** 触摸目标最小高度（dp）。 */
    const val TOUCH = 48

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

    /** 圆角面板容器（带 1dp 边框）。 */
    fun card(context: Context): LinearLayout = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(PANEL, BORDER, 12)
        setPadding(dp(context, 14), dp(context, 12), dp(context, 14), dp(context, 12))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(context, 10) }
    }

    /** 竖直容器。 */
    fun column(context: Context): LinearLayout = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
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
        size: Float = 14f,
        color: Int = TEXT,
        bold: Boolean = false,
    ): TextView = TextView(context).apply {
        text = value
        setTextSize(TypedValue.COMPLEX_UNIT_SP, size)
        setTextColor(color)
        if (bold) {
            typeface = android.graphics.Typeface.DEFAULT_BOLD
        }
    }

    /** 圆角背景。 */
    fun rounded(fill: Int, stroke: Int? = null, radius: Int = 10): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radius.toFloat()
            setColor(fill)
            if (stroke != null) {
                setStroke(1, stroke)
            }
        }

    /** 按钮（用 TextView 实现，避免系统按钮的 Material 外观）。 */
    fun button(
        context: Context,
        label: String,
        primary: Boolean = false,
        danger: Boolean = false,
        onClick: (() -> Unit)? = null,
    ): TextView {
        val view = TextView(context).apply {
            text = label
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            gravity = Gravity.CENTER
            minHeight = dp(context, TOUCH)
            setPadding(dp(context, 16), dp(context, 8), dp(context, 16), dp(context, 8))
            background = when {
                primary -> rounded(0x334C8DFF.toInt(), ACCENT, 10)
                danger -> rounded(0x33F85149.toInt(), BAD, 10)
                else -> rounded(PANEL_2, BORDER, 10)
            }
            setTextColor(when {
                primary -> ACCENT
                danger -> BAD
                else -> TEXT
            })
            isClickable = true
            isFocusable = true
            if (onClick != null) setOnClickListener { onClick() }
        }
        return view
    }

    /** 小标签（如延迟、协议）。 */
    fun chip(context: Context, label: String, color: Int = MUTED): TextView =
        text(context, label, 12f, color).apply {
            background = rounded(PANEL_2, BORDER, 6)
            setPadding(dp(context, 8), dp(context, 3), dp(context, 8), dp(context, 3))
        }

    /** 分隔线。 */
    fun divider(context: Context): View = View(context).apply {
        setBackgroundColor(BORDER)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            dp(context, 1),
        ).apply { topMargin = dp(context, 10); bottomMargin = dp(context, 10) }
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
}
