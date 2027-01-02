package com.boomingrouter.app

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Shader
import android.view.View

/**
 * 实时吞吐曲线：上行 / 下行两条面积折线。
 *
 * 固定容量（[capacity] 个采样点），新样本从右侧推入、最旧的从左侧挤出；
 * 样本不足时曲线只画在右侧，不会被拉宽成一条假的满屏线。
 *
 * 不画坐标轴与刻度：数值由卡片里的速率读数给出，这里只表达「最近一段时间的形状」。
 * 配色与 Web 面板的流量图一致（上行 accent、下行 ok）。
 */
class TrafficChart(context: Context) : View(context) {
    private val density = resources.displayMetrics.density
    private val upValues = ArrayDeque<Long>()
    private val downValues = ArrayDeque<Long>()

    private val upColor = UiKit.ACCENT
    private val downColor = UiKit.OK

    private val baselinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = UiKit.BORDER
        strokeWidth = 1f * density
    }
    private val upStroke = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = upColor
        style = Paint.Style.STROKE
        strokeWidth = 1.6f * density
        strokeJoin = Paint.Join.ROUND
        strokeCap = Paint.Cap.ROUND
    }
    private val downStroke = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = downColor
        style = Paint.Style.STROKE
        strokeWidth = 1.6f * density
        strokeJoin = Paint.Join.ROUND
        strokeCap = Paint.Cap.ROUND
    }
    private val upFill = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val downFill = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }

    /**
     * 高度固定：没有数据时曲线不能塌成 0 高，否则卡片会在有 / 无样本之间跳动。
     * 外层给了明确高度就用外层的，否则用默认 64dp。
     */
    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val width = MeasureSpec.getSize(widthMeasureSpec)
        val height = if (MeasureSpec.getMode(heightMeasureSpec) == MeasureSpec.EXACTLY) {
            MeasureSpec.getSize(heightMeasureSpec)
        } else {
            (64f * density).toInt()
        }
        setMeasuredDimension(width, height)
    }

    /** 追加一个采样点（字节/秒）。 */
    fun push(up: Long, down: Long) {
        upValues.addLast(up.coerceAtLeast(0))
        downValues.addLast(down.coerceAtLeast(0))
        while (upValues.size > capacity) {
            upValues.removeFirst()
        }
        while (downValues.size > capacity) {
            downValues.removeFirst()
        }
        invalidate()
    }

    /** 清空曲线（切换节点 / 重载后重新开始）。 */
    fun reset() {
        upValues.clear()
        downValues.clear()
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        val widthPx = width.toFloat()
        val heightPx = height.toFloat()
        if (widthPx <= 0f || heightPx <= 0f) {
            return
        }
        val baselineY = heightPx - 0.5f * density
        canvas.drawLine(0f, baselineY, widthPx, baselineY, baselinePaint)
        if (upValues.isEmpty()) {
            return
        }
        val peak = maxOf(1L, upValues.maxOrNull() ?: 0L, downValues.maxOrNull() ?: 0L)
        val plotTop = 3f * density
        val plotHeight = (baselineY - plotTop).coerceAtLeast(1f)
        val step = widthPx / (capacity - 1).coerceAtLeast(1)
        val offset = (capacity - upValues.size).coerceAtLeast(0)

        drawSeries(canvas, downValues, peak, step, offset, plotTop, baselineY, plotHeight, downStroke, downFill, downColor)
        drawSeries(canvas, upValues, peak, step, offset, plotTop, baselineY, plotHeight, upStroke, upFill, upColor)
    }

    private fun drawSeries(
        canvas: Canvas,
        values: ArrayDeque<Long>,
        peak: Long,
        step: Float,
        offset: Int,
        plotTop: Float,
        baselineY: Float,
        plotHeight: Float,
        stroke: Paint,
        fill: Paint,
        color: Int,
    ) {
        if (values.isEmpty()) {
            return
        }
        val line = Path()
        val area = Path()
        var index = 0
        for (value in values) {
            val x = (offset + index) * step
            val y = baselineY - (value.toFloat() / peak.toFloat()) * plotHeight
            if (index == 0) {
                line.moveTo(x, y)
                area.moveTo(x, baselineY)
                area.lineTo(x, y)
            } else {
                line.lineTo(x, y)
                area.lineTo(x, y)
            }
            index++
        }
        val firstX = offset * step
        val lastX = (offset + values.size - 1) * step
        area.lineTo(lastX, baselineY)
        area.lineTo(firstX, baselineY)
        area.close()
        fill.shader = LinearGradient(
            0f,
            plotTop,
            0f,
            baselineY,
            withAlpha(color, 0x3A),
            0x00000000,
            Shader.TileMode.CLAMP,
        )
        canvas.drawPath(area, fill)
        canvas.drawPath(line, stroke)
    }

    private fun withAlpha(color: Int, alpha: Int): Int =
        Color.argb(alpha, Color.red(color), Color.green(color), Color.blue(color))

    companion object {
        /** 采样点数量（按 2.5 秒一轮轮询约等于两分钟）。 */
        const val capacity = 48
    }
}
