package pers.zhc.android.picohelper

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View
import androidx.core.content.ContextCompat

/**
 * Custom full-screen QR viewfinder overlay featuring:
 * - Warm-obsidian dimmed scrim outside a rounded-square scan window (hardware-accelerated EVEN_ODD path)
 * - Subtle hairline inner frame edge
 * - Crisp Bitcoin-orange rounded corner brackets matching the app icon's viewfinder motif
 */
class QrScannerOverlayView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0,
) : View(context, attrs, defStyleAttr) {

    private val density = resources.displayMetrics.density
    private fun dp(value: Float): Float = value * density

    private val cornerRadius = dp(22f)
    private val bracketArm = dp(16f)
    private val bracketStrokeWidth = dp(4.5f)
    private val frameBorderWidth = dp(1f)

    private val scrimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
        color = ContextCompat.getColor(context, R.color.scanner_scrim)
    }

    private val borderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = frameBorderWidth
        color = ContextCompat.getColor(context, R.color.scanner_frame_border)
    }

    private val bracketPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = bracketStrokeWidth
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
        color = ContextCompat.getColor(context, R.color.scanner_accent)
    }

    private val scanRect = RectF()
    private val scrimPath = Path().apply { fillType = Path.FillType.EVEN_ODD }
    private val bracketPath = Path()
    private val arcRect = RectF()

    var onScanRectChanged: ((RectF) -> Unit)? = null

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (w <= 0 || h <= 0) return

        val side = computeScanWindowSidePx(w, h, density).toFloat()
        val left = (w - side) / 2f
        val idealTop = h * 0.48f - side / 2f
        val verticalGuard = dp(84f)
        val maxTop = (h - side - verticalGuard).coerceAtLeast(0f)
        val top = idealTop.coerceIn(verticalGuard.coerceAtMost(maxTop), maxTop)

        scanRect.set(left, top, left + side, top + side)
        rebuildPaths(w.toFloat(), h.toFloat())
        onScanRectChanged?.invoke(RectF(scanRect))
    }

    private fun rebuildPaths(viewWidth: Float, viewHeight: Float) {
        scrimPath.reset()
        scrimPath.addRect(0f, 0f, viewWidth, viewHeight, Path.Direction.CW)
        scrimPath.addRoundRect(scanRect, cornerRadius, cornerRadius, Path.Direction.CW)

        bracketPath.reset()
        val l = scanRect.left
        val t = scanRect.top
        val r = scanRect.right
        val b = scanRect.bottom
        val rad = cornerRadius
        val arm = bracketArm
        val diam = rad * 2f

        // Top-left corner bracket
        bracketPath.moveTo(l, t + rad + arm)
        bracketPath.lineTo(l, t + rad)
        arcRect.set(l, t, l + diam, t + diam)
        bracketPath.arcTo(arcRect, 180f, 90f, false)
        bracketPath.lineTo(l + rad + arm, t)

        // Top-right corner bracket
        bracketPath.moveTo(r - rad - arm, t)
        bracketPath.lineTo(r - rad, t)
        arcRect.set(r - diam, t, r, t + diam)
        bracketPath.arcTo(arcRect, 270f, 90f, false)
        bracketPath.lineTo(r, t + rad + arm)

        // Bottom-right corner bracket
        bracketPath.moveTo(r, b - rad - arm)
        bracketPath.lineTo(r, b - rad)
        arcRect.set(r - diam, b - diam, r, b)
        bracketPath.arcTo(arcRect, 0f, 90f, false)
        bracketPath.lineTo(r - rad - arm, b)

        // Bottom-left corner bracket
        bracketPath.moveTo(l + rad + arm, b)
        bracketPath.lineTo(l + rad, b)
        arcRect.set(l, b - diam, l + diam, b)
        bracketPath.arcTo(arcRect, 90f, 90f, false)
        bracketPath.lineTo(l, b - rad - arm)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        if (scanRect.isEmpty) return
        canvas.drawPath(scrimPath, scrimPaint)
        canvas.drawRoundRect(scanRect, cornerRadius, cornerRadius, borderPaint)
        canvas.drawPath(bracketPath, bracketPaint)
    }

    companion object {
        fun computeScanWindowSidePx(widthPx: Int, heightPx: Int, density: Float): Int {
            val minDim = minOf(widthPx, heightPx).toFloat()
            val minSide = 208f * density
            val maxSide = 304f * density
            return (minDim * 0.68f).coerceIn(minSide, maxSide).toInt()
        }
    }
}
