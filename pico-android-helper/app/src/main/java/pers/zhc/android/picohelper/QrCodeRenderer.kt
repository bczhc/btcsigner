package pers.zhc.android.picohelper

import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.WriterException
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/** Renders crisp black-on-white QR code bitmaps using ZXing core. */
object QrCodeRenderer {

    /**
     * Generates a square QR code [Bitmap] of [sizePx] x [sizePx], preferring Medium ECC
     * and gracefully falling back to Low ECC for larger payloads.
     * Returns `null` if [content] exceeds QR code capacity.
     */
    fun render(content: String, sizePx: Int = 768): Bitmap? {
        if (content.isEmpty()) return null
        val writer = QRCodeWriter()
        val matrix = encodeWithEcc(writer, content, sizePx, ErrorCorrectionLevel.M)
            ?: encodeWithEcc(writer, content, sizePx, ErrorCorrectionLevel.L)
            ?: return null

        val width = matrix.width
        val height = matrix.height
        val pixels = IntArray(width * height)
        for (y in 0 until height) {
            val rowOffset = y * width
            for (x in 0 until width) {
                pixels[rowOffset + x] = if (matrix.get(x, y)) Color.BLACK else Color.WHITE
            }
        }
        return Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888).apply {
            setPixels(pixels, 0, width, 0, 0, width, height)
        }
    }

    private fun encodeWithEcc(
        writer: QRCodeWriter,
        content: String,
        sizePx: Int,
        ecc: ErrorCorrectionLevel,
    ) = try {
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ecc,
            EncodeHintType.MARGIN to 2,
            EncodeHintType.CHARACTER_SET to "UTF-8",
        )
        writer.encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
    } catch (_: WriterException) {
        null
    }
}
