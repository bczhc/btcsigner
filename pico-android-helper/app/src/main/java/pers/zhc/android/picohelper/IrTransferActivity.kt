package pers.zhc.android.picohelper

import android.content.Context
import android.hardware.ConsumerIrManager
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import java.security.MessageDigest
import kotlin.concurrent.thread

/**
 * 手机 -> Pico 的红外数据传输。
 *
 * 协议：消息按 31 字节分包，每帧 = [seq(1)] [data(<=31)] [sha256(seq+data)前4字节]。
 * seq=0 是头部帧，携带总数据批数。帧间留 100ms 间隔让接收端识别帧边界。
 */
class IrTransferActivity : AppCompatActivity() {

    private var sending = false
    private lateinit var input: EditText

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val content = result.contents ?: return@registerForActivityResult
        input.setText(content)
        input.setSelection(content.length)
        val byteLen = content.toByteArray(Charsets.UTF_8).size
        Toast.makeText(this, "已扫码填入（${byteLen} 字节）", Toast.LENGTH_SHORT).show()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_ir_transfer)

        val toolbar = findViewById<com.google.android.material.appbar.MaterialToolbar>(R.id.toolbar)
        toolbar.setNavigationOnClickListener { finish() }

        input = findViewById(R.id.input)
        val scanQrButton = findViewById<Button>(R.id.scanQrButton)
        val infoText = findViewById<TextView>(R.id.infoText)
        val shaText = findViewById<TextView>(R.id.shaText)
        val intervalInput = findViewById<EditText>(R.id.intervalInput)
        val sendButton = findViewById<Button>(R.id.sendButton)
        val progressBar = findViewById<LinearProgressIndicator>(R.id.progressBar)
        val progressText = findViewById<TextView>(R.id.progressText)

        scanQrButton.setOnClickListener {
            if (sending) return@setOnClickListener
            val options = ScanOptions().apply {
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setPrompt("扫描未签名交易 JSON 二维码")
                setOrientationLocked(false)
            }
            qrLauncher.launch(options)
        }

        fun updateInfo() {
            val bytes = input.text.toString().toByteArray(Charsets.UTF_8)
            val chunks = if (bytes.isEmpty()) 0 else (bytes.size + CHUNK - 1) / CHUNK
            infoText.text = "${bytes.size} 字节，${chunks} 批"
            val sha = sha256Hex(bytes)
            shaText.text = "SHA256: $sha"
        }

        input.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) = updateInfo()
        })
        updateInfo()

        sendButton.setOnClickListener {
            if (sending) return@setOnClickListener
            val bytes = input.text.toString().toByteArray(Charsets.UTF_8)
            if (bytes.isEmpty()) return@setOnClickListener
            val chunks = (bytes.size + CHUNK - 1) / CHUNK
            if (chunks > 255) {
                Toast.makeText(this, "内容太大（超过 ${255 * CHUNK} 字节）", Toast.LENGTH_LONG).show()
                return@setOnClickListener
            }

            val intervalMs = intervalInput.text.toString().toLongOrNull()?.coerceAtLeast(0L)
                ?: INTER_FRAME_MS
            val options = arrayOf("全部") + (1..chunks).map { "第 $it 批" }
            AlertDialog.Builder(this)
                .setTitle("发送哪些批次？")
                .setItems(options) { _, which ->
                    val selectedBatch: Int? = if (which == 0) null else which // 1-indexed
                    startSend(
                        bytes,
                        chunks,
                        selectedBatch,
                        intervalMs,
                        sendButton,
                        scanQrButton,
                        progressBar,
                        progressText,
                    )
                }
                .setNegativeButton("取消", null)
                .show()
        }
    }

    private fun startSend(
        bytes: ByteArray,
        chunks: Int,
        selectedBatch: Int?,
        intervalMs: Long,
        sendButton: Button,
        scanQrButton: Button,
        progressBar: LinearProgressIndicator,
        progressText: TextView
    ) {
        val irManager = getSystemService(Context.CONSUMER_IR_SERVICE) as? ConsumerIrManager
        if (irManager == null || !irManager.hasIrEmitter()) {
            Toast.makeText(this, "此设备不支持红外发射", Toast.LENGTH_SHORT).show()
            return
        }

        sending = true
        sendButton.isEnabled = false
        scanQrButton.isEnabled = false
        progressBar.max = chunks
        progressBar.progress = 0

        thread {
            try {
                if (selectedBatch == null) {
                    // 先发头部帧
                    sendFrame(irManager, 0, byteArrayOf(chunks.toByte()))
                    for (i in 1..chunks) {
                        val chunk = chunk(bytes, i)
                        sendFrame(irManager, i, chunk)
                        runOnUiThread {
                            progressBar.progress = i
                            progressText.text = "发送中 $i/$chunks"
                        }
                        Thread.sleep(intervalMs)
                    }
                } else {
                    val i = selectedBatch
                    sendFrame(irManager, i, chunk(bytes, i))
                    runOnUiThread { progressText.text = "已发送第 $i 批" }
                }

                runOnUiThread {
                    progressText.text = "完成"
                    sendButton.isEnabled = true
                    scanQrButton.isEnabled = true
                }
            } catch (e: Exception) {
                runOnUiThread {
                    progressText.text = "发送失败: ${e.message}"
                    sendButton.isEnabled = true
                    scanQrButton.isEnabled = true
                }
            } finally {
                sending = false
            }
        }
    }

    private fun chunk(bytes: ByteArray, batch: Int): ByteArray {
        val start = (batch - 1) * CHUNK
        val end = minOf(start + CHUNK, bytes.size)
        return bytes.copyOfRange(start, end)
    }

    private fun sendFrame(irManager: ConsumerIrManager, seq: Int, data: ByteArray) {
        val body = ByteArray(1 + data.size)
        body[0] = seq.toByte()
        System.arraycopy(data, 0, body, 1, data.size)
        val checksum = sha256(body).copyOfRange(0, 4)
        val frame = body + checksum
        irManager.transmit(38000, buildNecPattern(frame).toIntArray())
    }

    private fun buildNecPattern(bytes: ByteArray): MutableList<Int> {
        val pattern = mutableListOf<Int>()
        pattern.add(9000)
        pattern.add(4500)
        for (b in bytes) {
            for (i in 0 until 8) {
                val bit = (b.toInt() shr i) and 1
                pattern.add(560)
                if (bit == 0) pattern.add(560) else pattern.add(1690)
            }
        }
        pattern.add(560) // stop bit
        pattern.add(560) // trailing space
        return pattern
    }

    private fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    private fun sha256Hex(data: ByteArray): String =
        sha256(data).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    companion object {
        private const val CHUNK = 31
        private const val INTER_FRAME_MS = 100L
    }
}
