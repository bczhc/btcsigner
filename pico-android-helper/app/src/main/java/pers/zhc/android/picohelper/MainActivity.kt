package pers.zhc.android.picohelper

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import pers.zhc.android.picohelper.databinding.ActivityMainBinding
import java.security.MessageDigest

/**
 * Scans a sequence of QR codes emitted by the Pico offline signer and
 * reassembles them into either a signed Bitcoin transaction hex (`BTC1`)
 * or a compact signature patch (`BTCP1`).
 *
 * Each QR payload is `(BTC1|BTCP1)<i>/<n>/<sha16>/<HEX>` (see `crates/btcsigner-pico-app/src/qr.rs`).
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding

    private val handler = Handler(Looper.getMainLooper())

    /**
     * Relaunches the scanner from the result path. Deferred so the updated
     * status/progress text actually renders before the camera reopens, instead
     * of relaunching synchronously from inside the onActivityResult callback.
     */
    private val relaunchRunnable = Runnable {
        if (!isFinishing && !isDestroyed) {
            barcodeLauncher.launch(makeScanOptions())
        }
    }

    /** Collected chunk data hex, keyed by 1-based chunk index. */
    private val chunks = mutableMapOf<Int, String>()
    private var expectedMagic: String? = null
    private var totalChunks: Int? = null
    private var expectedChecksum: String? = null

    /** True once a full sequence has been assembled (verified or failed). */
    private var finished = false

    private val barcodeLauncher = registerForActivityResult(ScanContract()) { result ->
        val content = result.contents
        if (content == null) {
            onScanCancelled()
            return@registerForActivityResult
        }
        handleScanned(content)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        // Keep content clear of the status bar, navigation bar, and soft keyboard
        // (Android 15 enforces edge-to-edge for apps targeting SDK 35).
        ViewCompat.setOnApplyWindowInsetsListener(binding.root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, maxOf(bars.bottom, ime.bottom))
            insets
        }

        binding.scanButton.setOnClickListener {
            if (finished) reset()
            startScan()
        }
        binding.resetButton.setOnClickListener {
            reset()
            startScan()
        }
        binding.copyButton.setOnClickListener { copyResult() }
        binding.irButton.setOnClickListener {
            startActivity(Intent(this, IrTransferActivity::class.java))
        }

        updateProgress()
    }

    override fun onDestroy() {
        handler.removeCallbacks(relaunchRunnable)
        super.onDestroy()
    }

    private fun startScan() {
        handler.removeCallbacks(relaunchRunnable)
        binding.copyButton.isEnabled = false
        binding.checksumText.visibility = View.GONE
        barcodeLauncher.launch(makeScanOptions())
    }

    private fun relaunchScanner() {
        binding.copyButton.isEnabled = false
        binding.checksumText.visibility = View.GONE
        handler.removeCallbacks(relaunchRunnable)
        handler.postDelayed(relaunchRunnable, SCANNER_RELAUNCH_DELAY_MS)
    }

    private fun reset() {
        finished = false
        chunks.clear()
        expectedMagic = null
        totalChunks = null
        expectedChecksum = null
        binding.statusText.setText(R.string.status_ready)
        binding.resultText.setText(R.string.result_placeholder)
        binding.resultText.setTextIsSelectable(false)
        binding.checksumText.visibility = View.GONE
        binding.copyButton.isEnabled = false
        binding.copyButton.setText(R.string.copy)
        updateProgress()
    }

    private fun onScanCancelled() {
        binding.statusText.setText(R.string.status_cancelled)
        updateProgress()
    }

    private fun handleScanned(content: String) {
        val chunk = parseChunk(content)
        if (chunk == null) {
            showError(getString(R.string.error_invalid_qr))
            relaunchScanner()
            return
        }

        val existingMagic = expectedMagic
        if (existingMagic != null && existingMagic != chunk.magic) {
            showError(getString(R.string.error_magic_mismatch))
            relaunchScanner()
            return
        }

        val existingTotal = totalChunks
        if (existingTotal != null && existingTotal != chunk.total) {
            showError(getString(R.string.error_total_mismatch, chunk.total, existingTotal))
            relaunchScanner()
            return
        }

        val existingSha = expectedChecksum
        if (existingSha != null && !existingSha.equals(chunk.checksum, ignoreCase = true)) {
            showError(getString(R.string.error_checksum_mismatch))
            relaunchScanner()
            return
        }

        val previous = chunks[chunk.index]
        if (previous == null) {
            chunks[chunk.index] = chunk.hex
            binding.statusText.text = getString(R.string.status_scanned, chunk.index)
        } else if (previous.equals(chunk.hex, ignoreCase = true)) {
            binding.statusText.text = getString(R.string.status_duplicate, chunk.index)
        } else {
            showError(getString(R.string.error_conflict, chunk.index))
            relaunchScanner()
            return
        }

        expectedMagic = chunk.magic
        totalChunks = chunk.total
        expectedChecksum = chunk.checksum.uppercase()

        updateProgress()

        if (chunks.size == chunk.total) {
            verifyAndShow()
        } else {
            relaunchScanner()
        }
    }

    private fun verifyAndShow() {
        val total = totalChunks ?: run {
            relaunchScanner()
            return
        }

        val sb = StringBuilder()
        for (i in 1..total) {
            val hex = chunks[i]
            if (hex == null) {
                // All chunks should be present when chunks.size == total.
                relaunchScanner()
                return
            }
            sb.append(hex)
        }

        val fullHex = sb.toString().uppercase()
        val raw = hexToBytes(fullHex)
        val computed = sha256(raw).copyOfRange(0, 8).toHexString()
        val expected = expectedChecksum ?: ""

        if (computed.equals(expected, ignoreCase = true)) {
            finished = true
            val isPatch = expectedMagic == MAGIC_PATCH
            binding.statusText.setText(
                if (isPatch) R.string.status_patch_verified else R.string.status_verified
            )
            binding.resultText.text = if (isPatch) "$MAGIC_PATCH:$fullHex" else fullHex
            binding.resultText.setTextIsSelectable(true)
            binding.checksumText.text = getString(R.string.checksum_summary, total, computed)
            binding.checksumText.visibility = View.VISIBLE
            binding.copyButton.isEnabled = true
            binding.copyButton.setText(R.string.copy)
            Toast.makeText(
                this,
                if (isPatch) R.string.toast_patch_verified else R.string.toast_verified,
                Toast.LENGTH_LONG
            ).show()
        } else {
            finished = true
            showError(getString(R.string.error_verification_failed))
        }
    }

    private fun copyResult() {
        val text = binding.resultText.text?.toString() ?: return
        if (text.isEmpty()) return
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("Signed Bitcoin transaction", text))
        binding.copyButton.setText(R.string.copied)
        Toast.makeText(this, R.string.toast_copied, Toast.LENGTH_SHORT).show()
    }

    private fun updateProgress() {
        val total = totalChunks
        binding.progressText.text = if (total != null) {
            getString(R.string.progress, chunks.size, total)
        } else {
            getString(R.string.progress_none)
        }
    }

    private fun makeScanOptions(): ScanOptions {
        val prompt = totalChunks?.let { total ->
            val next = (1..total).firstOrNull { !chunks.containsKey(it) }
            if (next != null) {
                getString(R.string.scan_prompt, next, total)
            } else {
                getString(R.string.scan_prompt_rescan)
            }
        } ?: getString(R.string.scan_prompt_first)

        return ScanOptions().apply {
            setPrompt(prompt)
            setOrientationLocked(false)
        }
    }

    private fun showError(message: String) {
        binding.statusText.text = message
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    private data class ParsedChunk(
        val magic: String,
        val index: Int,
        val total: Int,
        val checksum: String,
        val hex: String,
    )

    private fun parseChunk(text: String): ParsedChunk? {
        val magic = when {
            text.startsWith(MAGIC_PATCH) -> MAGIC_PATCH
            text.startsWith(MAGIC_TX) -> MAGIC_TX
            else -> return null
        }
        val remainder = text.substring(magic.length)
        val parts = remainder.split('/')
        if (parts.size != 4) return null

        val index = parts[0].toIntOrNull() ?: return null
        val total = parts[1].toIntOrNull() ?: return null
        val checksum = parts[2]
        val hex = parts[3]

        if (index < 1 || total < 1 || index > total) return null
        if (!HEX16.matches(checksum)) return null
        if (hex.isEmpty() || hex.length % 2 != 0 || !HEX.matches(hex)) return null

        return ParsedChunk(magic, index, total, checksum.uppercase(), hex.uppercase())
    }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(hex[2 * i], 16)
            val lo = Character.digit(hex[2 * i + 1], 16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private fun ByteArray.toHexString(): String {
        val chars = CharArray(size * 2)
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            chars[2 * i] = HEX_DIGITS[v ushr 4]
            chars[2 * i + 1] = HEX_DIGITS[v and 0x0F]
        }
        return String(chars)
    }

    private fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    companion object {
        private const val MAGIC_TX = "BTC1"
        private const val MAGIC_PATCH = "BTCP1"
        private const val SCANNER_RELAUNCH_DELAY_MS = 600L
        private val HEX16 = Regex("[0-9A-Fa-f]{16}")
        private val HEX = Regex("[0-9A-Fa-f]+")
        private val HEX_DIGITS = "0123456789ABCDEF".toCharArray()
    }
}
