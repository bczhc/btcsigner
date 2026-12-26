package pers.zhc.android.picohelper

import java.security.MessageDigest

/**
 * Pure Kotlin reassembler for multi-chunk QR sequences emitted by the Pico offline signer.
 *
 * Wire format (see `crates/btcsigner-pico-app/src/qr.rs`):
 *   `BTC1<i>/<n>/<sha16>/<HEX>`   -> signed raw transaction; outputs `<UPPER_HEX>`
 *   `BTCP1<i>/<n>/<sha16>/<HEX>`  -> compact signature patch; outputs `BTCP1:<UPPER_HEX>`
 */
class QrAssembler {

    enum class QrMagic(val prefix: String) {
        TX("BTC1"),
        PATCH("BTCP1"),
    }

    data class ParsedChunk(
        val magic: QrMagic,
        val index: Int,
        val total: Int,
        val checksum: String,
        val hex: String,
    )

    sealed class ScanResult {
        data class Accepted(
            val index: Int,
            val receivedCount: Int,
            val total: Int,
        ) : ScanResult()

        data class Duplicate(
            val index: Int,
            val receivedCount: Int,
            val total: Int,
        ) : ScanResult()

        data class Completed(
            val magic: QrMagic,
            val payload: String,
            val checksum: String,
            val totalChunks: Int,
            val rawByteCount: Int,
        ) : ScanResult()

        data class VerificationFailed(
            val expectedChecksum: String,
            val computedChecksum: String,
        ) : ScanResult()

        data object InvalidFormat : ScanResult()

        data class MagicMismatch(
            val expected: QrMagic,
            val actual: QrMagic,
        ) : ScanResult()

        data class TotalMismatch(
            val expected: Int,
            val actual: Int,
        ) : ScanResult()

        data object ChecksumMismatch : ScanResult()

        data class ChunkConflict(
            val index: Int,
        ) : ScanResult()
    }

    data class Snapshot(
        val magic: QrMagic?,
        val totalChunks: Int?,
        val expectedChecksum: String?,
        val chunks: Map<Int, String>,
        val isFinished: Boolean,
        val isFailed: Boolean,
        val verifiedResult: ScanResult.Completed?,
    )

    private val chunks = LinkedHashMap<Int, String>()

    var magic: QrMagic? = null
        private set

    var totalChunks: Int? = null
        private set

    var expectedChecksum: String? = null
        private set

    var isFinished: Boolean = false
        private set

    var isFailed: Boolean = false
        private set

    var verifiedResult: ScanResult.Completed? = null
        private set

    val receivedCount: Int
        get() = chunks.size

    val receivedIndices: Set<Int>
        get() = chunks.keys.toSortedSet()

    fun hasProgress(): Boolean =
        chunks.isNotEmpty() || isFinished || magic != null

    fun nextMissingIndex(): Int? {
        val total = totalChunks ?: return null
        return (1..total).firstOrNull { !chunks.containsKey(it) }
    }

    fun missingIndices(): List<Int> {
        val total = totalChunks ?: return emptyList()
        return (1..total).filter { !chunks.containsKey(it) }
    }

    fun reset() {
        chunks.clear()
        magic = null
        totalChunks = null
        expectedChecksum = null
        isFinished = false
        isFailed = false
        verifiedResult = null
    }

    fun addScanned(rawContent: String): ScanResult {
        val chunk = parseChunk(rawContent) ?: return ScanResult.InvalidFormat

        val existingMagic = magic
        if (existingMagic != null && existingMagic != chunk.magic) {
            return ScanResult.MagicMismatch(existingMagic, chunk.magic)
        }

        val existingTotal = totalChunks
        if (existingTotal != null && existingTotal != chunk.total) {
            return ScanResult.TotalMismatch(existingTotal, chunk.total)
        }

        val existingSha = expectedChecksum
        if (existingSha != null && !existingSha.equals(chunk.checksum, ignoreCase = true)) {
            return ScanResult.ChecksumMismatch
        }

        val previous = chunks[chunk.index]
        val isDuplicate = if (previous == null) {
            chunks[chunk.index] = chunk.hex
            false
        } else if (previous.equals(chunk.hex, ignoreCase = true)) {
            true
        } else {
            return ScanResult.ChunkConflict(chunk.index)
        }

        magic = chunk.magic
        totalChunks = chunk.total
        expectedChecksum = chunk.checksum.uppercase()

        if (chunks.size == chunk.total && !isDuplicate) {
            return verifyCompleted()
        }

        return if (isDuplicate) {
            ScanResult.Duplicate(chunk.index, chunks.size, chunk.total)
        } else {
            ScanResult.Accepted(chunk.index, chunks.size, chunk.total)
        }
    }

    private fun verifyCompleted(): ScanResult {
        val total = totalChunks ?: return ScanResult.InvalidFormat
        val currentMagic = magic ?: return ScanResult.InvalidFormat
        val expected = expectedChecksum ?: return ScanResult.InvalidFormat

        val sb = StringBuilder()
        for (i in 1..total) {
            val part = chunks[i] ?: return ScanResult.InvalidFormat
            sb.append(part)
        }

        val fullHex = sb.toString().uppercase()
        val raw = hexToBytes(fullHex)
        val computed = sha16Upper(raw)

        isFinished = true
        return if (computed.equals(expected, ignoreCase = true)) {
            isFailed = false
            val payload = when (currentMagic) {
                QrMagic.TX -> fullHex
                QrMagic.PATCH -> "${QrMagic.PATCH.prefix}:$fullHex"
            }
            val result = ScanResult.Completed(
                magic = currentMagic,
                payload = payload,
                checksum = computed,
                totalChunks = total,
                rawByteCount = raw.size,
            )
            verifiedResult = result
            result
        } else {
            isFailed = true
            verifiedResult = null
            ScanResult.VerificationFailed(expected, computed)
        }
    }

    fun snapshot(): Snapshot = Snapshot(
        magic = magic,
        totalChunks = totalChunks,
        expectedChecksum = expectedChecksum,
        chunks = LinkedHashMap(chunks),
        isFinished = isFinished,
        isFailed = isFailed,
        verifiedResult = verifiedResult,
    )

    fun restore(snapshot: Snapshot) {
        chunks.clear()
        chunks.putAll(snapshot.chunks)
        magic = snapshot.magic
        totalChunks = snapshot.totalChunks
        expectedChecksum = snapshot.expectedChecksum
        isFinished = snapshot.isFinished
        isFailed = snapshot.isFailed
        verifiedResult = snapshot.verifiedResult
    }

    companion object {
        private val DIGITS = Regex("[0-9]+")
        private val HEX16 = Regex("[0-9A-Fa-f]{16}")
        private val HEX = Regex("[0-9A-Fa-f]+")
        private val HEX_DIGITS = "0123456789ABCDEF".toCharArray()

        fun parseChunk(text: String): ParsedChunk? {
            val magic = when {
                text.startsWith(QrMagic.PATCH.prefix) -> QrMagic.PATCH
                text.startsWith(QrMagic.TX.prefix) -> QrMagic.TX
                else -> return null
            }
            val remainder = text.substring(magic.prefix.length)
            val parts = remainder.split('/')
            if (parts.size != 4) return null

            if (!DIGITS.matches(parts[0]) || !DIGITS.matches(parts[1])) return null
            val index = parts[0].toIntOrNull() ?: return null
            val total = parts[1].toIntOrNull() ?: return null
            val checksum = parts[2]
            val hex = parts[3]

            if (index < 1 || total < 1 || index > total) return null
            if (!HEX16.matches(checksum)) return null
            if (hex.isEmpty() || hex.length % 2 != 0 || !HEX.matches(hex)) return null

            return ParsedChunk(
                magic = magic,
                index = index,
                total = total,
                checksum = checksum.uppercase(),
                hex = hex.uppercase(),
            )
        }

        fun hexToBytes(hex: String): ByteArray {
            require(hex.length % 2 == 0) { "Hex string must have even length" }
            val out = ByteArray(hex.length / 2)
            for (i in out.indices) {
                val hi = Character.digit(hex[2 * i], 16)
                val lo = Character.digit(hex[2 * i + 1], 16)
                require(hi >= 0 && lo >= 0) { "Invalid hex character at byte $i" }
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return out
        }

        fun bytesToUpperHex(bytes: ByteArray): String {
            val chars = CharArray(bytes.size * 2)
            for (i in bytes.indices) {
                val v = bytes[i].toInt() and 0xFF
                chars[2 * i] = HEX_DIGITS[v ushr 4]
                chars[2 * i + 1] = HEX_DIGITS[v and 0x0F]
            }
            return String(chars)
        }

        fun sha16Upper(rawBytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(rawBytes)
            return bytesToUpperHex(digest.copyOfRange(0, 8))
        }

        /** Formats a 16-char checksum as `XXXXXXXX XXXXXXXX` for easy visual comparison. */
        fun formatSha16Grouped(sha16: String): String =
            if (sha16.length == 16) "${sha16.substring(0, 8)} ${sha16.substring(8, 16)}" else sha16
    }
}
