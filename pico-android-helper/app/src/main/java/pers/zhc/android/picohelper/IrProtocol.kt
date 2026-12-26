package pers.zhc.android.picohelper

import java.security.MessageDigest

/**
 * Pure Kotlin implementation of the Phone -> Pico 38 kHz NEC IR framing protocol.
 *
 * Wire format (matches `crates/btcsigner-pico-app/src/frame_rx.rs` & `infrared.rs`):
 * - Carrier: 38000 Hz
 * - UTF-8 bytes split into 31-byte chunks (max 255 chunks = 7905 bytes)
 * - Frame = `[seq(1B)] [data(<=31B)] [sha256(seq||data)[0..4]]`
 * - Header frame: `seq = 0`, `data = [totalChunks.toByte()]`
 * - Data frames: `seq = 1..totalChunks`
 * - NEC pulse pattern: `[9000, 4500]`, then each byte LSB-first (`bit 0..7`):
 *   `[560, 560]` for 0, `[560, 1690]` for 1, ending with stop `[560, 560]`.
 */
object IrProtocol {

    const val CARRIER_FREQUENCY_HZ = 38_000
    const val CHUNK_SIZE = 31
    const val MAX_CHUNKS = 255
    const val MAX_BYTES = CHUNK_SIZE * MAX_CHUNKS // 7905
    const val DEFAULT_INTER_FRAME_MS = 100L
    /** Minimum safe inter-frame pause so Pico `IrDecoder` sees >6 ms idle gap reliably. */
    const val MIN_INTER_FRAME_MS = 20L
    const val MAX_INTER_FRAME_MS = 5000L

    const val NEC_HEADER_MARK_US = 9000
    const val NEC_HEADER_SPACE_US = 4500
    const val NEC_BIT_MARK_US = 560
    const val NEC_ZERO_SPACE_US = 560
    const val NEC_ONE_SPACE_US = 1690
    const val NEC_STOP_MARK_US = 560
    const val NEC_STOP_SPACE_US = 560

    private val LOWER_HEX_DIGITS = "0123456789abcdef".toCharArray()
    private val TOKEN_SPLIT_REGEX = Regex("[,，、;；\\s]+")
    private val RANGE_SPACES_REGEX = Regex("\\s*[-~–]\\s*")

    data class IrFrame(
        val seq: Int,
        val data: ByteArray,
        val encodedBytes: ByteArray,
        val necPattern: IntArray,
    ) {
        val isHeader: Boolean
            get() = seq == 0

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is IrFrame) return false
            return seq == other.seq &&
                data.contentEquals(other.data) &&
                encodedBytes.contentEquals(other.encodedBytes) &&
                necPattern.contentEquals(other.necPattern)
        }

        override fun hashCode(): Int {
            var result = seq
            result = 31 * result + data.contentHashCode()
            result = 31 * result + encodedBytes.contentHashCode()
            result = 31 * result + necPattern.contentHashCode()
            return result
        }
    }

    enum class BatchParseError {
        EMPTY,
        INVALID_TOKEN,
        INVALID_RANGE,
        OUT_OF_RANGE,
    }

    sealed class BatchParseResult {
        data class Success(val batches: List<Int>) : BatchParseResult()
        data class Error(val reason: BatchParseError) : BatchParseResult()
    }

    fun chunkCount(byteLength: Int): Int =
        if (byteLength <= 0) 0 else (byteLength + CHUNK_SIZE - 1) / CHUNK_SIZE

    fun isIntervalValid(ms: Long): Boolean = ms in MIN_INTER_FRAME_MS..MAX_INTER_FRAME_MS

    fun clampIntervalMs(ms: Long): Long = ms.coerceIn(MIN_INTER_FRAME_MS, MAX_INTER_FRAME_MS)

    /**
     * Strips insignificant JSON whitespace outside quoted strings while preserving exact
     * key order, number formatting, and string contents (so SHA-256 matches Web's canonical
     * compact JSON byte-for-byte). Returns `null` if `input` is not a balanced JSON object
     * or is already compact.
     */
    fun minifyJsonIfFormatted(input: String): String? {
        val trimmed = input.trim()
        if (trimmed.length < 2 || trimmed.first() != '{' || trimmed.last() != '}') {
            return null
        }
        val out = StringBuilder(trimmed.length)
        val stack = ArrayList<Char>(8)
        var inString = false
        var escaped = false

        for (i in trimmed.indices) {
            val c = trimmed[i]
            if (inString) {
                if (c < ' ') return null // unescaped control char inside JSON string
                out.append(c)
                if (escaped) {
                    escaped = false
                } else if (c == '\\') {
                    escaped = true
                } else if (c == '"') {
                    inString = false
                }
            } else {
                when (c) {
                    ' ', '\t', '\r', '\n' -> Unit
                    '"' -> {
                        inString = true
                        out.append(c)
                    }
                    '{' -> {
                        stack.add('}')
                        out.append(c)
                    }
                    '[' -> {
                        stack.add(']')
                        out.append(c)
                    }
                    '}', ']' -> {
                        if (stack.isEmpty() || stack.removeAt(stack.lastIndex) != c) {
                            return null
                        }
                        out.append(c)
                        // Root object must only close on the very last non-whitespace char.
                        if (stack.isEmpty() && i != trimmed.lastIndex) {
                            return null
                        }
                    }
                    else -> out.append(c)
                }
            }
        }
        if (inString || stack.isNotEmpty()) return null
        val minified = out.toString()
        return if (minified.length < input.length) minified else null
    }

    fun extractChunk(payload: ByteArray, batchIndex: Int): ByteArray {
        val total = chunkCount(payload.size)
        require(total > 0) { "Payload must not be empty" }
        require(batchIndex in 1..total) { "Batch index $batchIndex out of range 1..$total" }
        val start = (batchIndex - 1) * CHUNK_SIZE
        val end = minOf(start + CHUNK_SIZE, payload.size)
        return payload.copyOfRange(start, end)
    }

    fun encodeFrame(seq: Int, data: ByteArray): ByteArray {
        require(seq in 0..255) { "Sequence number $seq must be in 0..255" }
        require(data.size <= CHUNK_SIZE) { "Chunk data size ${data.size} exceeds $CHUNK_SIZE" }
        val body = ByteArray(1 + data.size)
        body[0] = seq.toByte()
        System.arraycopy(data, 0, body, 1, data.size)
        val checksum = sha256(body).copyOfRange(0, 4)
        return body + checksum
    }

    fun buildNecPattern(frameBytes: ByteArray): IntArray {
        val out = IntArray(2 + frameBytes.size * 16 + 2)
        var pos = 0
        out[pos++] = NEC_HEADER_MARK_US
        out[pos++] = NEC_HEADER_SPACE_US
        for (b in frameBytes) {
            val unsigned = b.toInt() and 0xFF
            for (bitIdx in 0 until 8) {
                val bit = (unsigned ushr bitIdx) and 1
                out[pos++] = NEC_BIT_MARK_US
                out[pos++] = if (bit == 0) NEC_ZERO_SPACE_US else NEC_ONE_SPACE_US
            }
        }
        out[pos++] = NEC_STOP_MARK_US
        out[pos] = NEC_STOP_SPACE_US
        return out
    }

    fun buildHeaderFrame(totalChunks: Int): IrFrame {
        require(totalChunks in 1..MAX_CHUNKS) { "totalChunks $totalChunks must be in 1..$MAX_CHUNKS" }
        val data = byteArrayOf(totalChunks.toByte())
        val encoded = encodeFrame(0, data)
        return IrFrame(
            seq = 0,
            data = data,
            encodedBytes = encoded,
            necPattern = buildNecPattern(encoded),
        )
    }

    fun buildDataFrame(payload: ByteArray, batchIndex: Int): IrFrame {
        val data = extractChunk(payload, batchIndex)
        val encoded = encodeFrame(batchIndex, data)
        return IrFrame(
            seq = batchIndex,
            data = data,
            encodedBytes = encoded,
            necPattern = buildNecPattern(encoded),
        )
    }

    fun buildAllFrames(payload: ByteArray): List<IrFrame> {
        require(payload.isNotEmpty()) { "Payload must not be empty" }
        val total = chunkCount(payload.size)
        require(total <= MAX_CHUNKS) { "Payload exceeds max $MAX_BYTES bytes ($total chunks)" }
        val frames = ArrayList<IrFrame>(total + 1)
        frames.add(buildHeaderFrame(total))
        for (i in 1..total) {
            frames.add(buildDataFrame(payload, i))
        }
        return frames
    }

    fun buildResendFrames(
        payload: ByteArray,
        batches: Collection<Int>,
        includeHeader: Boolean = false,
    ): List<IrFrame> {
        require(payload.isNotEmpty()) { "Payload must not be empty" }
        val total = chunkCount(payload.size)
        require(total <= MAX_CHUNKS) { "Payload exceeds max $MAX_BYTES bytes ($total chunks)" }
        val sortedBatches = batches.toSortedSet()
        for (b in sortedBatches) {
            require(b in 1..total) { "Batch $b out of range 1..$total" }
        }
        val frames = ArrayList<IrFrame>(sortedBatches.size + if (includeHeader) 1 else 0)
        if (includeHeader) {
            frames.add(buildHeaderFrame(total))
        }
        for (b in sortedBatches) {
            frames.add(buildDataFrame(payload, b))
        }
        return frames
    }

    fun estimatePatternDurationUs(pattern: IntArray): Long {
        var total = 0L
        for (us in pattern) {
            total += us
        }
        return total
    }

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun sha256Hex(data: ByteArray): String {
        val digest = sha256(data)
        val chars = CharArray(digest.size * 2)
        for (i in digest.indices) {
            val v = digest[i].toInt() and 0xFF
            chars[2 * i] = LOWER_HEX_DIGITS[v ushr 4]
            chars[2 * i + 1] = LOWER_HEX_DIGITS[v and 0x0F]
        }
        return String(chars)
    }

    /**
     * Returns the first 16 lowercase hex chars of SHA-256(data), grouped as `xxxxxxxx xxxxxxxx`,
     * matching the Pico `TX CHECKSUM` screen (`crates/btcsigner-pico-app/src/app.rs`).
     */
    fun picoChecksumDisplay(data: ByteArray): String {
        val hex = sha256Hex(data)
        return "${hex.substring(0, 8)} ${hex.substring(8, 16)}"
    }

    /**
     * Parses user-entered batch specifications such as `"2, 5, 7"`, `"1-3, 6"`, `"2，5、7-9"`.
     * Returns deduplicated ascending 1-based batch numbers within `1..maxBatch`.
     */
    fun parseBatchSelection(spec: String, maxBatch: Int): BatchParseResult {
        if (maxBatch < 1) return BatchParseResult.Error(BatchParseError.OUT_OF_RANGE)
        val normalized = spec.trim().replace(RANGE_SPACES_REGEX, "-")
        if (normalized.isEmpty()) return BatchParseResult.Error(BatchParseError.EMPTY)

        val tokens = normalized.split(TOKEN_SPLIT_REGEX).filter { it.isNotEmpty() }
        if (tokens.isEmpty()) return BatchParseResult.Error(BatchParseError.EMPTY)

        val selected = sortedSetOf<Int>()
        for (token in tokens) {
            if ('-' in token) {
                val bounds = token.split('-')
                if (bounds.size != 2 || bounds[0].isEmpty() || bounds[1].isEmpty()) {
                    return BatchParseResult.Error(BatchParseError.INVALID_TOKEN)
                }
                val start = bounds[0].toIntOrNull()
                    ?: return BatchParseResult.Error(BatchParseError.INVALID_TOKEN)
                val end = bounds[1].toIntOrNull()
                    ?: return BatchParseResult.Error(BatchParseError.INVALID_TOKEN)
                if (start > end) {
                    return BatchParseResult.Error(BatchParseError.INVALID_RANGE)
                }
                if (start < 1 || end > maxBatch) {
                    return BatchParseResult.Error(BatchParseError.OUT_OF_RANGE)
                }
                for (i in start..end) {
                    selected.add(i)
                }
            } else {
                val num = token.toIntOrNull()
                    ?: return BatchParseResult.Error(BatchParseError.INVALID_TOKEN)
                if (num < 1 || num > maxBatch) {
                    return BatchParseResult.Error(BatchParseError.OUT_OF_RANGE)
                }
                selected.add(num)
            }
        }
        return BatchParseResult.Success(selected.toList())
    }

    /** Formats batch numbers compactly (e.g. `[1, 2, 3, 5, 7]` -> `"1-3, 5, 7"`). */
    fun formatBatchSelection(batches: Collection<Int>): String {
        val sorted = batches.toSortedSet().toList()
        if (sorted.isEmpty()) return ""
        val parts = mutableListOf<String>()
        var rangeStart = sorted[0]
        var rangeEnd = sorted[0]
        for (i in 1 until sorted.size) {
            val cur = sorted[i]
            if (cur == rangeEnd + 1) {
                rangeEnd = cur
            } else {
                appendRange(parts, rangeStart, rangeEnd)
                rangeStart = cur
                rangeEnd = cur
            }
        }
        appendRange(parts, rangeStart, rangeEnd)
        return parts.joinToString(", ")
    }

    private fun appendRange(out: MutableList<String>, start: Int, end: Int) {
        when {
            start == end -> out.add(start.toString())
            end == start + 1 -> {
                out.add(start.toString())
                out.add(end.toString())
            }
            else -> out.add("$start-$end")
        }
    }
}
