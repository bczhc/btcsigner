package pers.zhc.android.picohelper

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.MessageDigest

class IrProtocolTest {

    @Test
    fun constantsMatchPicoFrameRxSpec() {
        assertEquals(38_000, IrProtocol.CARRIER_FREQUENCY_HZ)
        assertEquals(31, IrProtocol.CHUNK_SIZE)
        assertEquals(255, IrProtocol.MAX_CHUNKS)
        assertEquals(7905, IrProtocol.MAX_BYTES)
        assertEquals(100L, IrProtocol.DEFAULT_INTER_FRAME_MS)
        assertEquals(20L, IrProtocol.MIN_INTER_FRAME_MS)
    }

    @Test
    fun intervalValidationAndClampingEnforcesSafeFloor() {
        assertFalse(IrProtocol.isIntervalValid(0L))
        assertFalse(IrProtocol.isIntervalValid(5L))
        assertFalse(IrProtocol.isIntervalValid(19L))
        assertTrue(IrProtocol.isIntervalValid(20L))
        assertTrue(IrProtocol.isIntervalValid(100L))
        assertTrue(IrProtocol.isIntervalValid(5000L))
        assertFalse(IrProtocol.isIntervalValid(5001L))

        assertEquals(20L, IrProtocol.clampIntervalMs(0L))
        assertEquals(20L, IrProtocol.clampIntervalMs(-10L))
        assertEquals(100L, IrProtocol.clampIntervalMs(100L))
        assertEquals(5000L, IrProtocol.clampIntervalMs(9999L))
    }

    @Test
    fun minifyJsonPreservesKeyOrderAndStrings() {
        val pretty = "{\n  \"version\": 2,\n  \"msg\": \"hello   world \\\"quoted\\\"\",\n  \"in\": [\n    {\"outpointIndex\": 0}\n  ]\n}\n"
        val expected = "{\"version\":2,\"msg\":\"hello   world \\\"quoted\\\"\",\"in\":[{\"outpointIndex\":0}]}"
        assertEquals(expected, IrProtocol.minifyJsonIfFormatted(pretty))
        // Already compact returns null
        assertNull(IrProtocol.minifyJsonIfFormatted(expected))
        // Trailing newline alone is caught
        assertEquals(expected, IrProtocol.minifyJsonIfFormatted("$expected\n"))
        // Non-JSON or unbalanced input returns null
        assertNull(IrProtocol.minifyJsonIfFormatted("not json"))
        assertNull(IrProtocol.minifyJsonIfFormatted("{\"a\":1}{\"b\":2}"))
        assertNull(IrProtocol.minifyJsonIfFormatted("{\"a\":[1,2}"))
    }

    @Test
    fun chunkCountBoundaries() {
        assertEquals(0, IrProtocol.chunkCount(0))
        assertEquals(1, IrProtocol.chunkCount(1))
        assertEquals(1, IrProtocol.chunkCount(31))
        assertEquals(2, IrProtocol.chunkCount(32))
        assertEquals(2, IrProtocol.chunkCount(62))
        assertEquals(255, IrProtocol.chunkCount(7905))
        assertEquals(256, IrProtocol.chunkCount(7906))
    }

    @Test
    fun headerAndDataFrameEncodingWithSha256Checksum() {
        val payload = "0123456789abcdefghijklmnopqrstuvwxyzABCDEF".toByteArray(Charsets.UTF_8)
        assertEquals(42, payload.size)

        val frames = IrProtocol.buildAllFrames(payload)
        assertEquals(3, frames.size) // seq=0 header + 2 data chunks

        // Verify header frame (seq = 0, data = [2])
        val header = frames[0]
        assertEquals(0, header.seq)
        assertTrue(header.isHeader)
        assertArrayEquals(byteArrayOf(2), header.data)
        assertEquals(6, header.encodedBytes.size)
        val expectedHeaderBody = byteArrayOf(0, 2)
        val expectedHeaderHash = MessageDigest.getInstance("SHA-256")
            .digest(expectedHeaderBody)
            .copyOfRange(0, 4)
        assertArrayEquals(expectedHeaderBody + expectedHeaderHash, header.encodedBytes)

        // Verify data frame 1 (31 bytes)
        val frame1 = frames[1]
        assertEquals(1, frame1.seq)
        assertEquals(31, frame1.data.size)
        assertArrayEquals(payload.copyOfRange(0, 31), frame1.data)
        assertEquals(1 + 31 + 4, frame1.encodedBytes.size)
        val body1 = byteArrayOf(1) + frame1.data
        val hash1 = MessageDigest.getInstance("SHA-256").digest(body1).copyOfRange(0, 4)
        assertArrayEquals(body1 + hash1, frame1.encodedBytes)

        // Verify data frame 2 (remaining 11 bytes)
        val frame2 = frames[2]
        assertEquals(2, frame2.seq)
        assertEquals(11, frame2.data.size)
        assertArrayEquals(payload.copyOfRange(31, 42), frame2.data)
        val body2 = byteArrayOf(2) + frame2.data
        val hash2 = MessageDigest.getInstance("SHA-256").digest(body2).copyOfRange(0, 4)
        assertArrayEquals(body2 + hash2, frame2.encodedBytes)
    }

    @Test
    fun buildAllFramesRejectsEmptyAndOversizePayloads() {
        try {
            IrProtocol.buildAllFrames(ByteArray(0))
            fail("Expected IllegalArgumentException for empty payload")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // Exact max size succeeds
        val maxFrames = IrProtocol.buildAllFrames(ByteArray(IrProtocol.MAX_BYTES) { 0x41 })
        assertEquals(256, maxFrames.size) // 1 header + 255 data frames
        assertEquals(255.toByte(), maxFrames[0].data[0])
        assertEquals(255, maxFrames.last().seq)

        // 1 byte over max fails
        try {
            IrProtocol.buildAllFrames(ByteArray(IrProtocol.MAX_BYTES + 1) { 0x41 })
            fail("Expected IllegalArgumentException for oversize payload")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun necPatternLsbFirstBitOrderAndStopBit() {
        // 0xA5 = 1010_0101b -> LSB-first bits: 1, 0, 1, 0, 0, 1, 0, 1
        // 0x80 = 1000_0000b -> LSB-first bits: 0, 0, 0, 0, 0, 0, 0, 1
        val input = byteArrayOf(0xA5.toByte(), 0x80.toByte())
        val pattern = IrProtocol.buildNecPattern(input)

        val expected = intArrayOf(
            9000, 4500,
            // 0xA5 LSB-first: 1, 0, 1, 0, 0, 1, 0, 1
            560, 1690,
            560, 560,
            560, 1690,
            560, 560,
            560, 560,
            560, 1690,
            560, 560,
            560, 1690,
            // 0x80 LSB-first: 0, 0, 0, 0, 0, 0, 0, 1
            560, 560,
            560, 560,
            560, 560,
            560, 560,
            560, 560,
            560, 560,
            560, 560,
            560, 1690,
            // stop bit + trailing space
            560, 560,
        )
        assertArrayEquals(expected, pattern)
    }

    @Test
    fun necRoundTripMatchesPicoDecoder() {
        val message = """{"version":2,"input":[{"txid":"abcd"}],"out":[{"amount":10000}]}"""
            .toByteArray(Charsets.UTF_8)
        val frames = IrProtocol.buildAllFrames(message)

        // Decode every frame back from its raw NEC microsecond pulses (LSB-first)
        val decodedFrames = frames.map { decodeNecPattern(it.necPattern) }
        val header = decodedFrames[0]
        assertEquals(0, header[0].toInt() and 0xFF)
        val total = header[1].toInt() and 0xFF
        assertEquals(IrProtocol.chunkCount(message.size), total)

        val reassembled = mutableListOf<Byte>()
        for (idx in 1..total) {
            val rawFrame = decodedFrames[idx]
            val body = rawFrame.copyOfRange(0, rawFrame.size - 4)
            val checksum = rawFrame.copyOfRange(rawFrame.size - 4, rawFrame.size)
            assertArrayEquals(IrProtocol.sha256(body).copyOfRange(0, 4), checksum)
            assertEquals(idx, body[0].toInt() and 0xFF)
            for (b in body.copyOfRange(1, body.size)) {
                reassembled.add(b)
            }
        }
        assertArrayEquals(message, reassembled.toByteArray())
    }

    @Test
    fun picoChecksumDisplayMatchesTxChecksumScreen() {
        val data = "abc".toByteArray(Charsets.UTF_8)
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            IrProtocol.sha256Hex(data),
        )
        assertEquals("ba7816bf 8f01cfea", IrProtocol.picoChecksumDisplay(data))
    }

    @Test
    fun buildResendFramesWithAndWithoutHeader() {
        val payload = ByteArray(100) { it.toByte() } // 4 chunks (31, 31, 31, 7)

        val onlyBatches = IrProtocol.buildResendFrames(payload, listOf(4, 2, 2), includeHeader = false)
        assertEquals(listOf(2, 4), onlyBatches.map { it.seq })

        val withHeader = IrProtocol.buildResendFrames(payload, listOf(3, 1), includeHeader = true)
        assertEquals(listOf(0, 1, 3), withHeader.map { it.seq })
        assertEquals(4.toByte(), withHeader[0].data[0])

        val headerOnly = IrProtocol.buildResendFrames(payload, emptyList(), includeHeader = true)
        assertEquals(listOf(0), headerOnly.map { it.seq })
    }

    @Test
    fun parseBatchSelectionValidCases() {
        assertEquals(
            IrProtocol.BatchParseResult.Success(listOf(2, 5, 7)),
            IrProtocol.parseBatchSelection("2, 5, 7", maxBatch = 10),
        )
        assertEquals(
            IrProtocol.BatchParseResult.Success(listOf(1, 2, 3, 6)),
            IrProtocol.parseBatchSelection("1-3, 6", maxBatch = 10),
        )
        assertEquals(
            IrProtocol.BatchParseResult.Success(listOf(2, 4, 5, 7)),
            IrProtocol.parseBatchSelection(" 7，2、4 - 5 ", maxBatch = 10),
        )
        assertEquals(
            IrProtocol.BatchParseResult.Success(listOf(1, 2, 3)),
            IrProtocol.parseBatchSelection("3 1~3 2", maxBatch = 10),
        )
    }

    @Test
    fun parseBatchSelectionErrorCases() {
        assertEquals(
            IrProtocol.BatchParseResult.Error(IrProtocol.BatchParseError.EMPTY),
            IrProtocol.parseBatchSelection("  ,  ", maxBatch = 10),
        )
        assertEquals(
            IrProtocol.BatchParseResult.Error(IrProtocol.BatchParseError.INVALID_TOKEN),
            IrProtocol.parseBatchSelection("1, abc", maxBatch = 10),
        )
        assertEquals(
            IrProtocol.BatchParseResult.Error(IrProtocol.BatchParseError.INVALID_TOKEN),
            IrProtocol.parseBatchSelection("1-2-3", maxBatch = 10),
        )
        assertEquals(
            IrProtocol.BatchParseResult.Error(IrProtocol.BatchParseError.INVALID_RANGE),
            IrProtocol.parseBatchSelection("5-2", maxBatch = 10),
        )
        assertEquals(
            IrProtocol.BatchParseResult.Error(IrProtocol.BatchParseError.OUT_OF_RANGE),
            IrProtocol.parseBatchSelection("0, 2", maxBatch = 10),
        )
        assertEquals(
            IrProtocol.BatchParseResult.Error(IrProtocol.BatchParseError.OUT_OF_RANGE),
            IrProtocol.parseBatchSelection("8-11", maxBatch = 10),
        )
    }

    @Test
    fun formatBatchSelectionCompactsRanges() {
        assertEquals("", IrProtocol.formatBatchSelection(emptyList()))
        assertEquals("2, 5, 7", IrProtocol.formatBatchSelection(listOf(7, 2, 5)))
        assertEquals("1-3, 5, 7, 8", IrProtocol.formatBatchSelection(listOf(1, 2, 3, 5, 7, 8)))
        assertEquals("1-5", IrProtocol.formatBatchSelection(listOf(5, 3, 1, 2, 4)))
    }

    private fun decodeNecPattern(pattern: IntArray): ByteArray {
        assertEquals(9000, pattern[0])
        assertEquals(4500, pattern[1])
        assertEquals(560, pattern[pattern.size - 2])
        assertEquals(560, pattern[pattern.size - 1])
        val bitPairs = (pattern.size - 4) / 2
        assertEquals(0, bitPairs % 8)
        val out = ByteArray(bitPairs / 8)
        var pos = 2
        for (byteIdx in out.indices) {
            var value = 0
            for (bitIdx in 0 until 8) {
                assertEquals(560, pattern[pos++])
                val space = pattern[pos++]
                val bit = when (space) {
                    560 -> 0
                    1690 -> 1
                    else -> throw AssertionError("Unexpected NEC space: $space")
                }
                value = value or (bit shl bitIdx)
            }
            out[byteIdx] = value.toByte()
        }
        return out
    }
}
