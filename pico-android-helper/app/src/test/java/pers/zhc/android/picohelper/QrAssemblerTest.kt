package pers.zhc.android.picohelper

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class QrAssemblerTest {

    private fun buildChunks(
        magic: String,
        rawBytes: ByteArray,
        chunkByteSize: Int,
        overrideSha16: String? = null,
    ): List<String> {
        val sha16 = overrideSha16 ?: QrAssembler.sha16Upper(rawBytes)
        val hex = QrAssembler.bytesToUpperHex(rawBytes)
        val hexChunkSize = chunkByteSize * 2
        val parts = hex.chunked(hexChunkSize)
        val total = parts.size
        return parts.mapIndexed { idx, part ->
            "$magic${idx + 1}/$total/$sha16/$part"
        }
    }

    @Test
    fun btc1MultiChunkOutOfOrderAndDuplicate() {
        val raw = ByteArray(250) { ((it * 37 + 11) and 0xFF).toByte() }
        val expectedHex = QrAssembler.bytesToUpperHex(raw)
        val expectedSha = QrAssembler.sha16Upper(raw)
        val qrChunks = buildChunks("BTC1", raw, chunkByteSize = 100)
        assertEquals(3, qrChunks.size)

        val assembler = QrAssembler()
        assertFalse(assembler.hasProgress())
        assertNull(assembler.nextMissingIndex())

        // Scan chunk 3 first (out of order)
        val r1 = assembler.addScanned(qrChunks[2])
        assertEquals(QrAssembler.ScanResult.Accepted(3, 1, 3), r1)
        assertEquals(QrAssembler.QrMagic.TX, assembler.magic)
        assertEquals(3, assembler.totalChunks)
        assertEquals(1, assembler.nextMissingIndex())
        assertEquals(listOf(1, 2), assembler.missingIndices())

        // Scan chunk 3 again in lowercase -> accepted as Duplicate, not error
        val rDup = assembler.addScanned(qrChunks[2].replace(expectedSha, expectedSha.lowercase()))
        assertEquals(QrAssembler.ScanResult.Duplicate(3, 1, 3), rDup)
        assertEquals(1, assembler.receivedCount)

        // Scan chunk 1
        val r2 = assembler.addScanned(qrChunks[0])
        assertEquals(QrAssembler.ScanResult.Accepted(1, 2, 3), r2)
        assertEquals(2, assembler.nextMissingIndex())
        assertEquals(listOf(2), assembler.missingIndices())

        // Scan final chunk 2 -> completed & verified, yields raw UPPER_HEX with no prefix
        val r3 = assembler.addScanned(qrChunks[1])
        assertTrue(r3 is QrAssembler.ScanResult.Completed)
        val completed = r3 as QrAssembler.ScanResult.Completed
        assertEquals(QrAssembler.QrMagic.TX, completed.magic)
        assertEquals(expectedHex, completed.payload)
        assertEquals(expectedSha, completed.checksum)
        assertEquals(3, completed.totalChunks)
        assertEquals(raw.size, completed.rawByteCount)
        assertTrue(assembler.isFinished)
        assertFalse(assembler.isFailed)
        assertEquals(completed, assembler.verifiedResult)
    }

    @Test
    fun btcp1SingleChunkYieldsPrefixedPayload() {
        val raw = byteArrayOf(0x01, 0x02, 0xAB.toByte(), 0xCD.toByte(), 0xEF.toByte())
        val expectedHex = QrAssembler.bytesToUpperHex(raw)
        val qrChunks = buildChunks("BTCP1", raw, chunkByteSize = 100)
        assertEquals(1, qrChunks.size)

        val assembler = QrAssembler()
        val result = assembler.addScanned(qrChunks[0])
        assertTrue(result is QrAssembler.ScanResult.Completed)
        val completed = result as QrAssembler.ScanResult.Completed
        assertEquals(QrAssembler.QrMagic.PATCH, completed.magic)
        assertEquals("BTCP1:$expectedHex", completed.payload)
        assertEquals(raw.size, completed.rawByteCount)
    }

    @Test
    fun btcp1MultiChunkOutOfOrder() {
        val raw = ByteArray(140) { (it xor 0x5A).toByte() }
        val expectedHex = QrAssembler.bytesToUpperHex(raw)
        val qrChunks = buildChunks("BTCP1", raw, chunkByteSize = 60)
        assertEquals(3, qrChunks.size)

        val assembler = QrAssembler()
        assertTrue(assembler.addScanned(qrChunks[1]) is QrAssembler.ScanResult.Accepted)
        assertTrue(assembler.addScanned(qrChunks[2]) is QrAssembler.ScanResult.Accepted)
        val finalResult = assembler.addScanned(qrChunks[0])
        assertTrue(finalResult is QrAssembler.ScanResult.Completed)
        assertEquals("BTCP1:$expectedHex", (finalResult as QrAssembler.ScanResult.Completed).payload)
    }

    @Test
    fun rejectsMagicMismatchWithoutCorruptingProgress() {
        val raw = ByteArray(40) { it.toByte() }
        val txChunks = buildChunks("BTC1", raw, chunkByteSize = 20)
        val patchChunks = buildChunks("BTCP1", raw, chunkByteSize = 20)

        val assembler = QrAssembler()
        assertEquals(QrAssembler.ScanResult.Accepted(1, 1, 2), assembler.addScanned(txChunks[0]))

        val mismatch = assembler.addScanned(patchChunks[1])
        assertEquals(
            QrAssembler.ScanResult.MagicMismatch(QrAssembler.QrMagic.TX, QrAssembler.QrMagic.PATCH),
            mismatch,
        )
        assertEquals(1, assembler.receivedCount)

        // Valid second chunk still completes cleanly
        assertTrue(assembler.addScanned(txChunks[1]) is QrAssembler.ScanResult.Completed)
    }

    @Test
    fun rejectsTotalMismatchChecksumMismatchAndConflict() {
        val raw = ByteArray(40) { (it + 1).toByte() }
        val sha = QrAssembler.sha16Upper(raw)
        val chunk1 = "BTC11/2/$sha/01020304"

        val assembler = QrAssembler()
        assertEquals(QrAssembler.ScanResult.Accepted(1, 1, 2), assembler.addScanned(chunk1))

        // Total mismatch
        assertEquals(
            QrAssembler.ScanResult.TotalMismatch(expected = 2, actual = 3),
            assembler.addScanned("BTC12/3/$sha/05060708"),
        )

        // Checksum mismatch
        val wrongSha = "0000000000000000"
        assertEquals(
            QrAssembler.ScanResult.ChecksumMismatch,
            assembler.addScanned("BTC12/2/$wrongSha/05060708"),
        )

        // Conflict on chunk 1 with different hex data
        assertEquals(
            QrAssembler.ScanResult.ChunkConflict(1),
            assembler.addScanned("BTC11/2/$sha/FFFF0000"),
        )
    }

    @Test
    fun detectsBadFinalChecksum() {
        val raw = byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())
        val realSha = QrAssembler.sha16Upper(raw)
        val badSha = "1122334455667788"
        val qrChunks = buildChunks("BTC1", raw, chunkByteSize = 2, overrideSha16 = badSha)

        val assembler = QrAssembler()
        assertEquals(QrAssembler.ScanResult.Accepted(1, 1, 2), assembler.addScanned(qrChunks[0]))
        val result = assembler.addScanned(qrChunks[1])
        assertEquals(QrAssembler.ScanResult.VerificationFailed(badSha, realSha), result)
        assertTrue(assembler.isFinished)
        assertTrue(assembler.isFailed)
        assertNull(assembler.verifiedResult)
    }

    @Test
    fun rejectsInvalidQrFormats() {
        val validSha = "0123456789ABCDEF"
        val invalidSamples = listOf(
            "",
            "hello world",
            "BTC21/1/$validSha/AABB",
            "BTC10/1/$validSha/AABB",
            "BTC12/1/$validSha/AABB",
            "BTC11/0/$validSha/AABB",
            "BTC1+1/2/$validSha/AABB",
            "BTC11/2/SHORT/$validSha",
            "BTC11/2/GGGGGGGGGGGGGGGG/AABB",
            "BTC11/2/$validSha/",
            "BTC11/2/$validSha/AAB", // odd hex length
            "BTC11/2/$validSha/ZZZZ",
            "BTC11/2/$validSha/AA/BB",
        )

        val assembler = QrAssembler()
        for (sample in invalidSamples) {
            assertEquals("Expected InvalidFormat for '$sample'", QrAssembler.ScanResult.InvalidFormat, assembler.addScanned(sample))
        }
        assertFalse(assembler.hasProgress())
    }

    @Test
    fun resetAndSnapshotRestore() {
        val raw = ByteArray(60) { (it * 3).toByte() }
        val qrChunks = buildChunks("BTC1", raw, chunkByteSize = 20)

        val assembler = QrAssembler()
        assembler.addScanned(qrChunks[0])
        assembler.addScanned(qrChunks[2])
        val snap = assembler.snapshot()

        assembler.reset()
        assertFalse(assembler.hasProgress())
        assertEquals(0, assembler.receivedCount)
        assertNull(assembler.magic)
        assertNull(assembler.totalChunks)

        val restored = QrAssembler()
        restored.restore(snap)
        assertEquals(setOf(1, 3), restored.receivedIndices)
        assertEquals(2, restored.nextMissingIndex())
        val completed = restored.addScanned(qrChunks[1])
        assertTrue(completed is QrAssembler.ScanResult.Completed)
        assertEquals(QrAssembler.bytesToUpperHex(raw), (completed as QrAssembler.ScanResult.Completed).payload)
    }

    @Test
    fun sha16MatchesStandardSha256() {
        val data = "abc".toByteArray(Charsets.UTF_8)
        val expected = MessageDigest.getInstance("SHA-256")
            .digest(data)
            .take(8)
            .joinToString("") { "%02X".format(it.toInt() and 0xFF) }
        assertEquals("BA7816BF8F01CFEA", expected)
        assertEquals(expected, QrAssembler.sha16Upper(data))
        assertEquals("BA7816BF 8F01CFEA", QrAssembler.formatSha16Grouped(expected))
    }
}
