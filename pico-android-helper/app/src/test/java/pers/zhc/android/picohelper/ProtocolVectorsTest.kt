package pers.zhc.android.picohelper

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Verifies Android's pure-Kotlin [IrProtocol] and [QrAssembler] against the exact same
 * shared golden vector file checked by Rust's `btcsigner-pico-app` tests.
 */
class ProtocolVectorsTest {

    private data class VectorSection(
        val kind: String,
        val name: String,
        val fields: Map<String, String>,
    )

    private fun locateVectorsFile(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        repeat(6) {
            if (dir != null) {
                val candidate = File(dir, "tests/vectors/pico_protocol_vectors.txt")
                if (candidate.isFile) return candidate
                dir = dir?.parentFile
            }
        }
        error("Could not locate shared tests/vectors/pico_protocol_vectors.txt from ${System.getProperty("user.dir")}")
    }

    private fun parseSections(text: String): List<VectorSection> {
        val sections = mutableListOf<VectorSection>()
        var curKind: String? = null
        var curName: String? = null
        var curFields = LinkedHashMap<String, String>()

        fun flush() {
            val k = curKind
            val n = curName
            if (k != null && n != null) {
                sections.add(VectorSection(k, n, curFields))
            }
            curKind = null
            curName = null
            curFields = LinkedHashMap()
        }

        for (raw in text.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            if (line.startsWith("[") && line.endsWith("]")) {
                flush()
                val header = line.substring(1, line.length - 1)
                val sep = header.indexOf(':')
                require(sep > 0) { "Malformed vector header: $header" }
                curKind = header.substring(0, sep)
                curName = header.substring(sep + 1)
            } else {
                val eq = line.indexOf('=')
                require(eq > 0) { "Malformed vector line: $line" }
                curFields[line.substring(0, eq).trim()] = line.substring(eq + 1).trim()
            }
        }
        flush()
        return sections
    }

    @Test
    fun androidIrAndQrMatchSharedGoldenVectors() {
        val sections = parseSections(locateVectorsFile().readText(Charsets.UTF_8))
        var irCount = 0
        var qrCount = 0

        for (sec in sections) {
            when (sec.kind) {
                "IR" -> {
                    irCount++
                    val payload = QrAssembler.hexToBytes(sec.fields.getValue("payload_hex"))
                    val expectedChunks = sec.fields.getValue("chunks").toInt()
                    assertEquals(sec.name, expectedChunks, IrProtocol.chunkCount(payload.size))
                    assertEquals(
                        sec.name,
                        sec.fields.getValue("pico_checksum"),
                        IrProtocol.picoChecksumDisplay(payload),
                    )

                    val frames = IrProtocol.buildAllFrames(payload)
                    assertEquals(sec.name, expectedChunks + 1, frames.size)
                    for (idx in frames.indices) {
                        val expectedFrameBytes = QrAssembler.hexToBytes(sec.fields.getValue("frame_$idx"))
                        assertArrayEquals(
                            "${sec.name} frame_$idx bytes",
                            expectedFrameBytes,
                            frames[idx].encodedBytes,
                        )
                        val necKey = "nec_$idx"
                        if (necKey in sec.fields) {
                            val expectedNec = sec.fields.getValue(necKey)
                                .split(',')
                                .map { it.trim().toInt() }
                                .toIntArray()
                            assertArrayEquals(
                                "${sec.name} $necKey pulses",
                                expectedNec,
                                frames[idx].necPattern,
                            )
                        }
                    }
                }

                "QR" -> {
                    qrCount++
                    val raw = QrAssembler.hexToBytes(sec.fields.getValue("payload_hex"))
                    val expectedSha = sec.fields.getValue("sha16")
                    val total = sec.fields.getValue("total").toInt()
                    val expectedResult = sec.fields.getValue("expected_result")
                    assertEquals(sec.name, expectedSha, QrAssembler.sha16Upper(raw))

                    val chunks = (1..total).map { i -> sec.fields.getValue("chunk_$i") }
                    // Verify reassembly both in-order and in reverse order.
                    for (ordered in listOf(chunks, chunks.reversed())) {
                        val assembler = QrAssembler()
                        var last: QrAssembler.ScanResult? = null
                        for (chunk in ordered) {
                            last = assembler.addScanned(chunk)
                        }
                        assertTrue("${sec.name} should complete", last is QrAssembler.ScanResult.Completed)
                        val completed = last as QrAssembler.ScanResult.Completed
                        assertEquals(sec.name, expectedResult, completed.payload)
                        assertEquals(sec.name, expectedSha, completed.checksum)
                        assertEquals(sec.name, raw.size, completed.rawByteCount)
                    }
                }

                else -> error("Unknown vector section kind: ${sec.kind}")
            }
        }

        assertTrue("Expected at least 5 IR vectors", irCount >= 5)
        assertTrue("Expected at least 5 QR vectors", qrCount >= 5)
    }
}
