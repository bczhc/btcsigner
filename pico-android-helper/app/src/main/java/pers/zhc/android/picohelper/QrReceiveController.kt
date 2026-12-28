package pers.zhc.android.picohelper

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import androidx.annotation.AttrRes
import androidx.annotation.ColorRes
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.chip.Chip
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import pers.zhc.android.picohelper.databinding.DialogQrPreviewBinding
import pers.zhc.android.picohelper.databinding.TabQrReceiveBinding

/**
 * UI controller for Tab 1 (扫码接收): drives multi-chunk QR scanning (`BTC1` / `BTCP1`),
 * visual chunk progress chips, verified payload display, copy/share, and QR dialog preview.
 */
class QrReceiveController(
    private val activity: AppCompatActivity,
    private val binding: TabQrReceiveBinding,
    private val launchScanner: (QrScannerActivity.Request) -> Unit,
    private val showSnackbar: (String) -> Unit,
    private val onSubtitleChanged: () -> Unit,
) {
    private val assembler = QrAssembler()
    private val handler = Handler(Looper.getMainLooper())

    private var lastSubtitle: String? = null
    private var lastIsError: Boolean = false
    private var copiedState: Boolean = false
    private var activeDialog: AlertDialog? = null

    private val relaunchRunnable = Runnable {
        if (!activity.isFinishing && !activity.isDestroyed) {
            launchScanner(makeScanRequest())
        }
    }

    init {
        binding.scanButton.setOnClickListener {
            if (assembler.isFinished) {
                reset(silent = true)
            }
            startScan()
        }
        binding.resetButton.setOnClickListener {
            reset(silent = false)
        }
        binding.copyButton.setOnClickListener { copyResult() }
        binding.shareButton.setOnClickListener { shareResult() }
        binding.showQrButton.setOnClickListener { showQrDialog() }

        render(notifySubtitle = false)
    }

    fun toolbarSubtitle(): String {
        val total = assembler.totalChunks
        return if (total != null && !assembler.isFinished) {
            activity.getString(R.string.toolbar_subtitle_qr_progress, assembler.receivedCount, total)
        } else {
            activity.getString(R.string.toolbar_subtitle_qr)
        }
    }

    fun onScanResult(content: String?) {
        if (content == null) {
            lastIsError = false
            lastSubtitle = if (assembler.hasProgress() && !assembler.isFinished) {
                activity.getString(R.string.qr_status_cancelled)
            } else {
                activity.getString(R.string.qr_status_cancelled_idle)
            }
            render()
            return
        }

        copiedState = false
        when (val result = assembler.addScanned(content)) {
            is QrAssembler.ScanResult.Accepted -> {
                lastIsError = false
                lastSubtitle = activity.getString(
                    R.string.qr_status_scanned,
                    result.index,
                    result.receivedCount,
                    result.total,
                )
                render()
                scheduleRelaunch()
            }

            is QrAssembler.ScanResult.Duplicate -> {
                lastIsError = false
                lastSubtitle = activity.getString(R.string.qr_status_duplicate, result.index)
                render()
                scheduleRelaunch()
            }

            is QrAssembler.ScanResult.Completed -> {
                lastIsError = false
                lastSubtitle = activity.getString(
                    if (result.magic == QrAssembler.QrMagic.PATCH) {
                        R.string.qr_status_verified_patch
                    } else {
                        R.string.qr_status_verified_tx
                    },
                    result.totalChunks,
                    result.rawByteCount,
                )
                render()
                showSnackbar(
                    activity.getString(
                        if (result.magic == QrAssembler.QrMagic.PATCH) {
                            R.string.qr_title_verified_patch
                        } else {
                            R.string.qr_title_verified_tx
                        }
                    )
                )
            }

            is QrAssembler.ScanResult.VerificationFailed -> {
                lastIsError = true
                lastSubtitle = activity.getString(
                    R.string.qr_error_verification_failed,
                    result.expectedChecksum,
                    result.computedChecksum,
                )
                render()
                showSnackbar(lastSubtitle!!)
            }

            is QrAssembler.ScanResult.InvalidFormat -> {
                handleScanError(activity.getString(R.string.qr_error_invalid))
            }

            is QrAssembler.ScanResult.MagicMismatch -> {
                handleScanError(activity.getString(R.string.qr_error_magic_mismatch))
            }

            is QrAssembler.ScanResult.TotalMismatch -> {
                handleScanError(
                    activity.getString(
                        R.string.qr_error_total_mismatch,
                        result.actual,
                        result.expected,
                    )
                )
            }

            is QrAssembler.ScanResult.ChecksumMismatch -> {
                handleScanError(activity.getString(R.string.qr_error_checksum_mismatch))
            }

            is QrAssembler.ScanResult.ChunkConflict -> {
                handleScanError(activity.getString(R.string.qr_error_conflict, result.index))
            }
        }
    }

    fun onDestroy() {
        handler.removeCallbacks(relaunchRunnable)
        activeDialog?.dismiss()
        activeDialog = null
    }

    fun saveState(outState: Bundle) {
        val snap = assembler.snapshot()
        outState.putString(KEY_MAGIC, snap.magic?.name)
        outState.putInt(KEY_TOTAL, snap.totalChunks ?: -1)
        outState.putString(KEY_CHECKSUM, snap.expectedChecksum)
        outState.putBoolean(KEY_FINISHED, snap.isFinished)
        outState.putBoolean(KEY_FAILED, snap.isFailed)
        outState.putIntArray(KEY_CHUNK_INDICES, snap.chunks.keys.toIntArray())
        outState.putStringArray(KEY_CHUNK_HEXES, snap.chunks.values.toTypedArray())
        outState.putString(KEY_LAST_SUBTITLE, lastSubtitle)
        outState.putBoolean(KEY_LAST_IS_ERROR, lastIsError)
        val verified = snap.verifiedResult
        if (verified != null) {
            outState.putString(KEY_VERIFIED_PAYLOAD, verified.payload)
            outState.putString(KEY_VERIFIED_CHECKSUM, verified.checksum)
            outState.putInt(KEY_VERIFIED_RAW_BYTES, verified.rawByteCount)
        }
    }

    fun restoreState(savedState: Bundle) {
        val magicName = savedState.getString(KEY_MAGIC)
        val magic = magicName?.let { runCatching { QrAssembler.QrMagic.valueOf(it) }.getOrNull() }
        val totalRaw = savedState.getInt(KEY_TOTAL, -1)
        val total = if (totalRaw > 0) totalRaw else null
        val checksum = savedState.getString(KEY_CHECKSUM)
        val isFinished = savedState.getBoolean(KEY_FINISHED, false)
        val isFailed = savedState.getBoolean(KEY_FAILED, false)
        val indices = savedState.getIntArray(KEY_CHUNK_INDICES) ?: IntArray(0)
        val hexes = savedState.getStringArray(KEY_CHUNK_HEXES) ?: emptyArray()
        val chunkMap = LinkedHashMap<Int, String>()
        for (i in indices.indices) {
            if (i < hexes.size) {
                chunkMap[indices[i]] = hexes[i]
            }
        }
        val verifiedPayload = savedState.getString(KEY_VERIFIED_PAYLOAD)
        val verifiedChecksum = savedState.getString(KEY_VERIFIED_CHECKSUM)
        val verifiedRawBytes = savedState.getInt(KEY_VERIFIED_RAW_BYTES, 0)
        val verified = if (
            magic != null && total != null && verifiedPayload != null && verifiedChecksum != null
        ) {
            QrAssembler.ScanResult.Completed(
                magic = magic,
                payload = verifiedPayload,
                checksum = verifiedChecksum,
                totalChunks = total,
                rawByteCount = verifiedRawBytes,
            )
        } else {
            null
        }

        assembler.restore(
            QrAssembler.Snapshot(
                magic = magic,
                totalChunks = total,
                expectedChecksum = checksum,
                chunks = chunkMap,
                isFinished = isFinished,
                isFailed = isFailed,
                verifiedResult = verified,
            )
        )
        lastSubtitle = savedState.getString(KEY_LAST_SUBTITLE)
        lastIsError = savedState.getBoolean(KEY_LAST_IS_ERROR, false)
        render()
    }

    private fun startScan() {
        handler.removeCallbacks(relaunchRunnable)
        launchScanner(makeScanRequest())
    }

    private fun scheduleRelaunch() {
        handler.removeCallbacks(relaunchRunnable)
        handler.postDelayed(relaunchRunnable, SCANNER_RELAUNCH_DELAY_MS)
    }

    private fun handleScanError(message: String) {
        handler.removeCallbacks(relaunchRunnable)
        lastIsError = true
        lastSubtitle = message
        render()
        showSnackbar(message)
    }

    private fun reset(silent: Boolean) {
        handler.removeCallbacks(relaunchRunnable)
        assembler.reset()
        lastSubtitle = null
        lastIsError = false
        copiedState = false
        render()
        if (!silent) {
            showSnackbar(activity.getString(R.string.msg_qr_reset))
        }
    }

    private fun copyResult() {
        val verified = assembler.verifiedResult ?: return
        val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(
            ClipData.newPlainText(
                activity.getString(R.string.clipboard_label_signed_tx),
                verified.payload,
            )
        )
        copiedState = true
        binding.copyButton.setText(R.string.action_copied)
        showSnackbar(activity.getString(R.string.msg_copied))
    }

    private fun shareResult() {
        val verified = assembler.verifiedResult ?: return
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, verified.payload)
        }
        val chooser = Intent.createChooser(
            sendIntent,
            activity.getString(R.string.share_chooser_title),
        )
        activity.startActivity(chooser)
    }

    private fun showQrDialog() {
        val verified = assembler.verifiedResult ?: return
        val bitmap = QrCodeRenderer.render(verified.payload)
        if (bitmap == null) {
            showSnackbar(activity.getString(R.string.qr_dialog_generate_failed))
            return
        }

        val dialogBinding = DialogQrPreviewBinding.inflate(LayoutInflater.from(activity))
        dialogBinding.qrPreviewImage.setImageBitmap(bitmap)
        val typeLabel = activity.getString(
            if (verified.magic == QrAssembler.QrMagic.PATCH) R.string.qr_type_patch else R.string.qr_type_tx
        )
        dialogBinding.qrPreviewMeta.text = activity.getString(
            R.string.qr_dialog_meta,
            typeLabel,
            verified.payload.length,
            QrAssembler.formatSha16Grouped(verified.checksum),
        )

        activeDialog?.dismiss()
        activeDialog = MaterialAlertDialogBuilder(activity)
            .setTitle(R.string.qr_dialog_title)
            .setView(dialogBinding.root)
            .setPositiveButton(R.string.qr_dialog_close, null)
            .show()
    }

    private fun makeScanRequest(): QrScannerActivity.Request {
        val total = assembler.totalChunks
        val title = if (total != null) {
            activity.getString(R.string.qr_scan_title_progress, assembler.receivedCount, total)
        } else {
            activity.getString(R.string.qr_scan_title_first)
        }
        val hint = if (total != null) {
            val next = assembler.nextMissingIndex()
            if (next != null) {
                activity.getString(R.string.qr_scan_prompt_next, next, total, assembler.receivedCount)
            } else {
                activity.getString(R.string.qr_scan_prompt_missing)
            }
        } else {
            activity.getString(R.string.qr_scan_prompt_first)
        }
        val badge = assembler.magic?.prefix

        return QrScannerActivity.Request(
            title = title,
            hint = hint,
            badge = badge,
        )
    }

    private fun render(notifySubtitle: Boolean = true) {
        val verified = assembler.verifiedResult
        val total = assembler.totalChunks
        val received = assembler.receivedCount

        // 1. Hero icon, title, subtitle, and progress indicator color
        when {
            verified != null -> {
                setStatusBadge(
                    bgColor = colorRes(R.color.status_success_container),
                    fgColor = colorRes(R.color.status_on_success_container),
                    iconRes = R.drawable.ic_check_circle,
                )
                binding.statusTitle.setText(
                    if (verified.magic == QrAssembler.QrMagic.PATCH) {
                        R.string.qr_title_verified_patch
                    } else {
                        R.string.qr_title_verified_tx
                    }
                )
                binding.statusSubtitle.text = lastSubtitle ?: activity.getString(
                    if (verified.magic == QrAssembler.QrMagic.PATCH) {
                        R.string.qr_status_verified_patch
                    } else {
                        R.string.qr_status_verified_tx
                    },
                    verified.totalChunks,
                    verified.rawByteCount,
                )
                binding.scanProgressBar.setIndicatorColor(colorRes(R.color.status_success))
            }

            assembler.isFailed -> {
                setStatusBadge(
                    bgColor = attrColor(com.google.android.material.R.attr.colorErrorContainer),
                    fgColor = attrColor(com.google.android.material.R.attr.colorOnErrorContainer),
                    iconRes = R.drawable.ic_warning,
                )
                binding.statusTitle.setText(R.string.qr_title_failed)
                binding.statusSubtitle.text = lastSubtitle.orEmpty()
                binding.scanProgressBar.setIndicatorColor(
                    attrColor(com.google.android.material.R.attr.colorError)
                )
            }

            total != null -> {
                if (lastIsError) {
                    setStatusBadge(
                        bgColor = attrColor(com.google.android.material.R.attr.colorErrorContainer),
                        fgColor = attrColor(com.google.android.material.R.attr.colorOnErrorContainer),
                        iconRes = R.drawable.ic_warning,
                    )
                } else {
                    setStatusBadge(
                        bgColor = attrColor(com.google.android.material.R.attr.colorSecondaryContainer),
                        fgColor = attrColor(com.google.android.material.R.attr.colorOnSecondaryContainer),
                        iconRes = R.drawable.ic_qr_scanner,
                    )
                }
                binding.statusTitle.text = activity.getString(
                    R.string.qr_title_scanning,
                    received,
                    total,
                )
                binding.statusSubtitle.text = lastSubtitle ?: activity.getString(R.string.qr_subtitle_idle)
                binding.scanProgressBar.setIndicatorColor(
                    attrColor(com.google.android.material.R.attr.colorPrimary)
                )
            }

            else -> {
                if (lastIsError) {
                    setStatusBadge(
                        bgColor = attrColor(com.google.android.material.R.attr.colorErrorContainer),
                        fgColor = attrColor(com.google.android.material.R.attr.colorOnErrorContainer),
                        iconRes = R.drawable.ic_warning,
                    )
                } else {
                    setStatusBadge(
                        bgColor = attrColor(com.google.android.material.R.attr.colorPrimaryContainer),
                        fgColor = attrColor(com.google.android.material.R.attr.colorOnPrimaryContainer),
                        iconRes = R.drawable.ic_qr_scanner,
                    )
                }
                binding.statusTitle.setText(R.string.qr_title_idle)
                binding.statusSubtitle.text = lastSubtitle ?: activity.getString(R.string.qr_subtitle_idle)
                binding.scanProgressBar.setIndicatorColor(
                    attrColor(com.google.android.material.R.attr.colorPrimary)
                )
            }
        }

        binding.statusSubtitle.setTextColor(
            if (lastIsError) {
                attrColor(com.google.android.material.R.attr.colorError)
            } else {
                attrColor(com.google.android.material.R.attr.colorOnSurfaceVariant)
            }
        )

        // 2. Magic type pill
        val magic = assembler.magic
        if (magic != null) {
            binding.typePillCard.visibility = View.VISIBLE
            if (magic == QrAssembler.QrMagic.PATCH) {
                binding.typePillText.setText(R.string.qr_type_patch)
                binding.typePillCard.setCardBackgroundColor(
                    attrColor(com.google.android.material.R.attr.colorTertiaryContainer)
                )
                binding.typePillText.setTextColor(
                    attrColor(com.google.android.material.R.attr.colorOnTertiaryContainer)
                )
            } else {
                binding.typePillText.setText(R.string.qr_type_tx)
                binding.typePillCard.setCardBackgroundColor(
                    attrColor(com.google.android.material.R.attr.colorPrimaryContainer)
                )
                binding.typePillText.setTextColor(
                    attrColor(com.google.android.material.R.attr.colorOnPrimaryContainer)
                )
            }
        } else {
            binding.typePillCard.visibility = View.GONE
        }

        // 3. Progress bar & chunk chips
        if (total != null && total > 0) {
            binding.scanProgressBar.max = total
            binding.scanProgressBar.setProgressCompat(received, true)
            val missing = assembler.missingIndices()
            binding.progressCaption.text = if (missing.isEmpty()) {
                activity.getString(R.string.qr_progress_complete, received, total)
            } else {
                val missingSummary = missing.joinToString(", ") { "#$it" }
                activity.getString(R.string.qr_progress_detail, received, total, missingSummary)
            }
            renderChunkChips(total, assembler.receivedIndices)
        } else {
            binding.scanProgressBar.max = 100
            binding.scanProgressBar.setProgressCompat(0, false)
            binding.progressCaption.setText(R.string.qr_progress_none)
            binding.chunkChipGroup.visibility = View.GONE
            binding.chunkChipGroup.removeAllViews()
        }

        // 4. Primary action buttons
        binding.scanButton.setText(
            when {
                assembler.isFinished -> R.string.qr_btn_rescan
                assembler.hasProgress() -> R.string.qr_btn_continue_scan
                else -> R.string.qr_btn_start_scan
            }
        )
        binding.resetButton.isEnabled = assembler.hasProgress() || lastSubtitle != null

        // 5. Monospace result card
        if (verified != null) {
            binding.resultHeader.setText(
                if (verified.magic == QrAssembler.QrMagic.PATCH) {
                    R.string.qr_result_header_patch
                } else {
                    R.string.qr_result_header_tx
                }
            )
            binding.verifiedShaBadge.visibility = View.VISIBLE
            binding.verifiedShaText.text = activity.getString(
                R.string.qr_sha_badge,
                QrAssembler.formatSha16Grouped(verified.checksum),
            )
            binding.resultText.text = verified.payload
            binding.resultText.setTextColor(attrColor(com.google.android.material.R.attr.colorOnSurface))
            binding.resultText.setTextIsSelectable(true)
            binding.copyButton.isEnabled = true
            binding.copyButton.setText(if (copiedState) R.string.action_copied else R.string.action_copy)
            binding.shareButton.isEnabled = true
            binding.showQrButton.isEnabled = true
        } else {
            binding.resultHeader.setText(R.string.qr_result_header)
            binding.verifiedShaBadge.visibility = View.GONE
            binding.resultText.setText(R.string.qr_result_placeholder)
            binding.resultText.setTextColor(
                attrColor(com.google.android.material.R.attr.colorOnSurfaceVariant)
            )
            binding.resultText.setTextIsSelectable(false)
            binding.copyButton.isEnabled = false
            binding.copyButton.setText(R.string.action_copy)
            binding.shareButton.isEnabled = false
            binding.showQrButton.isEnabled = false
        }

        if (notifySubtitle) {
            onSubtitleChanged()
        }
    }

    private fun renderChunkChips(total: Int, receivedIndices: Set<Int>) {
        val group = binding.chunkChipGroup
        group.visibility = View.VISIBLE
        val inflater = LayoutInflater.from(activity)

        val doneBg = ColorStateList.valueOf(colorRes(R.color.status_success_container))
        val doneFg = colorRes(R.color.status_on_success_container)
        val missingBg = ColorStateList.valueOf(
            attrColor(com.google.android.material.R.attr.colorSurfaceContainerLowest)
        )
        val missingFg = attrColor(com.google.android.material.R.attr.colorOnSurfaceVariant)
        val missingStroke = ColorStateList.valueOf(
            attrColor(com.google.android.material.R.attr.colorOutlineVariant)
        )
        val strokePx = activity.resources.displayMetrics.density

        if (group.childCount != total) {
            group.removeAllViews()
            for (i in 1..total) {
                val chip = inflater.inflate(R.layout.chip_chunk_status, group, false) as Chip
                group.addView(chip)
            }
        }

        for (i in 1..total) {
            val chip = group.getChildAt(i - 1) as Chip
            if (receivedIndices.contains(i)) {
                chip.text = activity.getString(R.string.qr_chunk_done, i)
                chip.chipBackgroundColor = doneBg
                chip.setTextColor(doneFg)
                chip.chipStrokeWidth = 0f
            } else {
                chip.text = activity.getString(R.string.qr_chunk_missing, i)
                chip.chipBackgroundColor = missingBg
                chip.setTextColor(missingFg)
                chip.chipStrokeColor = missingStroke
                chip.chipStrokeWidth = strokePx
            }
        }
    }

    private fun setStatusBadge(bgColor: Int, fgColor: Int, iconRes: Int) {
        binding.statusIconContainer.setCardBackgroundColor(bgColor)
        binding.statusIcon.setImageResource(iconRes)
        binding.statusIcon.imageTintList = ColorStateList.valueOf(fgColor)
    }

    private fun attrColor(@AttrRes attr: Int): Int =
        MaterialColors.getColor(binding.root, attr)

    private fun colorRes(@ColorRes resId: Int): Int =
        ContextCompat.getColor(activity, resId)

    companion object {
        private const val SCANNER_RELAUNCH_DELAY_MS = 600L

        private const val KEY_MAGIC = "qr_magic"
        private const val KEY_TOTAL = "qr_total"
        private const val KEY_CHECKSUM = "qr_checksum"
        private const val KEY_FINISHED = "qr_finished"
        private const val KEY_FAILED = "qr_failed"
        private const val KEY_CHUNK_INDICES = "qr_chunk_indices"
        private const val KEY_CHUNK_HEXES = "qr_chunk_hexes"
        private const val KEY_LAST_SUBTITLE = "qr_last_subtitle"
        private const val KEY_LAST_IS_ERROR = "qr_last_is_error"
        private const val KEY_VERIFIED_PAYLOAD = "qr_verified_payload"
        private const val KEY_VERIFIED_CHECKSUM = "qr_verified_checksum"
        private const val KEY_VERIFIED_RAW_BYTES = "qr_verified_raw_bytes"
    }
}
