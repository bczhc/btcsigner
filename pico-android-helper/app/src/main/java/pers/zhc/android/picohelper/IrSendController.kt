package pers.zhc.android.picohelper

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.res.ColorStateList
import android.hardware.ConsumerIrManager
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.annotation.AttrRes
import androidx.annotation.ColorRes
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.chip.Chip
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import pers.zhc.android.picohelper.databinding.DialogResendBatchesBinding
import pers.zhc.android.picohelper.databinding.TabIrSendBinding
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * UI controller for Tab 2 (红外发送): manages unsigned TX JSON input, live Pico TX CHECKSUM
 * preview, frame-interval presets, full send & targeted batch resend, and cancellable IR tx.
 */
class IrSendController(
    private val activity: AppCompatActivity,
    private val binding: TabIrSendBinding,
    private val launchQrScanner: (QrScannerActivity.Request) -> Unit,
    private val showSnackbar: (String) -> Unit,
    private val onSubtitleChanged: () -> Unit,
) {
    private val cancelFlag = AtomicBoolean(false)
    @Volatile
    private var sendThread: Thread? = null
    private var isSending: Boolean = false
    private var sendingSentFrames: Int = 0
    private var sendingTotalFrames: Int = 0

    private var fullShaExpanded: Boolean = false
    private var syncingInterval: Boolean = false
    private var currentFullSha: String = ""
    private var pendingMinifiedJson: String? = null
    private var activeDialog: AlertDialog? = null

    init {
        refreshHardwareStatus()
        setupQuickActions()
        setupPayloadWatcher()
        setupShaControls()
        setupIntervalControls()
        setupSendControls()
        updatePayloadInfo()
    }

    fun refreshHardwareStatus() {
        val hasIr = getIrManager()?.hasIrEmitter() == true
        if (hasIr) {
            val bg = colorRes(R.color.status_success_container)
            val fg = colorRes(R.color.status_on_success_container)
            binding.irHardwarePill.setCardBackgroundColor(bg)
            binding.irHardwareIcon.setImageResource(R.drawable.ic_check_circle)
            binding.irHardwareIcon.imageTintList = ColorStateList.valueOf(fg)
            binding.irHardwareText.setText(R.string.ir_hw_ready)
            binding.irHardwareText.setTextColor(fg)
        } else {
            val bg = colorRes(R.color.status_warning_container)
            val fg = colorRes(R.color.status_on_warning_container)
            binding.irHardwarePill.setCardBackgroundColor(bg)
            binding.irHardwareIcon.setImageResource(R.drawable.ic_warning)
            binding.irHardwareIcon.imageTintList = ColorStateList.valueOf(fg)
            binding.irHardwareText.setText(R.string.ir_hw_missing)
            binding.irHardwareText.setTextColor(fg)
        }
    }

    fun toolbarSubtitle(): String =
        if (isSending && sendingTotalFrames > 0) {
            activity.getString(
                R.string.toolbar_subtitle_ir_sending,
                sendingSentFrames,
                sendingTotalFrames,
            )
        } else {
            activity.getString(R.string.toolbar_subtitle_ir)
        }

    fun onQrInputScanned(content: String?) {
        if (content == null) return
        binding.payloadInput.setText(content)
        binding.payloadInput.setSelection(content.length)
        val bytes = content.toByteArray(Charsets.UTF_8)
        val chunks = IrProtocol.chunkCount(bytes.size)
        showSnackbar(activity.getString(R.string.ir_msg_scanned_bytes, bytes.size, chunks))
    }

    fun saveState(outState: Bundle) {
        outState.putString(KEY_PAYLOAD, binding.payloadInput.text?.toString().orEmpty())
        outState.putString(KEY_INTERVAL, binding.intervalInput.text?.toString().orEmpty())
        outState.putBoolean(KEY_FULL_SHA_EXPANDED, fullShaExpanded)
    }

    fun restoreState(savedState: Bundle) {
        savedState.getString(KEY_PAYLOAD)?.let { binding.payloadInput.setText(it) }
        savedState.getString(KEY_INTERVAL)?.takeIf { it.isNotEmpty() }?.let {
            binding.intervalInput.setText(it)
        }
        fullShaExpanded = savedState.getBoolean(KEY_FULL_SHA_EXPANDED, false)
        applyFullShaExpandedUi()
        updatePayloadInfo()
    }

    fun onDestroy() {
        cancelSending()
        activeDialog?.dismiss()
        activeDialog = null
    }

    private fun setupQuickActions() {
        binding.scanQrInputButton.setOnClickListener {
            if (isSending) return@setOnClickListener
            launchQrScanner(
                QrScannerActivity.Request(
                    title = activity.getString(R.string.ir_scan_title),
                    hint = activity.getString(R.string.ir_scan_prompt),
                    subHint = activity.getString(R.string.ir_scan_subhint),
                )
            )
        }

        binding.pasteButton.setOnClickListener {
            if (isSending) return@setOnClickListener
            val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = clipboard.primaryClip
            val text = if (clip != null && clip.itemCount > 0) {
                clip.getItemAt(0).coerceToText(activity)?.toString()
            } else {
                null
            }
            if (text.isNullOrEmpty()) {
                showSnackbar(activity.getString(R.string.ir_msg_clipboard_empty))
            } else {
                binding.payloadInput.setText(text)
                binding.payloadInput.setSelection(text.length)
                val byteLen = text.toByteArray(Charsets.UTF_8).size
                showSnackbar(activity.getString(R.string.ir_msg_pasted, byteLen))
            }
        }

        binding.clearButton.setOnClickListener {
            if (isSending) return@setOnClickListener
            binding.payloadInput.setText("")
            binding.progressCard.visibility = View.GONE
            showSnackbar(activity.getString(R.string.ir_msg_cleared))
        }

        binding.minifyButton.setOnClickListener {
            if (isSending) return@setOnClickListener
            val minified = pendingMinifiedJson ?: return@setOnClickListener
            val oldBytes = currentPayloadBytes().size
            val newBytes = minified.toByteArray(Charsets.UTF_8).size
            val saved = (oldBytes - newBytes).coerceAtLeast(0)
            binding.payloadInput.setText(minified)
            binding.payloadInput.setSelection(minified.length)
            showSnackbar(activity.getString(R.string.ir_msg_minified, saved, newBytes))
        }
    }

    private fun setupPayloadWatcher() {
        binding.payloadInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) = updatePayloadInfo()
        })
    }

    private fun setupShaControls() {
        binding.copyShaButton.setOnClickListener {
            if (currentFullSha.isEmpty()) return@setOnClickListener
            val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(
                ClipData.newPlainText(
                    activity.getString(R.string.clipboard_label_sha256),
                    currentFullSha,
                )
            )
            showSnackbar(activity.getString(R.string.msg_sha_copied))
        }

        binding.toggleFullShaButton.setOnClickListener {
            fullShaExpanded = !fullShaExpanded
            applyFullShaExpandedUi()
        }
        applyFullShaExpandedUi()
    }

    private fun applyFullShaExpandedUi() {
        val hasSha = currentFullSha.isNotEmpty()
        val showFull = fullShaExpanded && hasSha
        binding.fullShaContainer.visibility = if (showFull) View.VISIBLE else View.GONE
        binding.toggleFullShaButton.setText(
            if (showFull) R.string.ir_checksum_collapse else R.string.ir_checksum_expand
        )
        binding.toggleFullShaButton.setIconResource(
            if (showFull) R.drawable.ic_expand_less else R.drawable.ic_expand_more
        )
    }

    private fun setupIntervalControls() {
        binding.intervalChipGroup.setOnCheckedStateChangeListener { _, checkedIds ->
            if (syncingInterval) return@setOnCheckedStateChangeListener
            val presetMs = when (checkedIds.firstOrNull()) {
                R.id.chipInterval80 -> 80L
                R.id.chipInterval100 -> 100L
                R.id.chipInterval150 -> 150L
                else -> null
            } ?: return@setOnCheckedStateChangeListener

            syncingInterval = true
            binding.intervalInput.setText(presetMs.toString())
            binding.intervalInput.setSelection(binding.intervalInput.text?.length ?: 0)
            syncingInterval = false
        }

        binding.intervalInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                if (syncingInterval) return
                syncingInterval = true
                when (s?.toString()?.trim()?.toLongOrNull()) {
                    80L -> binding.intervalChipGroup.check(R.id.chipInterval80)
                    100L -> binding.intervalChipGroup.check(R.id.chipInterval100)
                    150L -> binding.intervalChipGroup.check(R.id.chipInterval150)
                    else -> binding.intervalChipGroup.clearCheck()
                }
                syncingInterval = false
                updateIntervalValidation()
                updateControlEnabledStates()
            }
        })
        updateIntervalValidation()
    }

    private fun parsedIntervalMs(): Long? {
        val raw = binding.intervalInput.text?.toString()?.trim().orEmpty()
        if (raw.isEmpty()) return IrProtocol.DEFAULT_INTER_FRAME_MS
        return raw.toLongOrNull()
    }

    private fun isIntervalValid(): Boolean {
        val v = parsedIntervalMs() ?: return false
        return IrProtocol.isIntervalValid(v)
    }

    private fun updateIntervalValidation() {
        val valid = isIntervalValid()
        binding.intervalErrorText.visibility = if (valid) View.GONE else View.VISIBLE
        if (!valid) {
            binding.intervalErrorText.text = activity.getString(
                R.string.ir_interval_range_error,
                IrProtocol.MIN_INTER_FRAME_MS,
                IrProtocol.MAX_INTER_FRAME_MS,
            )
        }
    }

    private fun setupSendControls() {
        binding.sendAllButton.setOnClickListener {
            if (isSending) return@setOnClickListener
            val bytes = currentPayloadBytes()
            if (!validatePayloadForSend(bytes)) return@setOnClickListener
            val totalChunks = IrProtocol.chunkCount(bytes.size)
            val frames = IrProtocol.buildAllFrames(bytes)
            val doneSummary = activity.getString(R.string.ir_progress_done_all, totalChunks)
            startTransmission(
                frames = frames,
                totalChunks = totalChunks,
                picoChecksum = IrProtocol.picoChecksumDisplay(bytes),
                doneTitle = doneSummary,
            )
        }

        binding.resendButton.setOnClickListener {
            if (isSending) return@setOnClickListener
            val bytes = currentPayloadBytes()
            if (!validatePayloadForSend(bytes)) return@setOnClickListener
            showResendDialog(bytes)
        }

        binding.stopSendButton.setOnClickListener {
            cancelSending()
        }
    }

    private fun updatePayloadInfo() {
        val rawText = binding.payloadInput.text?.toString().orEmpty()
        val bytes = rawText.toByteArray(Charsets.UTF_8)
        val byteLen = bytes.size
        val chunks = IrProtocol.chunkCount(byteLen)
        val overflow = byteLen > IrProtocol.MAX_BYTES

        val minified = IrProtocol.minifyJsonIfFormatted(rawText)
        pendingMinifiedJson = minified
        if (minified != null) {
            val minBytes = minified.toByteArray(Charsets.UTF_8).size
            val savedBytes = (byteLen - minBytes).coerceAtLeast(0)
            val savedChunks = (chunks - IrProtocol.chunkCount(minBytes)).coerceAtLeast(0)
            binding.minifyBannerCard.visibility = View.VISIBLE
            binding.minifyHintText.text = if (savedChunks > 0) {
                activity.getString(R.string.ir_minify_hint_with_chunks, savedBytes, savedChunks)
            } else {
                activity.getString(R.string.ir_minify_hint, savedBytes)
            }
        } else {
            binding.minifyBannerCard.visibility = View.GONE
        }

        binding.sizeMetricText.text = activity.getString(
            R.string.ir_metric_size_value,
            byteLen,
            IrProtocol.MAX_BYTES,
        )
        binding.sizeMetricText.setTextColor(
            if (overflow) {
                attrColor(com.google.android.material.R.attr.colorError)
            } else {
                attrColor(com.google.android.material.R.attr.colorOnSurface)
            }
        )

        binding.batchesMetricText.text = if (chunks == 0) {
            activity.getString(R.string.ir_metric_batches_empty)
        } else {
            activity.getString(R.string.ir_metric_batches_value, chunks)
        }

        binding.payloadInputLayout.error = if (overflow) {
            activity.getString(R.string.ir_input_overflow_error, IrProtocol.MAX_BYTES, byteLen)
        } else {
            null
        }

        if (byteLen == 0) {
            currentFullSha = ""
            binding.picoChecksumText.setText(R.string.ir_checksum_placeholder)
            binding.picoChecksumText.setTextColor(
                attrColor(com.google.android.material.R.attr.colorOnSurfaceVariant)
            )
            binding.fullShaText.text = ""
            binding.copyShaButton.isEnabled = false
            binding.toggleFullShaButton.isEnabled = false
        } else {
            currentFullSha = IrProtocol.sha256Hex(bytes)
            binding.picoChecksumText.text = IrProtocol.picoChecksumDisplay(bytes)
            binding.picoChecksumText.setTextColor(
                attrColor(com.google.android.material.R.attr.colorPrimary)
            )
            binding.fullShaText.text = currentFullSha
            binding.copyShaButton.isEnabled = true
            binding.toggleFullShaButton.isEnabled = true
        }
        applyFullShaExpandedUi()
        updateControlEnabledStates()
    }

    private fun updateControlEnabledStates() {
        val bytes = currentPayloadBytes()
        val valid = bytes.isNotEmpty() && bytes.size <= IrProtocol.MAX_BYTES && isIntervalValid()

        binding.scanQrInputButton.isEnabled = !isSending
        binding.pasteButton.isEnabled = !isSending
        binding.clearButton.isEnabled = !isSending && bytes.isNotEmpty()
        binding.minifyButton.isEnabled = !isSending && pendingMinifiedJson != null
        binding.payloadInput.isEnabled = !isSending
        binding.intervalInput.isEnabled = !isSending
        binding.chipInterval80.isEnabled = !isSending
        binding.chipInterval100.isEnabled = !isSending
        binding.chipInterval150.isEnabled = !isSending
        binding.sendAllButton.isEnabled = !isSending && valid
        binding.resendButton.isEnabled = !isSending && valid
        binding.stopSendButton.visibility = if (isSending) View.VISIBLE else View.GONE
    }

    private fun validatePayloadForSend(bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) {
            showSnackbar(activity.getString(R.string.ir_error_empty))
            return false
        }
        if (bytes.size > IrProtocol.MAX_BYTES) {
            showSnackbar(
                activity.getString(
                    R.string.ir_error_too_large,
                    IrProtocol.MAX_BYTES,
                    IrProtocol.MAX_CHUNKS,
                )
            )
            return false
        }
        if (!isIntervalValid()) {
            showSnackbar(
                activity.getString(
                    R.string.ir_interval_range_error,
                    IrProtocol.MIN_INTER_FRAME_MS,
                    IrProtocol.MAX_INTER_FRAME_MS,
                )
            )
            return false
        }
        return true
    }

    private fun showResendDialog(bytes: ByteArray) {
        val totalChunks = IrProtocol.chunkCount(bytes.size)
        val dialogBinding = DialogResendBatchesBinding.inflate(LayoutInflater.from(activity))

        dialogBinding.resendInputLayout.hint = activity.getString(R.string.resend_input_hint, totalChunks)
        dialogBinding.resendChipsLabel.text = activity.getString(R.string.resend_chips_label, totalChunks)

        // Cap chip scroll area height only when there are many chunks so small payloads stay compact.
        val density = activity.resources.displayMetrics.density
        val scrollLp = dialogBinding.resendChipScroll.layoutParams
        scrollLp.height = if (totalChunks > 20) {
            (168 * density).toInt()
        } else {
            ViewGroup.LayoutParams.WRAP_CONTENT
        }
        dialogBinding.resendChipScroll.layoutParams = scrollLp

        val inflater = LayoutInflater.from(activity)
        val chips = ArrayList<Chip>(totalChunks)
        var syncingDialog = false

        for (i in 1..totalChunks) {
            val chip = inflater.inflate(
                R.layout.chip_batch_select,
                dialogBinding.resendChipGroup,
                false,
            ) as Chip
            chip.text = "#$i"
            chip.tag = i
            chip.setOnCheckedChangeListener { _, _ ->
                if (syncingDialog) return@setOnCheckedChangeListener
                syncingDialog = true
                val selected = chips.filter { it.isChecked }.map { it.tag as Int }
                val formatted = IrProtocol.formatBatchSelection(selected)
                dialogBinding.resendBatchInput.setText(formatted)
                dialogBinding.resendBatchInput.setSelection(formatted.length)
                dialogBinding.resendInputLayout.error = null
                syncingDialog = false
            }
            chips.add(chip)
            dialogBinding.resendChipGroup.addView(chip)
        }

        dialogBinding.resendBatchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                if (syncingDialog) return
                syncingDialog = true
                dialogBinding.resendInputLayout.error = null
                val raw = s?.toString().orEmpty()
                if (raw.isBlank()) {
                    chips.forEach { it.isChecked = false }
                } else {
                    val parsed = IrProtocol.parseBatchSelection(raw, totalChunks)
                    if (parsed is IrProtocol.BatchParseResult.Success) {
                        val set = parsed.batches.toHashSet()
                        chips.forEach { it.isChecked = set.contains(it.tag as Int) }
                    }
                }
                syncingDialog = false
            }
        })

        val dialog = MaterialAlertDialogBuilder(activity)
            .setTitle(R.string.resend_dialog_title)
            .setView(dialogBinding.root)
            .setNegativeButton(R.string.resend_btn_cancel, null)
            .setPositiveButton(R.string.resend_btn_confirm, null)
            .create()

        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val rawSpec = dialogBinding.resendBatchInput.text?.toString().orEmpty().trim()
                val includeHeader = dialogBinding.includeHeaderCheckbox.isChecked

                val batches: List<Int> = if (rawSpec.isEmpty()) {
                    if (includeHeader) {
                        emptyList()
                    } else {
                        dialogBinding.resendInputLayout.error =
                            activity.getString(R.string.resend_error_empty)
                        return@setOnClickListener
                    }
                } else {
                    when (val parsed = IrProtocol.parseBatchSelection(rawSpec, totalChunks)) {
                        is IrProtocol.BatchParseResult.Success -> parsed.batches
                        is IrProtocol.BatchParseResult.Error -> {
                            dialogBinding.resendInputLayout.error = when (parsed.reason) {
                                IrProtocol.BatchParseError.EMPTY ->
                                    activity.getString(R.string.resend_error_empty)
                                IrProtocol.BatchParseError.INVALID_TOKEN ->
                                    activity.getString(R.string.resend_error_invalid_token)
                                IrProtocol.BatchParseError.INVALID_RANGE ->
                                    activity.getString(R.string.resend_error_invalid_range)
                                IrProtocol.BatchParseError.OUT_OF_RANGE ->
                                    activity.getString(R.string.resend_error_out_of_range, totalChunks)
                            }
                            return@setOnClickListener
                        }
                    }
                }

                dialog.dismiss()
                val frames = IrProtocol.buildResendFrames(bytes, batches, includeHeader)
                val desc = when {
                    includeHeader && batches.isEmpty() ->
                        activity.getString(R.string.resend_summary_header_only)
                    includeHeader ->
                        activity.getString(
                            R.string.resend_summary_with_header,
                            IrProtocol.formatBatchSelection(batches),
                        )
                    else ->
                        activity.getString(
                            R.string.resend_summary_batches_only,
                            IrProtocol.formatBatchSelection(batches),
                        )
                }
                val doneTitle = activity.getString(
                    R.string.ir_progress_done_resend,
                    frames.size,
                    desc,
                )
                startTransmission(
                    frames = frames,
                    totalChunks = totalChunks,
                    picoChecksum = IrProtocol.picoChecksumDisplay(bytes),
                    doneTitle = doneTitle,
                )
            }
        }
        activeDialog?.dismiss()
        activeDialog = dialog
        dialog.show()
    }

    private fun startTransmission(
        frames: List<IrProtocol.IrFrame>,
        totalChunks: Int,
        picoChecksum: String,
        doneTitle: String,
    ) {
        val irManager = getIrManager()
        if (irManager == null || !irManager.hasIrEmitter()) {
            refreshHardwareStatus()
            showSnackbar(activity.getString(R.string.ir_error_no_emitter))
            return
        }
        if (frames.isEmpty()) return

        val intervalMs = currentIntervalMs()
        cancelFlag.set(false)
        isSending = true
        sendingSentFrames = 0
        sendingTotalFrames = frames.size

        binding.progressCard.visibility = View.VISIBLE
        binding.irProgressBar.max = frames.size
        binding.irProgressBar.setProgressCompat(0, false)
        binding.irProgressBar.setIndicatorColor(
            attrColor(com.google.android.material.R.attr.colorPrimary)
        )
        updateControlEnabledStates()
        onSubtitleChanged()

        // Precompute frame durations (in ms) for accurate live ETA.
        val frameDurationsMs = LongArray(frames.size) { idx ->
            (IrProtocol.estimatePatternDurationUs(frames[idx].necPattern) + 999L) / 1000L
        }

        sendThread = thread(start = true, isDaemon = true, name = "pico-ir-tx") {
            var sent = 0
            try {
                for (idx in frames.indices) {
                    if (cancelFlag.get() || Thread.currentThread().isInterrupted) break
                    val frame = frames[idx]
                    val remainingMs = estimateRemainingMs(frameDurationsMs, idx, intervalMs)

                    runOnUiSafe {
                        binding.irProgressStatus.text = if (frame.isHeader) {
                            activity.getString(R.string.ir_progress_sending_header, totalChunks)
                        } else {
                            activity.getString(
                                R.string.ir_progress_sending_batch,
                                frame.seq,
                                idx + 1,
                                frames.size,
                            )
                        }
                        binding.irProgressDetail.visibility = View.VISIBLE
                        binding.irProgressDetail.text = activity.getString(
                            R.string.ir_progress_eta,
                            intervalMs,
                            remainingMs / 1000.0,
                        )
                    }

                    irManager.transmit(IrProtocol.CARRIER_FREQUENCY_HZ, frame.necPattern)
                    sent++

                    runOnUiSafe {
                        sendingSentFrames = sent
                        binding.irProgressBar.setProgressCompat(sent, true)
                        onSubtitleChanged()
                    }

                    if (idx < frames.lastIndex && intervalMs > 0L) {
                        if (cancelFlag.get()) break
                        try {
                            Thread.sleep(intervalMs)
                        } catch (_: InterruptedException) {
                            break
                        }
                    }
                }

                val cancelled = cancelFlag.get() || sent < frames.size
                runOnUiSafe {
                    if (cancelled) {
                        binding.irProgressStatus.text = activity.getString(
                            R.string.ir_progress_cancelled,
                            sent,
                            frames.size,
                        )
                        binding.irProgressDetail.text = ""
                        binding.irProgressDetail.visibility = View.GONE
                        binding.irProgressBar.setIndicatorColor(colorRes(R.color.status_warning))
                    } else {
                        binding.irProgressStatus.text = doneTitle
                        binding.irProgressDetail.text = activity.getString(
                            R.string.ir_progress_done_detail,
                            picoChecksum,
                        )
                        binding.irProgressDetail.visibility = View.VISIBLE
                        binding.irProgressBar.setIndicatorColor(colorRes(R.color.status_success))
                    }
                }
            } catch (e: Exception) {
                runOnUiSafe {
                    binding.irProgressStatus.text = activity.getString(
                        R.string.ir_progress_failed,
                        e.message ?: e.javaClass.simpleName,
                    )
                    binding.irProgressDetail.text = ""
                    binding.irProgressDetail.visibility = View.GONE
                    binding.irProgressBar.setIndicatorColor(
                        attrColor(com.google.android.material.R.attr.colorError)
                    )
                }
            } finally {
                sendThread = null
                runOnUiSafe {
                    isSending = false
                    updateControlEnabledStates()
                    onSubtitleChanged()
                }
            }
        }
    }

    private fun cancelSending() {
        cancelFlag.set(true)
        sendThread?.interrupt()
    }

    private fun estimateRemainingMs(
        frameDurationsMs: LongArray,
        fromIndex: Int,
        intervalMs: Long,
    ): Long {
        var total = 0L
        for (i in fromIndex until frameDurationsMs.size) {
            total += frameDurationsMs[i]
            if (i < frameDurationsMs.lastIndex) {
                total += intervalMs
            }
        }
        return total
    }

    private fun currentPayloadBytes(): ByteArray =
        binding.payloadInput.text?.toString().orEmpty().toByteArray(Charsets.UTF_8)

    private fun currentIntervalMs(): Long =
        IrProtocol.clampIntervalMs(parsedIntervalMs() ?: IrProtocol.DEFAULT_INTER_FRAME_MS)

    private fun getIrManager(): ConsumerIrManager? =
        activity.getSystemService(Context.CONSUMER_IR_SERVICE) as? ConsumerIrManager

    private fun runOnUiSafe(action: () -> Unit) {
        if (activity.isDestroyed) return
        activity.runOnUiThread {
            if (!activity.isDestroyed) {
                action()
            }
        }
    }

    private fun attrColor(@AttrRes attr: Int): Int =
        MaterialColors.getColor(binding.root, attr)

    private fun colorRes(@ColorRes resId: Int): Int =
        ContextCompat.getColor(activity, resId)

    companion object {
        private const val KEY_PAYLOAD = "ir_payload"
        private const val KEY_INTERVAL = "ir_interval"
        private const val KEY_FULL_SHA_EXPANDED = "ir_full_sha_expanded"
    }
}
