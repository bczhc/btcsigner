package pers.zhc.android.picohelper

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.HapticFeedbackConstants
import android.view.View
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.updatePadding
import com.google.zxing.BarcodeFormat
import com.google.zxing.DecodeHintType
import com.google.zxing.ResultPoint
import com.google.zxing.client.android.Intents
import com.journeyapps.barcodescanner.BarcodeCallback
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.CameraPreview
import com.journeyapps.barcodescanner.DefaultDecoderFactory
import com.journeyapps.barcodescanner.Size
import com.journeyapps.barcodescanner.camera.CameraSettings
import pers.zhc.android.picohelper.databinding.ActivityQrScannerBinding

/**
 * Custom full-screen edge-to-edge QR scanner styled in our Bitcoin-orange theme.
 *
 * Uses `zxing-android-embedded`'s [com.journeyapps.barcodescanner.BarcodeView] configured strictly
 * for [BarcodeFormat.QR_CODE] with mixed normal/inverted scanning for fast recognition on small
 * Pico OLED screens, paired with a custom rounded-square viewfinder overlay and torch toggle.
 */
class QrScannerActivity : AppCompatActivity() {

    data class Request(
        val title: String,
        val hint: String,
        val badge: String? = null,
        val subHint: String? = null,
    )

    class Contract : ActivityResultContract<Request, String?>() {
        override fun createIntent(context: Context, input: Request): Intent =
            Intent(context, QrScannerActivity::class.java).apply {
                putExtra(EXTRA_TITLE, input.title)
                putExtra(EXTRA_HINT, input.hint)
                putExtra(EXTRA_BADGE, input.badge)
                putExtra(EXTRA_SUB_HINT, input.subHint)
            }

        override fun parseResult(resultCode: Int, intent: Intent?): String? {
            if (resultCode != RESULT_OK || intent == null) return null
            return intent.getStringExtra(EXTRA_SCAN_RESULT)
        }
    }

    private lateinit var binding: ActivityQrScannerBinding

    private var hasFlash: Boolean = false
    private var torchEnabled: Boolean = false
    private var hasDeliveredResult: Boolean = false
    private var permissionRequestedOnce: Boolean = false
    private var cameraOpenFailed: Boolean = false

    private val cameraPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) {
                cameraOpenFailed = false
                hideBlockedOverlay()
                startScanningIfPermitted()
            } else {
                showPermissionDeniedState()
            }
        }

    private val barcodeCallback = object : BarcodeCallback {
        override fun barcodeResult(result: BarcodeResult?) {
            if (hasDeliveredResult) return
            val text = result?.text ?: return
            hasDeliveredResult = true
            binding.barcodeView.stopDecoding()
            binding.scannerRoot.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
            setResult(RESULT_OK, Intent().putExtra(EXTRA_SCAN_RESULT, text))
            finish()
        }

        override fun possibleResultPoints(resultPoints: MutableList<ResultPoint>?) = Unit
    }

    private val cameraStateListener = object : CameraPreview.StateListener {
        override fun previewSized() = Unit

        override fun previewStarted() {
            cameraOpenFailed = false
            runOnUiThread {
                if (!isDestroyed) {
                    hideBlockedOverlay()
                }
            }
        }

        override fun previewStopped() = Unit

        override fun cameraError(error: Exception?) {
            cameraOpenFailed = true
            runOnUiThread {
                if (!isDestroyed) {
                    showCameraErrorState(error?.localizedMessage)
                }
            }
        }

        override fun cameraClosed() = Unit
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
        )

        binding = ActivityQrScannerBinding.inflate(layoutInflater)
        setContentView(binding.root)

        permissionRequestedOnce = savedInstanceState?.getBoolean(KEY_PERMISSION_REQUESTED, false) ?: false

        setupEdgeToEdgeInsets()
        setupOverlayContent()
        setupControls()
        configureBarcodeView()

        if (!hasCameraPermission() && !permissionRequestedOnce) {
            permissionRequestedOnce = true
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    override fun onResume() {
        super.onResume()
        if (hasDeliveredResult) return

        if (hasCameraPermission()) {
            if (!cameraOpenFailed) {
                hideBlockedOverlay()
                startScanningIfPermitted()
            }
        } else if (permissionRequestedOnce) {
            showPermissionDeniedState()
        }
    }

    override fun onPause() {
        if (torchEnabled) {
            torchEnabled = false
            updateTorchButtonUi()
        }
        binding.barcodeView.pauseAndWait()
        super.onPause()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_PERMISSION_REQUESTED, permissionRequestedOnce)
    }

    private fun setupEdgeToEdgeInsets() {
        val baseTopPad = binding.topOverlayBar.paddingTop
        val baseLeftPad = binding.topOverlayBar.paddingLeft
        val baseRightPad = binding.topOverlayBar.paddingRight
        val baseBottomPad = binding.bottomOverlayContainer.paddingBottom
        val baseBottomHPad = binding.bottomOverlayContainer.paddingLeft

        ViewCompat.setOnApplyWindowInsetsListener(binding.scannerRoot) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            val cutout = insets.getInsets(WindowInsetsCompat.Type.displayCutout())
            val left = maxOf(bars.left, cutout.left)
            val right = maxOf(bars.right, cutout.right)
            val top = maxOf(bars.top, cutout.top)

            binding.topOverlayBar.updatePadding(
                left = baseLeftPad + left,
                top = baseTopPad + top,
                right = baseRightPad + right,
            )
            binding.bottomOverlayContainer.updatePadding(
                left = baseBottomHPad + left,
                right = baseBottomHPad + right,
                bottom = baseBottomPad + bars.bottom,
            )
            insets
        }
    }

    private fun setupOverlayContent() {
        val title = intent.getStringExtra(EXTRA_TITLE)?.takeIf { it.isNotBlank() }
            ?: getString(R.string.scanner_default_title)
        val hint = intent.getStringExtra(EXTRA_HINT)?.takeIf { it.isNotBlank() }
            ?: getString(R.string.scanner_default_hint)
        val badge = intent.getStringExtra(EXTRA_BADGE)?.takeIf { it.isNotBlank() }
        val subHint = intent.getStringExtra(EXTRA_SUB_HINT)

        binding.scannerTitle.text = title
        binding.scannerHintText.text = hint

        if (badge != null) {
            binding.scannerBadgeCard.visibility = View.VISIBLE
            binding.scannerBadgeText.text = badge
        } else {
            binding.scannerBadgeCard.visibility = View.GONE
        }

        if (subHint == null) {
            binding.scannerSubHintText.setText(R.string.scanner_align_subhint)
            binding.scannerSubHintText.visibility = View.VISIBLE
        } else if (subHint.isBlank()) {
            binding.scannerSubHintText.visibility = View.GONE
        } else {
            binding.scannerSubHintText.text = subHint
            binding.scannerSubHintText.visibility = View.VISIBLE
        }
    }

    private fun setupControls() {
        binding.closeButton.setOnClickListener {
            setResult(RESULT_CANCELED)
            finish()
        }

        binding.blockedCancelButton.setOnClickListener {
            setResult(RESULT_CANCELED)
            finish()
        }

        hasFlash = packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_FLASH)
        if (!hasFlash) {
            binding.torchButton.visibility = View.GONE
        } else {
            binding.torchButton.visibility = View.VISIBLE
            updateTorchButtonUi()
            binding.torchButton.setOnClickListener {
                if (!hasCameraPermission() || cameraOpenFailed) return@setOnClickListener
                torchEnabled = !torchEnabled
                binding.barcodeView.setTorch(torchEnabled)
                updateTorchButtonUi()
            }
        }
    }

    private fun configureBarcodeView() {
        val metrics = resources.displayMetrics
        val windowSide = QrScannerOverlayView.computeScanWindowSidePx(
            metrics.widthPixels,
            metrics.heightPixels,
            metrics.density,
        )
        // Slightly larger decode crop than visual frame so edge-aligned Pico QRs decode instantly.
        val decodeSide = (windowSide * 1.2f).toInt().coerceAtMost(minOf(metrics.widthPixels, metrics.heightPixels))
        binding.barcodeView.framingRectSize = Size(decodeSide, decodeSide)

        binding.barcodeView.decoderFactory = DefaultDecoderFactory(
            listOf(BarcodeFormat.QR_CODE),
            mapOf(DecodeHintType.CHARACTER_SET to "UTF-8"),
            "UTF-8",
            Intents.Scan.MIXED_SCAN,
        )
        binding.barcodeView.cameraSettings = CameraSettings().apply {
            isAutoFocusEnabled = true
            isContinuousFocusEnabled = true
        }
        binding.barcodeView.addStateListener(cameraStateListener)
    }

    private fun startScanningIfPermitted() {
        if (!hasCameraPermission() || hasDeliveredResult) return
        binding.barcodeView.decodeSingle(barcodeCallback)
        binding.barcodeView.resume()
    }

    private fun updateTorchButtonUi() {
        val strokePx = (resources.displayMetrics.density).toInt().coerceAtLeast(1)
        if (torchEnabled) {
            binding.torchButton.backgroundTintList = ColorStateList.valueOf(
                ContextCompat.getColor(this, R.color.scanner_accent)
            )
            binding.torchButton.iconTint = ColorStateList.valueOf(
                ContextCompat.getColor(this, R.color.scanner_accent_on)
            )
            binding.torchButton.strokeWidth = 0
            binding.torchButton.setIconResource(R.drawable.ic_flash_on)
            binding.torchButton.contentDescription = getString(R.string.scanner_torch_off_desc)
        } else {
            binding.torchButton.backgroundTintList = ColorStateList.valueOf(
                ContextCompat.getColor(this, R.color.scanner_pill_bg)
            )
            binding.torchButton.iconTint = ColorStateList.valueOf(
                ContextCompat.getColor(this, R.color.scanner_text_primary)
            )
            binding.torchButton.strokeColor = ColorStateList.valueOf(
                ContextCompat.getColor(this, R.color.scanner_pill_stroke)
            )
            binding.torchButton.strokeWidth = strokePx
            binding.torchButton.setIconResource(R.drawable.ic_flash_off)
            binding.torchButton.contentDescription = getString(R.string.scanner_torch_on_desc)
        }
    }

    private fun showPermissionDeniedState() {
        binding.cameraBlockedOverlay.visibility = View.VISIBLE
        binding.blockedIcon.setImageResource(R.drawable.ic_qr_scanner)
        binding.blockedTitle.setText(R.string.scanner_permission_title)

        val canAskAgain = shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)
        if (canAskAgain) {
            binding.blockedMessage.setText(R.string.scanner_permission_rationale)
            binding.blockedActionButton.setText(R.string.scanner_permission_grant)
            binding.blockedActionButton.setOnClickListener {
                cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
            }
        } else {
            binding.blockedMessage.setText(R.string.scanner_permission_settings_rationale)
            binding.blockedActionButton.setText(R.string.scanner_open_settings)
            binding.blockedActionButton.setOnClickListener {
                val intent = Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.fromParts("package", packageName, null),
                )
                startActivity(intent)
            }
        }
    }

    private fun showCameraErrorState(detail: String?) {
        binding.cameraBlockedOverlay.visibility = View.VISIBLE
        binding.blockedIcon.setImageResource(R.drawable.ic_warning)
        binding.blockedTitle.setText(R.string.scanner_camera_error_title)
        binding.blockedMessage.text = if (detail.isNullOrBlank()) {
            getString(R.string.scanner_camera_error_generic)
        } else {
            getString(R.string.scanner_camera_error_detail, detail)
        }
        binding.blockedActionButton.setText(R.string.scanner_retry)
        binding.blockedActionButton.setOnClickListener {
            cameraOpenFailed = false
            hideBlockedOverlay()
            startScanningIfPermitted()
        }
    }

    private fun hideBlockedOverlay() {
        binding.cameraBlockedOverlay.visibility = View.GONE
    }

    private fun hasCameraPermission(): Boolean =
        ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED

    companion object {
        const val EXTRA_TITLE = "scanner_title"
        const val EXTRA_HINT = "scanner_hint"
        const val EXTRA_BADGE = "scanner_badge"
        const val EXTRA_SUB_HINT = "scanner_sub_hint"
        const val EXTRA_SCAN_RESULT = "scanner_result"

        private const val KEY_PERMISSION_REQUESTED = "camera_permission_requested"
    }
}
