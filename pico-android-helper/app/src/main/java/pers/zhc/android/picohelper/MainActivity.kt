package pers.zhc.android.picohelper

import android.os.Bundle
import android.view.View
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.updatePadding
import com.google.android.material.snackbar.Snackbar
import com.journeyapps.barcodescanner.ScanContract
import pers.zhc.android.picohelper.databinding.ActivityMainBinding

/**
 * Single-activity Material 3 companion app for the Pico offline Bitcoin signer.
 *
 * Hosts two cohesive tabs via a bottom NavigationBar:
 * - Tab 1 (扫码接收): Multi-chunk QR signature receiver (`BTC1` / `BTCP1`)
 * - Tab 2 (红外发送): 38 kHz NEC IR unsigned transaction transmitter
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var qrController: QrReceiveController
    private lateinit var irController: IrSendController

    private var activeTabId: Int = R.id.nav_qr

    private val qrReceiveLauncher = registerForActivityResult(ScanContract()) { result ->
        qrController.onScanResult(result.contents)
    }

    private val irInputQrLauncher = registerForActivityResult(ScanContract()) { result ->
        irController.onQrInputScanned(result.contents)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupEdgeToEdgeInsets()

        qrController = QrReceiveController(
            activity = this,
            binding = binding.qrTab,
            launchScanner = { options -> qrReceiveLauncher.launch(options) },
            showSnackbar = ::showSnackbar,
            onSubtitleChanged = ::updateToolbarSubtitle,
        )

        irController = IrSendController(
            activity = this,
            binding = binding.irTab,
            launchQrScanner = { options -> irInputQrLauncher.launch(options) },
            showSnackbar = ::showSnackbar,
            onSubtitleChanged = ::updateToolbarSubtitle,
        )

        binding.bottomNav.setOnItemSelectedListener { item ->
            selectTab(item.itemId)
            true
        }

        if (savedInstanceState != null) {
            qrController.restoreState(savedInstanceState)
            irController.restoreState(savedInstanceState)
            val savedTab = savedInstanceState.getInt(KEY_ACTIVE_TAB, R.id.nav_qr)
            binding.bottomNav.selectedItemId = savedTab
            selectTab(savedTab)
        } else {
            selectTab(R.id.nav_qr)
        }
    }

    override fun onResume() {
        super.onResume()
        irController.refreshHardwareStatus()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(KEY_ACTIVE_TAB, activeTabId)
        qrController.saveState(outState)
        irController.saveState(outState)
    }

    override fun onDestroy() {
        qrController.onDestroy()
        irController.onDestroy()
        super.onDestroy()
    }

    private fun setupEdgeToEdgeInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(binding.rootContainer) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            val cutout = insets.getInsets(WindowInsetsCompat.Type.displayCutout())
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            val imeVisible = insets.isVisible(WindowInsetsCompat.Type.ime())

            val left = maxOf(bars.left, cutout.left)
            val right = maxOf(bars.right, cutout.right)
            val top = maxOf(bars.top, cutout.top)

            binding.appBarLayout.updatePadding(left = left, top = top, right = right)
            binding.tabContentContainer.updatePadding(
                left = left,
                right = right,
                bottom = if (imeVisible) ime.bottom else 0,
            )

            // Hide bottom bar while IME is active so the JSON editor gets maximum space.
            val navVisibility = if (imeVisible) View.GONE else View.VISIBLE
            binding.bottomNavDivider.visibility = navVisibility
            binding.bottomNav.visibility = navVisibility
            binding.bottomNav.updatePadding(left = left, right = right, bottom = bars.bottom)

            insets
        }

        // Override BottomNavigationView's built-in inset listener to prevent double bottom padding.
        ViewCompat.setOnApplyWindowInsetsListener(binding.bottomNav) { _, insets -> insets }
    }

    private fun selectTab(tabId: Int) {
        activeTabId = tabId
        val showQr = tabId == R.id.nav_qr
        binding.qrTab.root.visibility = if (showQr) View.VISIBLE else View.GONE
        binding.irTab.root.visibility = if (showQr) View.GONE else View.VISIBLE
        updateToolbarSubtitle()
    }

    private fun updateToolbarSubtitle() {
        if (!::qrController.isInitialized || !::irController.isInitialized) return
        binding.toolbar.subtitle = if (activeTabId == R.id.nav_qr) {
            qrController.toolbarSubtitle()
        } else {
            irController.toolbarSubtitle()
        }
    }

    private fun showSnackbar(message: String) {
        val snackbar = Snackbar.make(binding.tabContentContainer, message, Snackbar.LENGTH_SHORT)
        if (binding.bottomNav.visibility == View.VISIBLE) {
            snackbar.anchorView = binding.bottomNav
        }
        snackbar.show()
    }

    companion object {
        private const val KEY_ACTIVE_TAB = "active_tab"
    }
}
