package pers.zhc.android.picohelper

import android.app.Application
import androidx.appcompat.app.AppCompatDelegate
import com.google.android.material.color.DynamicColors

/**
 * Application entry point configuring system-following DayNight theme
 * and Android 12+ Material You Dynamic Colors (with warm-amber M3 fallback on API < 31).
 */
class PicoHelperApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AppCompatDelegate.setDefaultNightMode(AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM)
        DynamicColors.applyToActivitiesIfAvailable(this)
    }
}
