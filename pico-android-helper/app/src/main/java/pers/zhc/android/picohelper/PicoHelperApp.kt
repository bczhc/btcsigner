package pers.zhc.android.picohelper

import android.app.Application
import androidx.appcompat.app.AppCompatDelegate

/**
 * Application entry point configuring system-following DayNight theme
 * with our cohesive Bitcoin-orange Material 3 palette matching the app icon.
 */
class PicoHelperApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AppCompatDelegate.setDefaultNightMode(AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM)
    }
}
