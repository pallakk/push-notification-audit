package com.sfgg.notificationaudit

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(36, 48, 36, 32)
            gravity = Gravity.CENTER_HORIZONTAL
        }
        val description = TextView(this).apply {
            text = "Notification Audit Listener\n\n" +
                "Captures posted/removed events only for the package explicitly selected by the desktop runner. " +
                "All data stays on the emulator.\n\n" +
                "Tap below and grant Notification Access to this test app. " +
                "Then return to your computer and run the audit listener smoke test."
            textSize = 17f
        }
        val button = Button(this).apply {
            text = "Open Notification Access settings"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
        }
        container.addView(description)
        container.addView(button)
        setContentView(container)
    }
}
