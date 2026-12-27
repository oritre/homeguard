package com.oritre.homeguard

import android.app.Activity
import android.app.KeyguardManager
import android.os.Bundle

/** Invisible: turns the screen on and passes a lock screen that has no PIN, for an approved remote control. */
class WakeActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val keyguard = getSystemService(KeyguardManager::class.java)
        if (!keyguard.isKeyguardLocked || keyguard.isKeyguardSecure) {
            finish()
            return
        }
        keyguard.requestDismissKeyguard(this, object : KeyguardManager.KeyguardDismissCallback() {
            override fun onDismissSucceeded() = finish()
            override fun onDismissCancelled() = finish()
            override fun onDismissError() = finish()
        })
    }
}
