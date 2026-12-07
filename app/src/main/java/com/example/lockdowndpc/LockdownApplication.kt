package com.example.lockdowndpc

import android.app.Application
import com.example.lockdowndpc.policy.RemotePolicyRuntime

class LockdownApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        RemotePolicyRuntime.retryAdminRelockOnStart(this)
    }
}
