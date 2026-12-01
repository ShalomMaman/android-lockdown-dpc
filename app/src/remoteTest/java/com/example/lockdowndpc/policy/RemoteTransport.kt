package com.example.lockdowndpc.policy

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Build
import com.example.lockdowndpc.remote.RemoteEngine

internal object RemoteTransport {
    @JvmStatic
    fun supportsArtifact(context: Context): Boolean {
        val flags = context.applicationInfo.flags
        return RemoteEnrolmentGate.permits() && Build.VERSION.SDK_INT >= RemoteEngine.MIN_SDK &&
            flags and (ApplicationInfo.FLAG_TEST_ONLY or ApplicationInfo.FLAG_DEBUGGABLE) == 0
    }

    @JvmStatic
    fun schedule(context: Context) = RemoteTestScheduler.schedule(context)

    @JvmStatic
    fun mark(context: Context, request: Intent): Boolean = runCatching {
        supportsArtifact(context) && RemoteEnrolmentGate.remoteExtras(request) != null &&
            ManagementModeStore.markProvisioningRemoteIntent(context)
    }.getOrDefault(false)

    @JvmStatic
    fun store(context: Context, request: Intent): Boolean = runCatching {
        if (!RemoteTestScheduler.unlocked(context) || !RemoteTestScheduler.deviceOwner(context) || !mark(context, request)) return false
        val config = RemoteClientConfig.from(requireNotNull(RemoteEnrolmentGate.remoteExtras(request)))
        RemoteClientStore(context).initialise(config)
    }.getOrDefault(false)
}
