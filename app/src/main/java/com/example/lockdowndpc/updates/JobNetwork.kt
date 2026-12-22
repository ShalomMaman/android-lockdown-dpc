package com.example.lockdowndpc.updates

import android.app.job.JobInfo
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build

/**
 * The network rule for jobs that must still run behind a network filter.
 *
 * NETWORK_TYPE_ANY also requires NET_CAPABILITY_VALIDATED, and a filter that intercepts the
 * platform's connectivity probe leaves the network unvalidated forever: JobScheduler then never
 * starts the job and the device goes silent without a trace (#233). The HTTPS call itself proves
 * reachability. A job cannot name its capabilities below SDK 28 and keeps NETWORK_TYPE_ANY there.
 */
internal object JobNetwork {
    /** Any network with internet, validated or not, VPN included. */
    fun anyInternet(): NetworkRequest = NetworkRequest.Builder()
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .removeCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        .build()

    fun require(builder: JobInfo.Builder): JobInfo.Builder =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) builder.setRequiredNetwork(anyInternet())
        else builder.setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)

    /** Whether a pending job, persisted by an older build, still waits for a validated network. */
    fun demandsValidation(job: JobInfo): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            job.requiredNetwork?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
}
