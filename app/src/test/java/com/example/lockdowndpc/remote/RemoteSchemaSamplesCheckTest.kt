package com.example.lockdowndpc.remote

import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** The shared local policy samples through LocalPolicyDocument.check, as RemoteOnArtTest runs them on a device. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [32])
class RemoteSchemaSamplesCheckTest {
    @Test fun localPolicySamplesThroughCheck() =
        RemoteSchemaSamples.localPoliciesThroughCheck(RuntimeEnvironment.getApplication())
}
