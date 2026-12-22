import java.net.URI
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale
import javax.inject.Inject

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

fun String.asBuildConfigString(): String =
    "\"" + replace("\\", "\\\\").replace("\"", "\\\"") + "\""

// Remote-test update channel (docs/secure-updates.md#remote-test-channel). Only the
// remoteTest build type reads these settings, as Gradle properties or environment
// variables (a property wins); blank counts as unset. Debug and release never read
// them, so they stay channel-disabled whatever the environment holds.
fun remoteTestSetting(property: String, environment: String): String =
    providers.gradleProperty(property).orElse(providers.environmentVariable(environment))
        .orNull?.trim().orEmpty()

val remoteTestUpdateManifestUrl = remoteTestSetting(
    "deviceGuardRemoteTestUpdateManifestUrl", "DEVICE_GUARD_REMOTE_TEST_UPDATE_MANIFEST_URL")
val remoteTestUpdatePublicKey = remoteTestSetting(
    "deviceGuardRemoteTestUpdatePublicKey", "DEVICE_GUARD_REMOTE_TEST_UPDATE_PUBLIC_KEY")
// SHA-256 of the remote-test APK signing certificate. Required with the channel:
// an update installs in place only under the signer of the enrolled APK.
val remoteTestApkSignerSha256 = remoteTestSetting(
    "deviceGuardRemoteTestApkSignerSha256", "DEVICE_GUARD_REMOTE_TEST_APK_SIGNER_SHA256")
    .replace(":", "").lowercase(Locale.ROOT)
// Raises only the remoteTest versionCode above defaultConfig, so a remote-test
// update can ship without a pilot version bump.
val remoteTestVersionCode = remoteTestSetting(
    "deviceGuardRemoteTestVersionCode", "DEVICE_GUARD_REMOTE_TEST_VERSION_CODE")
// A durable keystore outside the checkout. The default below is per clone.
val remoteTestKeystorePath = remoteTestSetting(
    "deviceGuardRemoteTestKeystore", "DEVICE_GUARD_REMOTE_TEST_KEYSTORE")

// Keep the bench identity stable across clean builds. This throwaway signer
// is independent of both debug and the externally configured pilot signer.
// With the update channel on, the keystore is fleet-critical: every later update
// must be signed by it (docs/secure-updates.md#remote-test-channel).
val remoteTestKeystore = if (remoteTestKeystorePath.isEmpty()) {
    rootProject.file(".gradle/device-guard-remote-test.p12")
} else {
    file(remoteTestKeystorePath)
}
val generateRemoteTestSigner by tasks.registering(Exec::class) {
    // A local copy keeps these closures free of the script object, which the
    // configuration cache cannot serialize.
    val keystore = remoteTestKeystore
    // Never mint a key at an explicit path: a missing durable keystore is an error
    // (verifyRemoteTestUpdateChannel), not a reason to start a new signer.
    val generate = remoteTestKeystorePath.isEmpty()
    outputs.file(keystore)
    onlyIf { generate && !keystore.exists() }
    doFirst { keystore.parentFile.mkdirs() }
    commandLine(
        File(System.getProperty("java.home"), "bin/keytool"), "-genkeypair",
        "-keystore", remoteTestKeystore, "-storetype", "PKCS12",
        "-storepass", "android", "-alias", "remote-test", "-keyalg", "RSA",
        "-keysize", "2048", "-validity", "3650", "-dname", "CN=Maakeh Remote Test",
    )
}

// Release signing fails closed. A release APK is signed only by an external
// signer (the pilot init script's DEVICE_GUARD_PILOT_* values, or the
// production init script). The shared Android debug keystore is never used for
// release. For CI and local release verification, an explicit
// -PdeviceGuardUnpublishedReleaseSigner=true selects a throwaway key that no
// device trusts; its APKs must never be distributed.
val unpublishedReleaseSignerName = "unpublishedRelease"
// GitHub code scanning (CodeQL autobuild) runs a plain `assemble` that cannot
// pass the property; its extractor environment selects the same throwaway key.
// This can only ever choose the untrusted key, never a distributable one.
val unpublishedReleaseSignerAllowed =
    providers.gradleProperty("deviceGuardUnpublishedReleaseSigner").orNull == "true" ||
        providers.environmentVariable("CODEQL_EXTRACTOR_JAVA_ROOT").isPresent
val unpublishedReleaseKeystore = rootProject.file(".gradle/device-guard-unpublished-release.p12")
val generateUnpublishedReleaseSigner by tasks.registering(Exec::class) {
    // Local vals only: a lambda that touches a script-level value captures the
    // script object, which the configuration cache cannot serialize.
    val keystore = unpublishedReleaseKeystore
    outputs.file(keystore)
    onlyIf { !keystore.exists() }
    doFirst { keystore.parentFile.mkdirs() }
    commandLine(
        File(System.getProperty("java.home"), "bin/keytool"), "-genkeypair",
        "-keystore", keystore, "-storetype", "PKCS12",
        "-storepass", "android", "-alias", "unpublished-release", "-keyalg", "RSA",
        "-keysize", "2048", "-validity", "3650",
        "-dname", "CN=Device Guard Unpublished Release",
    )
}

// Remote management v1 activation switch (docs/remote-management.md section 12, PR 9).
// One value decides both the release build's compiled REMOTE_ENROLMENT_ENABLED and
// whether release compiles the remote transport (src/remoteTest) instead of the
// local stub (src/localBuild), so the two can never diverge. It stays false until
// the owner explicitly approves activation. Flipping it is not enough on its own:
// the strict checks in verify<Variant>RemoteEnrolmentGate below and in
// tools/verify_release_apk.py refuse a release with the gate on, and must change in
// the same reviewed PR. The exact activation diff is in docs/remote-v1-activation.md.
val remoteEnrolmentInRelease = false

android {
    namespace = "com.example.lockdowndpc"
    compileSdk {
        version = release(37) { minorApiLevel = 1 }
    }

    defaultConfig {
        // The real application ID. It replaced the template ID
        // com.example.lockdowndpc, so a device enrolled under the old ID cannot
        // update in place and must be re-enrolled (docs/app-id-migration.md).
        // The Kotlin/Java namespace above is deliberately unchanged: it names
        // classes, not the installed package. updates/pilot/channel.json
        // packageName must equal this value.
        applicationId = "il.co.shalommaman.deviceguard"
        minSdk = 26
        targetSdk = 36
        // Every published pilot increments this identity so Android and the
        // signed update channel can perform an in-place, replay-safe update.
        versionCode = 29
        versionName = "0.7.7"
        // Device-matrix smoke suite (src/androidTest). CI runs it on emulators with
        // this app provisioned as device owner; see .github/workflows/device-matrix.yml.
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("boolean", "REMOTE_ENROLMENT_ENABLED", "false")
        // Production hardening defaults (debugging off, for example) follow
        // this build switch, not the application ID, which pilot and production
        // now share. Only gradle/production-identity.gradle turns it on.
        buildConfigField("boolean", "PRODUCTION_PROFILE", "false")
        // Update channels are an explicit build choice. Ordinary builds never
        // consume ambient properties or environment variables; only the remoteTest
        // build type reads its own deviceGuardRemoteTest* settings (see below).
        buildConfigField("String", "UPDATE_MANIFEST_URL", "".asBuildConfigString())
        buildConfigField("String", "UPDATE_PUBLIC_KEY", "".asBuildConfigString())
    }

    signingConfigs {
        create("remoteTest") {
            storeFile = remoteTestKeystore
            storeType = "PKCS12"
            storePassword = "android"
            keyAlias = "remote-test"
            keyPassword = "android"
        }
        create(unpublishedReleaseSignerName) {
            storeFile = unpublishedReleaseKeystore
            storeType = "PKCS12"
            storePassword = "android"
            keyAlias = "unpublished-release"
            keyPassword = "android"
        }
    }

    buildTypes {
        release {
            buildConfigField("boolean", "REMOTE_ENROLMENT_ENABLED", remoteEnrolmentInRelease.toString())
            isDebuggable = false
            isMinifyEnabled = true
            isShrinkResources = true
            // "pilot" exists only when gradle/pilot-signing.gradle received a
            // complete external signer. Never fall back to the debug keystore.
            signingConfig = signingConfigs.findByName("pilot")
                ?: signingConfigs.getByName(unpublishedReleaseSignerName)
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        create("remoteTest") {
            initWith(getByName("release"))
            matchingFallbacks += "release"
            applicationIdSuffix = ".remotetest"
            isDebuggable = false
            signingConfig = signingConfigs.getByName("remoteTest")
            buildConfigField("boolean", "REMOTE_ENROLMENT_ENABLED", "true")
            // Empty unless both channel settings are given; verifyRemoteTestUpdateChannel
            // refuses half a channel or a malformed one before any remoteTest build.
            val channelOn = remoteTestUpdateManifestUrl.isNotEmpty() && remoteTestUpdatePublicKey.isNotEmpty()
            buildConfigField("String", "UPDATE_MANIFEST_URL",
                (if (channelOn) remoteTestUpdateManifestUrl else "").asBuildConfigString())
            buildConfigField("String", "UPDATE_PUBLIC_KEY",
                (if (channelOn) remoteTestUpdatePublicKey else "").asBuildConfigString())
        }
    }

    // Local variants do not compile the remote-test transport, even before R8.
    // Release follows remoteEnrolmentInRelease; remoteTest always has the transport.
    sourceSets {
        getByName("debug").java.srcDir("src/localBuild/java")
        getByName("testDebug").java.srcDir("src/testLocalBuild/java")
        if (remoteEnrolmentInRelease) {
            getByName("release").java.srcDir("src/remoteTest/java")
            getByName("release").manifest.srcFile("src/remoteTest/AndroidManifest.xml")
            getByName("testRelease").java.srcDir("src/testRemoteTest/java")
        } else {
            getByName("release").java.srcDir("src/localBuild/java")
            getByName("testRelease").java.srcDir("src/testLocalBuild/java")
        }
        // The contract-vector replay and schema samples run in the JVM tests and,
        // unchanged, on ART in the device matrix (androidTest RemoteOnArtTest).
        // The vectors reach the device as test-APK assets from their one copy in docs/.
        getByName("test").kotlin.srcDir("src/sharedTest/java")
        getByName("androidTest").kotlin.srcDir("src/sharedTest/java")
        getByName("androidTest").assets.srcDir(rootProject.file("docs/remote-contract"))
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions.unitTests {
        isIncludeAndroidResources = true
        all {
            // Robolectric's Android framework sandbox uses reflection on JDK 17.
            it.jvmArgs(listOf(
                "java.base/java.lang",
                "java.base/java.util",
                "java.base/java.io",
                "java.base/java.net",
                "java.base/java.security",
                "java.base/java.text",
                "java.base/jdk.internal.access",
                "java.desktop/java.awt.font",
                "jdk.compiler/com.sun.tools.javac.api",
            ).map { modulePackage -> "--add-opens=$modulePackage=ALL-UNNAMED" })
            // Show assertion messages in CI logs; CI is the only place these tests run.
            it.testLogging {
                events("failed")
                exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
            }
        }
    }
}

androidComponents {
    finalizeDsl { extension ->
        val release = extension.buildTypes.getByName("release")
        check(!release.isDebuggable && release.isMinifyEnabled && release.isShrinkResources) {
            "Release must be non-debuggable with code and resource shrinking enabled."
        }
    }
    onVariants(selector().withBuildType("release")) { variant ->
        // buildConfigFields can only be read after configuration, so check it in a task
        // that every release build of this variant runs first.
        val fields = variant.buildConfigFields
        val variantName = variant.name
        val capitalized = variantName.replaceFirstChar { it.uppercase() }
        val gateCheck = tasks.register("verify${capitalized}RemoteEnrolmentGate") {
            group = "verification"
            doLast {
                val gate = fields?.get()?.get("REMOTE_ENROLMENT_ENABLED")
                check(gate?.type == "boolean" && gate.value.toString() == "false") {
                    "$variantName must set REMOTE_ENROLMENT_ENABLED=false."
                }
            }
        }
        tasks.matching { it.name == "pre${capitalized}Build" }.configureEach { dependsOn(gateCheck) }
    }
}

// Problems with the remote-test channel settings, found at configuration time but
// reported only when a remoteTest build runs, so debug and release are unaffected.
fun remoteTestUpdateChannelProblems(): List<String> {
    val problems = mutableListOf<String>()
    val url = remoteTestUpdateManifestUrl
    val key = remoteTestUpdatePublicKey
    if (url.isEmpty() != key.isEmpty()) {
        problems += "The remote-test update channel needs both deviceGuardRemoteTestUpdateManifestUrl " +
            "(DEVICE_GUARD_REMOTE_TEST_UPDATE_MANIFEST_URL) and deviceGuardRemoteTestUpdatePublicKey " +
            "(DEVICE_GUARD_REMOTE_TEST_UPDATE_PUBLIC_KEY), or neither. Only " +
            (if (url.isEmpty()) "the public key" else "the manifest URL") + " is set."
    }
    if (url.isNotEmpty()) {
        val clean = try {
            val uri = URI(url)
            uri.scheme.equals("https", ignoreCase = true) && !uri.host.isNullOrBlank() &&
                uri.userInfo == null && uri.fragment == null && uri.rawQuery == null
        } catch (_: Exception) {
            false
        }
        if (!clean) problems += "Remote-test update manifest URL must be a clean HTTPS URL (no credentials, query or fragment)."
    }
    if (key.isNotEmpty()) {
        val p256 = try {
            val parsed = KeyFactory.getInstance("EC").generatePublic(
                X509EncodedKeySpec(Base64.getDecoder().decode(key)))
            val expected = AlgorithmParameters.getInstance("EC").apply {
                init(ECGenParameterSpec("secp256r1"))
            }.getParameterSpec(ECParameterSpec::class.java)
            parsed is ECPublicKey && parsed.params.curve == expected.curve &&
                parsed.params.generator == expected.generator && parsed.params.order == expected.order &&
                parsed.params.cofactor == expected.cofactor
        } catch (_: Exception) {
            false
        }
        if (!p256) problems += "Remote-test update public key must be a Base64 DER (X.509) EC P-256 public key."
    }
    if (url.isNotEmpty() && key.isNotEmpty() && remoteTestApkSignerSha256.isEmpty()) {
        problems += "The remote-test update channel needs deviceGuardRemoteTestApkSignerSha256 " +
            "(DEVICE_GUARD_REMOTE_TEST_APK_SIGNER_SHA256): the SHA-256 of the enrolled APK's signing certificate."
    }
    // The default keystore lives in this checkout and dies with it; tablets enrolled
    // under it could then never take a fix without a factory reset.
    if (url.isNotEmpty() && key.isNotEmpty() && remoteTestKeystorePath.isEmpty()) {
        problems += "The remote-test update channel needs deviceGuardRemoteTestKeystore " +
            "(DEVICE_GUARD_REMOTE_TEST_KEYSTORE): a durable, backed-up keystore outside the checkout."
    }
    // Without an explicit, raised versionCode a channel build silently reuses the source
    // versionCode and enrolled tablets see no update.
    if (url.isNotEmpty() && key.isNotEmpty() && remoteTestVersionCode.isEmpty()) {
        problems += "The remote-test update channel needs deviceGuardRemoteTestVersionCode " +
            "(DEVICE_GUARD_REMOTE_TEST_VERSION_CODE), above every versionCode already published or enrolled."
    }
    if (remoteTestApkSignerSha256.isNotEmpty() && !Regex("[0-9a-f]{64}").matches(remoteTestApkSignerSha256)) {
        problems += "deviceGuardRemoteTestApkSignerSha256 must be 64 hexadecimal digits (colons allowed)."
    }
    if (remoteTestVersionCode.isNotEmpty()) {
        val code = remoteTestVersionCode.toLongOrNull()
        if (!Regex("[1-9][0-9]{0,9}").matches(remoteTestVersionCode) || code == null ||
            code > 2_100_000_000L || code <= android.defaultConfig.versionCode!!.toLong()
        ) {
            problems += "deviceGuardRemoteTestVersionCode must be above the source versionCode " +
                "(${android.defaultConfig.versionCode}) and at most 2100000000."
        }
    }
    if (remoteTestKeystorePath.isNotEmpty() && !remoteTestKeystore.isFile) {
        problems += "Remote-test keystore not found: $remoteTestKeystore. An explicit keystore is never generated."
    }
    return problems
}

androidComponents {
    onVariants(selector().withBuildType("remoteTest")) { variant ->
        remoteTestVersionCode.toIntOrNull()
            ?.takeIf { it > android.defaultConfig.versionCode!! }
            ?.let { code -> variant.outputs.forEach { it.versionCode.set(code) } }
        // Plain values only: the configuration cache cannot serialize the script object.
        val problems = remoteTestUpdateChannelProblems()
        val keystore = remoteTestKeystore
        val expectedSigner = remoteTestApkSignerSha256
        val channelOn = remoteTestUpdateManifestUrl.isNotEmpty() && remoteTestUpdatePublicKey.isNotEmpty()
        val gate = tasks.register("verifyRemoteTestUpdateChannel") {
            group = "verification"
            description = "Refuses a half, malformed or wrongly signed remote-test update channel."
            dependsOn(generateRemoteTestSigner)
            doLast {
                if (problems.isNotEmpty()) throw GradleException(problems.joinToString("\n"))
                if (expectedSigner.isEmpty()) return@doLast
                val store = KeyStore.getInstance("PKCS12")
                keystore.inputStream().use { store.load(it, "android".toCharArray()) }
                val certificate = store.getCertificate("remote-test")
                    ?: throw GradleException("Remote-test keystore $keystore has no remote-test key.")
                val observed = MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
                    .joinToString("") { "%02x".format(it) }
                if (observed != expectedSigner) {
                    throw GradleException(
                        "Remote-test keystore $keystore signs with certificate SHA-256 $observed, not the " +
                            "expected $expectedSigner. Tablets enrolled with the expected signer cannot " +
                            "install this APK as an update. Use the keystore of the enrolled APK.")
                }
                if (channelOn) logger.lifecycle("Remote-test update channel ON, APK signer $observed")
            }
        }
        tasks.matching { it.name == "preRemoteTestBuild" }.configureEach { dependsOn(gate) }
    }
}

// The device matrix tests the debug app, which compiles the local stub instead of
// the remote-test transport. These remote-test classes have no stub twin, so the
// debug test APK compiles them as they are and RemoteOnArtTest runs them on ART:
// attestation key generation (AndroidRemoteIdentity) and the pinned trust manager.
// RemoteTransport.kt and the job service stay out: the stub defines RemoteTransport.
abstract class RemoteTestSourcesForDeviceTests : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sourceRoot: DirectoryProperty

    @get:Input
    abstract val files: ListProperty<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @get:Inject
    abstract val fileSystem: FileSystemOperations

    @TaskAction
    fun copy() {
        val included = files.get()
        val root = sourceRoot.get().asFile
        included.forEach { check(File(root, it).isFile) { "Missing remote-test source $it" } }
        fileSystem.sync {
            from(root) { include(included) }
            into(outputDir)
        }
    }
}

val remoteTestSourcesForDeviceTests = tasks.register<RemoteTestSourcesForDeviceTests>("remoteTestSourcesForDeviceTests") {
    sourceRoot.set(layout.projectDirectory.dir("src/remoteTest/java"))
    files.set(listOf(
        "com/example/lockdowndpc/policy/AndroidRemoteIdentity.kt",
        "com/example/lockdowndpc/policy/RemoteClientStore.kt",
        "com/example/lockdowndpc/remote/RemoteHttps.kt",
    ))
}

androidComponents {
    onVariants(selector().withBuildType("debug")) { variant ->
        variant.androidTest?.sources?.kotlin?.addGeneratedSourceDirectory(
            remoteTestSourcesForDeviceTests, RemoteTestSourcesForDeviceTests::outputDir)
    }
}

tasks.matching { it.name == "validateSigningRemoteTest" }.configureEach {
    dependsOn(generateRemoteTestSigner)
}

fun releaseSigningConfigName(): String? =
    android.buildTypes.getByName("release").signingConfig?.name

// Checked when the task graph is ready (after every init script has chosen the
// release signer) so a refusal happens before any work, including --dry-run.
gradle.taskGraph.whenReady {
    val packagesRelease = hasTask("${project.path}:packageRelease")
    check(!packagesRelease
            || releaseSigningConfigName() != unpublishedReleaseSignerName
            || unpublishedReleaseSignerAllowed) {
        "Release signing requires an external signer. Use the pilot or production init " +
            "script with its signing settings, or pass -PdeviceGuardUnpublishedReleaseSigner=true " +
            "for a throwaway-signed APK that must never be distributed."
    }
}

// Evaluated once the init scripts have chosen the signer, and stored by the
// configuration cache as a plain value.
val releaseUsesUnpublishedSigner = provider { releaseSigningConfigName() == unpublishedReleaseSignerName }
generateUnpublishedReleaseSigner.configure {
    val usesUnpublished = releaseUsesUnpublishedSigner
    onlyIf { usesUnpublished.get() }
}
tasks.matching { it.name == "validateSigningRelease" }.configureEach {
    dependsOn(generateUnpublishedReleaseSigner)
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.11.01")
    implementation(composeBom)

    implementation("androidx.core:core-ktx:1.16.0")
    // Per-app display language on API 26+. AppCompatDelegate.setApplicationLocales
    // forwards to the platform LocaleManager on API 33+ and persists the choice
    // itself below that; see AndroidManifest.xml and ui/AppLocales.kt.
    implementation("androidx.appcompat:appcompat:1.8.0")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    // Document-start scripts in the kiosk WebView (KioskWebCompat polyfills).
    implementation("androidx.webkit:webkit:1.14.0")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    debugImplementation("androidx.compose.ui:ui-tooling")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20260814")
    testImplementation("org.robolectric:robolectric:4.18.1")

    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}

tasks.register<Exec>("verifyRemoteTestIsolation") {
    group = "verification"
    dependsOn("assembleRelease", "assembleRemoteTest")
    commandLine(
        "python3",
        rootProject.file("tools/verify_remote_test_apk.py"),
        layout.buildDirectory.file("outputs/apk/release/app-release.apk").get().asFile,
        layout.buildDirectory.file("outputs/apk/remoteTest/app-remoteTest.apk").get().asFile,
    )
}

tasks.register<Exec>("verifyReleaseHardening") {
    dependsOn("assembleRelease")
    group = "verification"
    description = "Checks the release APK manifest and compiled remote-enrolment boundary."
    commandLine(
        "python3",
        rootProject.file("tools/verify_release_apk.py"),
        layout.buildDirectory.file("outputs/apk/release/app-release.apk").get().asFile,
    )
}

// Ordinary releases deliberately have no update channel. Keep this verification
// version-aware so a release bump never requires copying version literals into CI.
tasks.register<Exec>("verifyChannelDisabledRelease") {
    dependsOn("assembleRelease")
    group = "verification"
    description = "Verifies that the ordinary release APK has no update channel."
    commandLine(
        "python3",
        rootProject.file("tools/verify_pilot_apk.py"),
        "--apk", layout.buildDirectory.file("outputs/apk/release/app-release.apk").get().asFile,
        "--expected-package", android.defaultConfig.applicationId!!,
        "--expected-version-code", android.defaultConfig.versionCode.toString(),
        "--expected-version-name", android.defaultConfig.versionName!!,
        "--require-single-signer",
        "--expect-channel-disabled",
    )
}
