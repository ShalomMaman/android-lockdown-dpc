import javax.inject.Inject

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

fun String.asBuildConfigString(): String =
    "\"" + replace("\\", "\\\\").replace("\"", "\\\"") + "\""

// Keep the bench identity stable across clean builds. This throwaway signer
// is independent of both debug and the externally configured pilot signer.
val remoteTestKeystore = rootProject.file(".gradle/device-guard-remote-test.p12")
val generateRemoteTestSigner by tasks.registering(Exec::class) {
    // A local copy keeps these closures free of the script object, which the
    // configuration cache cannot serialize.
    val keystore = remoteTestKeystore
    outputs.file(keystore)
    onlyIf { !keystore.exists() }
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
        versionCode = 27
        versionName = "0.7.5"
        // Device-matrix smoke suite (src/androidTest). CI runs it on emulators with
        // this app provisioned as device owner; see .github/workflows/device-matrix.yml.
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("boolean", "REMOTE_ENROLMENT_ENABLED", "false")
        // Production hardening defaults (debugging off, for example) follow
        // this build switch, not the application ID, which pilot and production
        // now share. Only gradle/production-identity.gradle turns it on.
        buildConfigField("boolean", "PRODUCTION_PROFILE", "false")
        // Update channels are an explicit build choice. Ordinary builds never
        // consume ambient properties or environment variables.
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
            buildConfigField("String", "UPDATE_MANIFEST_URL", "".asBuildConfigString())
            buildConfigField("String", "UPDATE_PUBLIC_KEY", "".asBuildConfigString())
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
