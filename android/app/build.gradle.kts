plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val guestOut = rootProject.file("../guest/build/out")
val harnessDir = rootProject.file("../guest/harness")
val generatedAssets = layout.buildDirectory.dir("generated/guestAssets")

val copyGuestAssets by tasks.registering(Copy::class) {
    from(guestOut) {
        include("Image", "initrd.img", "version.txt")
        into("guest")
    }
    from(harnessDir) {
        include("rules.yaml")
    }
    into(generatedAssets)
}

android {
    namespace = "dev.plugscope"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.plugscope"
        minSdk = 33
        targetSdk = 36
        versionCode = 2
        versionName = "0.2.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        aidl = true
        buildConfig = true
    }
    sourceSets["main"].assets.srcDir(generatedAssets)
    androidResources {
        noCompress += listOf("img")
    }
    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
        jniLibs.keepDebugSymbols += "**/*.so"
    }
}

kotlin {
    jvmToolchain(17)
}

tasks.named("preBuild") { dependsOn(copyGuestAssets) }

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.09.00")
    implementation(composeBom)
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.2")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.2")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    implementation("com.github.MuntashirAkon:libadb-android:3.1.1")
    implementation("org.bouncycastle:bcpkix-jdk15to18:1.81")
    // libadb needs a bundled Conscrypt for TLS 1.3 keying material; the platform copy is hidden API.
    implementation("org.conscrypt:conscrypt-android:2.10.0")
}
