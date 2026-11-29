plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "net.checkhost.node"
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "net.checkhost.node"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    kotlinOptions {
        jvmTarget = "11"
    }
    // one APK per ABI, each shipping its own libclient.so + libxray.so
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
            isUniversalApk = false
        }
    }
    // unique versionCode per ABI (armeabi-v7a=11, arm64-v8a=12, x86=13,
    // x86_64=14); bump the 10 base for future releases
    applicationVariants.all {
        outputs.all {
            val abi = filters.firstOrNull()?.identifier
            if (abi != null) {
                val abiCode = when (abi) {
                    "arm64-v8a" -> 2
                    "armeabi-v7a" -> 1
                    "x86_64" -> 4
                    "x86" -> 3
                    else -> 0
                }
                (this as com.android.build.gradle.internal.api.ApkVariantOutputImpl)
                    .versionCodeOverride = 10 + abiCode
            }
        }
    }
    packaging {
        jniLibs {
            // the Go agent must stay executable on device
            useLegacyPackaging = true
        }
    }
}

// zero external dependencies: framework widgets only, so the build works
// offline with a plain SDK (the Go agent lives in src/main/jniLibs).
dependencies {}
