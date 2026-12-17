plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.rustmesh.vpn"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.rustmesh.vpn"
        minSdk = 26
        targetSdk = 35
        versionCode = 43
        versionName = "0.16.7"
        // Les .so Rust sont dans src/main/jniLibs (cargo ndk -o ...)
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }

    // Keystore optionnel (fixe l'empreinte du signataire) : ANDROID_KEYSTORE_FILE + ANDROID_KEYSTORE_PASSWORD
    // (défaut android), ANDROID_KEY_ALIAS (défaut androiddebugkey), ANDROID_KEY_PASSWORD. Absent : clé debug par défaut.
    val ksFile = System.getenv("ANDROID_KEYSTORE_FILE")?.takeIf { it.isNotEmpty() }
    if (ksFile != null) {
        signingConfigs {
            create("fixed") {
                storeFile = file(ksFile)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")?.takeIf { it.isNotEmpty() } ?: "android"
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")?.takeIf { it.isNotEmpty() } ?: "androiddebugkey"
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")?.takeIf { it.isNotEmpty() } ?: storePassword
            }
        }
        buildTypes.getByName("debug").signingConfig = signingConfigs.getByName("fixed")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    // Scanner de QR code de Google Play Services : aucune permission caméra requise.
    implementation("com.google.android.gms:play-services-code-scanner:16.1.0")
}
