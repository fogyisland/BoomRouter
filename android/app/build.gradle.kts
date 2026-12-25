plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.boomingrouter.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.boomingrouter.app"
        minSdk = 24
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"

        ndk {
            // 预编译的 Rust 动态库支持的 ABI
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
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

    packaging {
        resources.excludes += setOf("META-INF/*.kotlin_module")
        jniLibs {
            // 直接按页对齐加载 .so，减小安装包体积
            useLegacyPackaging = false
        }
    }
}

dependencies {
    // 只使用 Android 官方 API（VpnService / WebView），不引入第三方依赖
}
