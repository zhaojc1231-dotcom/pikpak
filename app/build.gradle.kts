plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.yourname.pikpakpreview"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.yourname.pikpakpreview"
        minSdk = 27
        targetSdk = 34
        versionCode = 2
        versionName = "1.1.0"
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

repositories {
    google()
    mavenCentral()
    maven { url = uri("https://api.xposed.info/") }
}

dependencies {
    // 只在编译期使用，运行时由 LSPosed 提供
    compileOnly("de.robv.android.xposed:api:82")
}
