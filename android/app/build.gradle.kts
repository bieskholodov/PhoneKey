plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.bies.phonekey"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.bies.phonekey"
        minSdk = 31
        targetSdk = 35
        versionCode = 3
        versionName = "0.3.0-dev"
    }
}

dependencies {
    implementation("androidx.biometric:biometric:1.1.0")
}
