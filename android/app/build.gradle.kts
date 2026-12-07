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
        versionCode = 2
        versionName = "0.2.0-dev"
    }
}
