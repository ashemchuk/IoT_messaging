plugins {
    id("com.android.application") version "9.4.0"
}

repositories {
    google()
    mavenCentral()
}

android {
    namespace = "iot.android"
    compileSdk = 37
    defaultConfig {
        applicationId = "iot.android"
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "0.1"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":protocol"))
}
