plugins { id("com.android.application") }
android {
    namespace = "com.example.bank"
    buildTypes {
        release {
            signingConfig = if (keystoreFile.exists()) signingConfigs.getByName("release") else signingConfigs.getByName("debug")
        }
    }
}
