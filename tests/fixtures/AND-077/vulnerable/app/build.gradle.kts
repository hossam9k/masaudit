plugins { id("com.android.application") }
android {
    namespace = "com.example.bank"
    buildTypes {
        release {
            isMinifyEnabled = true
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}
