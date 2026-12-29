plugins { id("com.android.application") }
android {
    namespace = "com.example.bank"
    buildTypes {
        getByName("debug") { signingConfig = signingConfigs.getByName("debug") }
        create("benchmark") { signingConfig = signingConfigs.getByName("debug") }
        release {
            // signingConfig = signingConfigs.getByName("debug")
            signingConfig = signingConfigs.getByName("release")
        }
    }
}
