plugins { id("com.android.application") }
android {
    namespace = "com.example.bank"
    signingConfigs {
        getByName("debug") { storePassword = "android" }
        create("release") {
            storeFile = file("../keys/upload.jks")
            storePassword = "Sup3rS3cret91xQ"
            keyAlias = "upload"
            keyPassword = "Sup3rS3cret91xQ"
        }
        create("staging") { storePassword = "St4gingPass"; keyPassword = "St4gingPass" }
    }
}
