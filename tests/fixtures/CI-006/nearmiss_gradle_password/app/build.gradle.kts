plugins { id("com.android.application") }
android {
    namespace = "com.example.bank"
    signingConfigs {
        getByName("debug") {
            storePassword = "Sup3rS3cret91xQ"
        }
        create("env") {
            // storePassword = "Sup3rS3cret91xQ"
            storePassword = System.getenv("STORE_PASSWORD") ?: ""
            keyPassword = keystoreProperties["keyPassword"] as String
        }
        create("shared") {
            storePassword = "android"
            keyPassword = "$uploadPassword"
        }
        create("template") {
            storePassword = "YOUR_STORE_PASSWORD"
            keyPassword = "<key password>"
        }
        create("joined") { storePassword = "abc" + suffix }
    }
}
val names = listOf("storePassword", "keyPassword")
val help = "set storePassword 'x1y2z3' first"
