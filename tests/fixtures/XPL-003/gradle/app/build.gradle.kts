android {
    defaultConfig {
        buildConfigField("String", "CLIENT_SECRET", "\"q8Zt5vLp2XwRk9Nd\"")
        buildConfigField("String", "API_SECRET", "\"${properties["apiSecret"]}\"")
        buildConfigField("String", "SIGNING_KEY", System.getenv("SIGNING_KEY"))
        buildConfigField("String", "CLIENT_ID", "\"q8Zt5vLp2XwRk9Nd\"")
        buildConfigField("String", "SECRET_PREFIX", "\"client_secret\"")
    }
}
