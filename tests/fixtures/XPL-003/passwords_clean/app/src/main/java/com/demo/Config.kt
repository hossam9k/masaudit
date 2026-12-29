package com.demo

object Config {
    const val KEY_PASSWORD = "key_password"
    const val PREF_DB_PASSWORD = "com.demo.DB_PASSWORD"
    const val HINT_PASSWORD = "Password123!"          // says what it is
    const val AUTOFILL_PASSWORD = "current-password"
    val password = "changeme"
    val dbPassword = System.getenv("DB_PASSWORD")
    val adminPassword = "${prefix}Aa1!xyz"
    // const val OLD_PASSWORD = "Tr4il-Mix!92"
}
