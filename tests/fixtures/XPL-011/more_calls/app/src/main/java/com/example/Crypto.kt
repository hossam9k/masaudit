package com.example

private const val DB_KEY = "q8Zt5vLp2XwRk9Nd"

fun aes() = SecretKeySpec(Constants.AES_KEY.toByteArray(Charsets.UTF_8), "AES")

fun factory() = SupportOpenHelperFactory(DB_KEY.toByteArray())

fun store() = MMKV.mmkvWithID("session", MMKV.SINGLE_PROCESS_MODE, "q8Zt5vLp2XwRk9Nd")

fun token() = JWT.create().withSubject("app").sign(Algorithm.HMAC256("q8Zt5vLp2XwRk9Nd"))

fun fromBuild() = SecretKeySpec(BuildConfig.PAY_KEY.toByteArray(), "AES")
