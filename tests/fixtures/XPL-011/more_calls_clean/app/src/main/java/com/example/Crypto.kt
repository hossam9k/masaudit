package com.example

private const val key = "encryption_key_pref"

fun aes(key: String) = SecretKeySpec(key.toByteArray(Charsets.UTF_8), "AES")

fun sample() = SecretKeySpec(Constants.AES_KEY.toByteArray(), "AES")

fun factory(store: KeyStoreWrapper) = SupportOpenHelperFactory(store.unwrap(Constants.KEY_ALIAS))

fun fromConfig(config: Config) = SecretKeySpec(config.AES_KEY.toByteArray(), "AES")

fun store(key: String) = MMKV.mmkvWithID("session_store_id", MMKV.SINGLE_PROCESS_MODE, key)
