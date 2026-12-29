package com.example

fun client() = OkHttpClient.Builder()
    .hostnameVerifier { host, session ->
        Timber.d("host $host")
        OkHostnameVerifier.verify(host, session)
    }
    .build()
