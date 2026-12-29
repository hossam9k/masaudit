package com.example

import io.netty.handler.ssl.util.InsecureTrustManagerFactory

fun client() = OkHttpClient.Builder()
    .hostnameVerifier { host, _ ->
        Timber.tag("Tls").d("host $host")
        true
    }
    .build()

fun context() = SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE).build()
