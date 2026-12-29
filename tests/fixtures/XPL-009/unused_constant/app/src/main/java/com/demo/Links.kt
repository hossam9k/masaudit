package com.demo

private const val OLD_URL = "http://old.acme.com/app"
private const val BASE_URL = "http://api.acme.com"
const val PUBLIC_URL = "http://public.acme.com/app"

fun url(path: String) = "$BASE_URL/$path"
