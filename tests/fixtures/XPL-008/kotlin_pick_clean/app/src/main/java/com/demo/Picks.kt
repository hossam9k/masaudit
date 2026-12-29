package com.demo

import java.security.SecureRandom
import kotlin.random.asKotlinRandom

class Picks(private val colors: List<Int>, private val alphabet: String) {
    fun color() = colors.random()

    fun retryDelay(): Long = (100L..900L).random()

    fun sessionToken() = (1..32).map { alphabet.random(SecureRandom().asKotlinRandom()) }.joinToString("")
}
