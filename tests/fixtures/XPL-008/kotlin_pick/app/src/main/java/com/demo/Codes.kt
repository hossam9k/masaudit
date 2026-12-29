package com.demo

class Codes(private val alphabet: String) {
    fun newOtp(): String {
        val otp = (100000..999999).random()
        return otp.toString()
    }

    fun sessionToken() = (1..32).map { alphabet.random() }.joinToString("")
}
