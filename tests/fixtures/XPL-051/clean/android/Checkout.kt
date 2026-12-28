package com.example.shop

import android.content.SharedPreferences
import java.io.File

class Checkout(private val prefs: SharedPreferences, private val dir: File) {
    fun remember(cardNumber: String) {
        prefs.edit().putString("card_number", cardNumber.takeLast(4)).apply()
    }

    fun queue(cardNumber: String, token: String) {
        val sale = mapOf("card_number" to mask(cardNumber), "providerToken" to token.length)
        File(dir, "sale.json").writeText(sale.toString())
    }
}
