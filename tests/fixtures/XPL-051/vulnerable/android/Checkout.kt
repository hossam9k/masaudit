package com.example.shop

import android.content.SharedPreferences
import java.io.File

class Checkout(private val prefs: SharedPreferences, private val dir: File) {
    fun remember(pan: String) {
        prefs.edit().putString("card_number", pan).apply()
    }

    fun queue(cardNumber: String, amount: Long) {
        val sale = mapOf("card_number" to cardNumber, "amount" to amount)
        File(dir, "sale.json").writeText(sale.toString())
    }
}
