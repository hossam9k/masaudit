package com.shop

import co.touchlab.kermit.Logger
import io.github.aakira.napier.Napier
import timber.log.Timber

class Checkout(private val session: Session) {
    fun pay(cardNumber: String, password: String) {
        Napier.d("saved token=${session.accessToken}")
        Napier.e(tag = "Checkout") { "pw: $password" }
        Timber.tag("Checkout").i("pw: " + password)
        Logger.e { "card number: $cardNumber" }
        Logger.withTag("Checkout").d("card number: $cardNumber")
        Logger.i(tag = "Checkout") {
            "card number: $cardNumber"
        }
    }
}
