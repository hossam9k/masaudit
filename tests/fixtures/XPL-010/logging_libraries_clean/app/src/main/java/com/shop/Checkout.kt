package com.shop

import co.touchlab.kermit.Logger
import io.github.aakira.napier.Napier
import timber.log.Timber

class Checkout(private val session: Session, private val card: Card) {
    fun pay(cardNumber: String, password: String) {
        Napier.d("token refreshed")
        Napier.e(tag = "Checkout") { "has password ${password.isNotEmpty()}" }
        Timber.tag("Checkout").i("token length ${session.accessToken.length}")
        Logger.e { "last four ${card.last4}" }
        Logger.withTag("Checkout").d("paid")
        Logger.i { "token=${session.accessToken}" }
    }
}

fun Logger.card(cardNumber: String) {
    send(mask(cardNumber))
}
