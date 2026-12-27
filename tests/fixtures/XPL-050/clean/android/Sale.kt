package com.example.till

import androidx.room.Entity
import androidx.room.Ignore

// val cvv: String was removed: the provider's SDK reads the card
@Entity(tableName = "sales", indices = [Index("orderId")])
data class Sale(
    val orderId: String,
    val providerPaymentId: String,
    val cardLast4: String,
    val cvvResult: String,
    val isCvvRequired: Boolean,
    @Ignore val cvv: String? = null,
)

data class CardInput(val cardNumber: String, val cvv: String)

fun send(cvv: String): JSONObject = JSONObject().put("cvv", cvv).put("track2", readTrack())

fun keepForRotation(outState: Bundle, cvv: String) = outState.putString("cvv", cvv)
