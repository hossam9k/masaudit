package com.shop

import android.util.Log

class Emv(private val card: Card) : EmvCallback {
    fun show(isCardNo: Boolean, loyaltyCardNo: String, cardNo: String) {
        Log.d(TAG, "last four ${card.last4}")
        Log.d(TAG, "masked ${card.maskedPan}")
        Log.d(TAG, "has number $isCardNo")
        Log.d(TAG, "loyalty cardNo: $loyaltyCardNo")
        Log.d(TAG, "same card ${cardNo == previous}")
        Log.d(TAG, "read ok, ${cardNo.length} digits")
    }
}
