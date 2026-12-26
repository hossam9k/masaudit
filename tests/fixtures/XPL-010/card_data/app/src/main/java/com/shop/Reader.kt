package com.shop

import android.util.Log

class Reader(private val card: Card) : EmvCallback {
    override fun onConfirmCardNo(p0: String?) {
        Log.e(TAG, "onConfirmCardNo cardNo:$p0")
    }

    override fun onPinConfirmed(block: ByteArray) {
        val hexStr = block.toHex()
        Log.e(TAG, "onConfirm pin block:$hexStr")
    }

    fun onSwipe(track2: String, data: String) {
        Log.d(TAG, "swipe $track2")
        Log.d(TAG, "Track 1: $data")
        Log.d(TAG, "PAN: " + card.getPan())
        PosLogger.e(TAG, cardNo)
    }
}
