package com.shop

import android.util.Log

class MapScreen {
    fun onGesture(pan: Offset, track1: Track, itemView: View) {
        Log.d(TAG, "pan: $pan")
        Log.d(TAG, "track 1: ${track1.title}")
        Log.d(TAG, "playing $track1")
        AppLog.d(TAG, "pan=" + pan)
    }
}
