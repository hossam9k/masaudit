package com.shop

import android.util.Log

object AppLog {
    fun d(tag: String, message: String) = write(Log.DEBUG, tag, message)

    fun e(tag: String, message: String) {
        Log.e(tag, message)
    }

    private fun write(priority: Int, tag: String, message: String) {
        if (!BuildConfig.DEBUG) return
        Log.println(priority, tag, message)
    }
}
