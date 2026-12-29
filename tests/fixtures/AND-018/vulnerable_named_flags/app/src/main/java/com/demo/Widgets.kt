package com.demo

import android.app.PendingIntent
import android.content.Context
import android.content.Intent

object Widgets {
    private const val FLAGS = PendingIntent.FLAG_UPDATE_CURRENT

    fun open(context: Context): PendingIntent {
        val intent = Intent("com.demo.OPEN")
        return PendingIntent.getBroadcast(context, 0, intent, FLAGS)
    }
}
