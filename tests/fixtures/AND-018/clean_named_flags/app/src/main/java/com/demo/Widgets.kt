package com.demo

import android.app.PendingIntent
import android.content.Context
import android.content.Intent

object Widgets {
    private const val FLAGS = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE

    fun open(context: Context): PendingIntent {
        val intent = Intent("com.demo.OPEN")
        return PendingIntent.getBroadcast(context, 0, intent, FLAGS)
    }

    fun refresh(context: Context, widget: Class<*>): PendingIntent {
        val intent = Intent(context, widget)
        intent.action = "com.demo.REFRESH"
        return PendingIntent.getBroadcast(context, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT)
    }
}
