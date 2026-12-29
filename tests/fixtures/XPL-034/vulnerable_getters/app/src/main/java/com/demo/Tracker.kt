package com.demo

import com.demo.analytics.AnalyticsTracker

class Tracker(private val events: ReceiptEvents) {
    fun sent(user: User) {
        AnalyticsTracker.track(events.RECEIPT_EMAIL_SENT, mapOf("to" to user.getEmail()))
        AnalyticsTracker.track(events.RECEIPT_PRINTED, mapOf("to" to user.homeAddress))
    }
}
