package com.demo

import com.demo.analytics.AnalyticsTracker

class Tracker(private val phoneRepository: PhoneRepository, private val events: ReceiptEvents) {
    fun track(stat: String, properties: Map<String, String>) {
        phoneRepository.send(stat, properties)                       // the wrapper itself, not an event
    }

    fun receiptFailed(reason: String) {
        track(events.RECEIPT_EMAIL_FAILED, mapOf("reason" to reason))
    }

    fun formViewed(isWpcom: Boolean) {
        AnalyticsTracker.track(usernamePasswordFlow(isWpcom), Step.USERNAME_PASSWORD)
    }

    fun addressRejected(error: Throwable?) {
        val invalidAddressException = error as? InvalidAddressException
        AnalyticsTracker.track("address_step", mapOf("cause" to invalidAddressException?.code))
    }

    fun siteFound(siteAddress: String) {
        AnalyticsTracker.track("site_found", mapOf("site" to siteAddress))
    }
}
