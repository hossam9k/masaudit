package com.demo

import com.demo.analytics.AnalyticsTracker

class Discovery(private val analyticsTracker: AnalyticsTracker) {
    fun report(siteAddress: String) {
        analyticsTracker.track(
            stat = Event.SITE_DISCOVERY,
            properties = mapOf(
                "user_entered_address" to siteAddressFlow.value,
                "fetched_address" to siteAddress
            )
        )
    }
}
