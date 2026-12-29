package com.demo

import com.demo.analytics.AnalyticsTracker

class Checkout(private val analyticsTracker: AnalyticsTracker) {
    fun report(order: Order) {
        analyticsTracker.track("order_placed", mapOf("shipping_address" to order.shippingAddress))
    }
}
