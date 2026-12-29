package com.example.bank

class HelpActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        webView.settings.javaScriptEnabled = true
        webView.webViewClient = if (offers) OfferClient() else if (terms) TermsClient() else HelpClient()
    }
}
