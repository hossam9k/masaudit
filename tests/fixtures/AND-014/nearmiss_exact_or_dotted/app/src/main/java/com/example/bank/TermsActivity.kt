package com.example.bank

class TermsActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val uri = intent.data ?: return
        // evilbank.com ends with "bank.com", so host.endsWith("bank.com") isn't enough.
        if (uri.host in allowedHosts) webView.loadUrl(uri.toString())
    }
}
