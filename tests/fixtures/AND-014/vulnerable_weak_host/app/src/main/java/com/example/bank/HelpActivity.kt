package com.example.bank

class HelpActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val uri = intent.data ?: return finish()
        if (uri.scheme == "https" && uri.host.orEmpty().endsWith("bank.com")) {
            webView.loadUrl(uri.toString())
        }
    }
}
