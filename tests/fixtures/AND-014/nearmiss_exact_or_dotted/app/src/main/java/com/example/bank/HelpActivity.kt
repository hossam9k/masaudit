package com.example.bank

class HelpActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val uri = intent.data ?: return finish()
        val host = uri.host.orEmpty()
        if (uri.scheme == "https" && (host == "bank.com" || host.endsWith(".bank.com"))) {
            webView.loadUrl(uri.toString())
        }
    }
}
