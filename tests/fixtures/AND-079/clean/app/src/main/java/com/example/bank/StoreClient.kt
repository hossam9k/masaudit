package com.example.bank

class StoreClient : WebViewClient() {
    // Only reads the fallback page out of the link; nothing is started from it.
    override fun shouldOverrideUrlLoading(view: WebView, url: String): Boolean {
        val parsed = Intent.parseUri(url, Intent.URI_INTENT_SCHEME)
        view.loadUrl(parsed.getStringExtra("browser_fallback_url") ?: HOME)
        return true
    }
}
