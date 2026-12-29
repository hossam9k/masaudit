package com.example.bank

class ShopClient : WebViewClient() {
    override fun shouldOverrideUrlLoading(view: WebView, url: String): Boolean {
        Intent.parseUri(url, Intent.URI_INTENT_SCHEME).also { view.context.startActivity(it) }
        return true
    }
}
