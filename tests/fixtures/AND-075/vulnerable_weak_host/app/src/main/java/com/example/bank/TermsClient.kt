package com.example.bank

class TermsClient : WebViewClient() {
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
        return !request.url.host.orEmpty().endsWith("bank.com")
    }
}
