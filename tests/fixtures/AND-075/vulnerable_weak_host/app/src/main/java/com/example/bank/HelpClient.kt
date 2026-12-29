package com.example.bank

class HelpClient : WebViewClient() {
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
        if (request.url.host?.endsWith("bank.com") == true) return false
        view.context.startActivity(Intent(Intent.ACTION_VIEW, request.url))
        return true
    }
}
