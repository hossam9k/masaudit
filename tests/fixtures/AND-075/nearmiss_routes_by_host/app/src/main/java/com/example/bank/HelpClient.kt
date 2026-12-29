package com.example.bank

class HelpClient : WebViewClient() {
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
        val host = request.url.host.orEmpty()
        if (host == "bank.com" || host.endsWith(".bank.com")) return false
        view.context.startActivity(Intent(Intent.ACTION_VIEW, request.url))
        return true
    }
}
