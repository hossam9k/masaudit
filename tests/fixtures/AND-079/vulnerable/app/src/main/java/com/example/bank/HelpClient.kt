package com.example.bank

class HelpClient(private val activity: Activity) : WebViewClient() {
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
        val url = request.url.toString()
        if (url.startsWith("intent://")) {
            val target = Intent.parseUri(url, Intent.URI_INTENT_SCHEME)
            activity.startActivity(target)
            return true
        }
        return false
    }
}
