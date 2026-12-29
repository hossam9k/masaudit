package com.example.bank

class HelpClient(private val activity: Activity) : WebViewClient() {
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
        val target = Intent.parseUri(request.url.toString(), Intent.URI_INTENT_SCHEME).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
            component = null
            selector = null
        }
        activity.startActivity(target)
        return true
    }
}
