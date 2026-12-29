package com.example.bank

class MapClient : WebViewClient() {
    // Map links leave the WebView: the host only picks which app opens them.
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
        if (request.url.host?.contains("google.com") == true) {
            openMaps(request.url)
            return true
        }
        openBrowser(request.url)
        return true
    }
}
