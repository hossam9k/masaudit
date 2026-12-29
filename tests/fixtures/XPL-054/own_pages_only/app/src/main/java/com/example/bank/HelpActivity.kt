package com.example.bank

class HelpActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        webView.webChromeClient = object : WebChromeClient() {
            override fun onPermissionRequest(request: PermissionRequest) {
                request.grant(request.resources)
            }
        }
        webView.loadUrl("file:///android_asset/help/index.html")
    }
}
