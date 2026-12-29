package com.example.bank

class TermsActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val url = intent.getStringExtra("url") ?: return
        if (isTrusted(url)) webView.loadUrl(url)
    }

    private fun isTrusted(url: String): Boolean = Uri.parse(url).host?.endsWith("bank.com") == true
}
