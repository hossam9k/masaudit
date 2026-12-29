package com.example.bank

class NextActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        startActivity(Intent.parseUri(intent.getStringExtra("next"), 0))
    }
}
