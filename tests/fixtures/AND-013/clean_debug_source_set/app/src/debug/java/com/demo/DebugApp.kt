package com.demo

import android.webkit.WebView

class DebugApp : App() {
    override fun onCreate() { super.onCreate(); WebView.setWebContentsDebuggingEnabled(true) }
}
