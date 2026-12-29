package com.example.bank

class Shortcuts(private val store: ShortcutStore, private val context: Context) {
    // The app wrote this text itself with toUri().
    fun open(id: Long) = context.startActivity(Intent.parseUri(store.savedIntent(id), 0))
}
