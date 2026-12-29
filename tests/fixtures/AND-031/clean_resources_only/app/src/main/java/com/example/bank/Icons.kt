package com.example.bank

class Icons(private val context: Context) {
    // Reads drawables only: without CONTEXT_INCLUDE_CODE the other app's classes aren't loaded.
    fun icons(name: String) = context.createPackageContext(name, Context.CONTEXT_IGNORE_SECURITY).resources

    fun mine() = context.createPackageContext(context.packageName, Context.CONTEXT_INCLUDE_CODE)

    fun strings(name: String) = context.createPackageContext(name, 0).resources
}
