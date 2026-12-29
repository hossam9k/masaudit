package com.example.bank

class Plugins(private val context: Context) {
    fun load(name: String): Class<*> {
        val other = context.createPackageContext(name, Context.CONTEXT_INCLUDE_CODE or Context.CONTEXT_IGNORE_SECURITY)
        return other.classLoader.loadClass("$name.Plugin")
    }

    fun numeric(name: String) = context.createPackageContext(name, 3).classLoader
}
