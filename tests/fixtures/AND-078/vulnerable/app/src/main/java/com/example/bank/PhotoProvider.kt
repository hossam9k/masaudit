package com.example.bank

class PhotoProvider : ContentProvider() {
    override fun openAssetFile(uri: Uri, mode: String): AssetFileDescriptor? {
        val name = uri.pathSegments.last()
        val file = context!!.cacheDir.resolve(name)
        return AssetFileDescriptor(ParcelFileDescriptor.open(file, MODE_READ_ONLY), 0, -1)
    }
}
