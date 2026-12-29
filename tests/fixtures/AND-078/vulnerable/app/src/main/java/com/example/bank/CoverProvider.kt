package com.example.bank

class CoverProvider : ContentProvider() {
    override fun openFile(uri: Uri, mode: String) =
        ParcelFileDescriptor.open(File(uri.path!!), ParcelFileDescriptor.MODE_READ_ONLY)
}
