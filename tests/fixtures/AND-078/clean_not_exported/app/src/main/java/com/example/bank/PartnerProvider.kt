package com.example.bank

class PartnerProvider : ContentProvider() {
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? =
        ParcelFileDescriptor.open(File(context!!.filesDir, uri.lastPathSegment!!), MODE_READ_ONLY)
}
