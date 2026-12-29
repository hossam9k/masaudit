package com.example.bank

class StatementProvider : ContentProvider() {
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? =
        ParcelFileDescriptor.open(File(context!!.filesDir, uri.lastPathSegment!!), MODE_READ_ONLY)
}
