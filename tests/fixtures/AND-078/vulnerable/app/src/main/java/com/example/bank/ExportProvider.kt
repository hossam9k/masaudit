package com.example.bank

class ExportProvider : ContentProvider() {
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? {
        val name = uri.getQueryParameter("file") ?: return null
        return ParcelFileDescriptor.open(File("${context!!.filesDir}/$name"), MODE_READ_ONLY)
    }
}
