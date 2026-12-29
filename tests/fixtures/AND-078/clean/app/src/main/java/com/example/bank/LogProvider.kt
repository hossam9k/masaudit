package com.example.bank

class LogProvider : ContentProvider() {
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? {
        val log = logs.find(uri.lastPathSegment!!) ?: throw FileNotFoundException()
        return ParcelFileDescriptor.open(File(context!!.filesDir, log.fileName), MODE_READ_ONLY)
    }
}
