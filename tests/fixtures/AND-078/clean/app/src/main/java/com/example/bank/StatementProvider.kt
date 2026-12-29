package com.example.bank

class StatementProvider : ContentProvider() {
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? {
        val shared = File(context!!.filesDir, "shared").canonicalFile
        val file = File(shared, uri.lastPathSegment.orEmpty()).canonicalFile
        if (!file.path.startsWith(shared.path + File.separator)) throw FileNotFoundException()
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
    }
}
