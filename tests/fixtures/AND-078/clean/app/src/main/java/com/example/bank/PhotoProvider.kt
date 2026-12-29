package com.example.bank

class PhotoProvider : ContentProvider() {
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? {
        val id = uri.lastPathSegment!!.toLong()
        return ParcelFileDescriptor.open(File(context!!.filesDir, "$id.jpg"), MODE_READ_ONLY)
    }
}
