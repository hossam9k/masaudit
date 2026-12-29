package com.example.bank

class Accounts(private val db: SQLiteDatabase, private val resolver: ContentResolver) {
    fun find(name: String) = db.query(TABLE, null, "$COLUMN_NAME = ?", arrayOf(name), null, null, null)

    fun byId(id: Long) = db.delete(TABLE, "_id = $id", null)

    fun page(limit: Int) = db.query(SimpleSQLiteQuery("SELECT * FROM $TABLE LIMIT $limit"))

    fun many(names: List<String>) =
        db.delete(TABLE, "name IN (${names.joinToString(",") { "?" }})", names.toTypedArray())

    // The contacts provider runs this one, and checks it there.
    fun contact(key: String) = resolver.query(Contacts.CONTENT_URI, null, "lookup = '$key'", null, null)

    fun hash(digest: MessageDigest, bytes: ByteArray) = digest.update(bytes, 0, 4)

    private companion object {
        const val TABLE = "accounts"
        const val COLUMN_NAME = "name"
    }
}
