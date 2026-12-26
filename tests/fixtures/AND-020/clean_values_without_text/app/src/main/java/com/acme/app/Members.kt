package com.acme.app

class Members(private val db: SQLiteDatabase) {
    fun without(capability: Int) {
        val shift = capability * BIT_LENGTH
        val supported = Capability.SUPPORTED.serialize()
        val query = """
            SELECT _id FROM recipient
            WHERE (capabilities >> $shift) != $supported
        """
        db.rawQuery(query, null)
    }
}
