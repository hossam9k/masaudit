package com.acme.app

class Labels(private val db: SQLiteDatabase) {
    fun find(prefix: String, count: Int) {
        val label = prefix + count * 2
        val sql = "SELECT * FROM users WHERE label=$label"
        db.rawQuery(sql, null)
    }
}
