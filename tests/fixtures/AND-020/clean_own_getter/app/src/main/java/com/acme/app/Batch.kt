package com.acme.app

import android.database.sqlite.SQLiteDatabase

class Batch(private val rows: List<String>, private val db: SQLiteDatabase) {
    fun size(): Int = rows.size

    fun first() = db.rawQuery("SELECT * FROM rows WHERE position < ${size()}", null)

    fun all() {
        db.transaction {
            db.execSQL("DELETE FROM rows WHERE position < '" + size() + "'")
        }
    }
}
