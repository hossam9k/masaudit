package com.acme.app

import android.database.sqlite.SQLiteDatabase

class Label(private val note: Note, private val db: SQLiteDatabase) {
    fun getKey(): Long = 1

    fun load() = with(note) {
        db.rawQuery("SELECT * FROM notes WHERE key='" + getKey() + "'", null)
    }
}
