package com.acme.app;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

class Row {
    private long id;

    long getId() {
        return id;
    }

    Cursor load(SQLiteDatabase db) {
        return db.rawQuery("SELECT * FROM rows WHERE id = '" + getId() + "'", null);
    }

    void delete(SQLiteDatabase db) {
        db.execSQL("DELETE FROM rows WHERE id=" + this.getId());
    }
}
