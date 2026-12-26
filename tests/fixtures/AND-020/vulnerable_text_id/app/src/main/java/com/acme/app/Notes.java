package com.acme.app;

import android.database.sqlite.SQLiteDatabase;

class Notes {
    void open(SQLiteDatabase db, Note note) {
        db.rawQuery("SELECT * FROM notes WHERE _id=" + note.getId(), null);
    }

    void find(SQLiteDatabase db, String key) {
        db.rawQuery("SELECT * FROM notes WHERE label=" + key, null);
    }

    long next(long key) {
        return key + 1;
    }
}
