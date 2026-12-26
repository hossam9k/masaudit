package com.acme.app;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

class Feeds {
    void reset(SQLiteDatabase db, Feed feed) {
        String sql = "UPDATE feeds"
                + " SET page=0 WHERE _id=" + feed.getId();
        db.execSQL(sql);
    }

    Cursor byId(SQLiteDatabase db, long key) {
        return db.rawQuery("SELECT * FROM feeds WHERE _id=" + key, null);
    }

    String label(String key) {
        return key;
    }
}
