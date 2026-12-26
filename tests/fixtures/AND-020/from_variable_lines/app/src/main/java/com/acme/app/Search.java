package com.acme.app;

import android.database.sqlite.SQLiteDatabase;

class Search {
    void byName(SQLiteDatabase db, String userName) {
        String sql = "SELECT * FROM users"
                + " WHERE name='" + userName + "'"
                + " ORDER BY name";
        db.rawQuery(sql, null);
    }

    void byLabel(SQLiteDatabase db, String text) {
        String sql = "SELECT * FROM users WHERE label="
                + normalize(text);
        db.rawQuery(sql, null);
    }
}
