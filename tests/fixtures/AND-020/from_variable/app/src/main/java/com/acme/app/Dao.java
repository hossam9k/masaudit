package com.acme.app;

import android.database.sqlite.SQLiteDatabase;

public class Dao {
    void find(SQLiteDatabase db, String userName) {
        String sql = "SELECT * FROM users WHERE name='" + userName + "'";
        db.rawQuery(sql, null);
    }
}
