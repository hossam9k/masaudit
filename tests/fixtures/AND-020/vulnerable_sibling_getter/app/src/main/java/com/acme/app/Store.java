package com.acme.app;

import android.database.sqlite.SQLiteDatabase;

class Store {
    static class Row {
        private long id;

        long getId() {
            return id;
        }
    }

    static class User {
        private String id;

        String getId() {
            return id;
        }
    }

    void load(SQLiteDatabase db, User user) {
        db.rawQuery("SELECT * FROM users WHERE id = '" + user.getId() + "'", null);
    }

    void loadRow(SQLiteDatabase db, Row row) {
        db.rawQuery("SELECT * FROM rows WHERE id=" + row.getId(), null);
    }
}
