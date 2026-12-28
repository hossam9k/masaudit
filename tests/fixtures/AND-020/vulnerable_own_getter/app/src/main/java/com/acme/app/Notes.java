package com.acme.app;

import android.database.sqlite.SQLiteDatabase;

class Notes {
    private String key;

    String getKey() {
        return key;
    }

    long getKey(int version) {
        return version;
    }

    void load(SQLiteDatabase db) {
        db.rawQuery("SELECT * FROM notes WHERE key='" + getKey() + "'", null);
    }

    static class Entry {
        long getKey() {
            return 1;
        }
    }
}
