package com.acme.app;

import android.database.sqlite.SQLiteDatabase;

class Outer {
    long getKey() {
        return 1;
    }

    static class Text {
        String getKey() {
            return "a";
        }

        void load(SQLiteDatabase db) {
            db.rawQuery("SELECT * FROM notes WHERE key='" + getKey() + "'", null);
        }
    }

    static class Child extends Text {
        void load(SQLiteDatabase db) {
            db.rawQuery("SELECT * FROM notes WHERE key='" + getKey() + "'", null);
        }
    }

    void inOneOfItsOwn(SQLiteDatabase db) {
        new Text() {
            void load(SQLiteDatabase db) {
                db.rawQuery("SELECT * FROM notes WHERE key='" + getKey() + "'", null);
            }
        }.load(db);
    }
}
