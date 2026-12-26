package com.acme.app;

import android.database.sqlite.SQLiteDatabase;

class Accounts {
    void open(SQLiteDatabase db, Account account) {
        db.rawQuery("SELECT * FROM accounts WHERE key=" + account.getKey(), null);
    }
}
