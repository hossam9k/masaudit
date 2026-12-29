package com.example.bank;

class Ledger {
    private SQLiteDatabase db;

    int rename(String from, ContentValues values) {
        String where = "name = '" + from + "'";
        return db.update("ledger", values, where, null);
    }
}
