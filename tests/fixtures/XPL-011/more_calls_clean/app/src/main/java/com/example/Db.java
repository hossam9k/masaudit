package com.example;

class Db {
    SQLiteDatabase open(File f) {
        return SQLiteDatabase.openOrCreateDatabase(f, null);
    }
}
