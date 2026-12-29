package com.example;

class Db {
    SQLiteDatabase open(File f) {
        return SQLiteDatabase.openOrCreateDatabase(f, "q8Zt5vLp2XwRk9Nd", null, null);
    }
}
