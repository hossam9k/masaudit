package com.example.bank;

public class AccountProvider extends ContentProvider {
    private SQLiteOpenHelper helper;

    @Override
    public int delete(Uri uri, String selection, String[] args) {
        return helper.getWritableDatabase().delete("accounts", "_id=" + uri.getLastPathSegment(), null);
    }
}
