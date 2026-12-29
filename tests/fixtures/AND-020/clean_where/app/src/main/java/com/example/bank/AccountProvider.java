package com.example.bank;

public class AccountProvider extends ContentProvider {
    private static final UriMatcher MATCHER = new UriMatcher(UriMatcher.NO_MATCH);
    private SQLiteOpenHelper helper;

    static {
        MATCHER.addURI("com.example.bank", "accounts/#", 1);
    }

    @Override
    public int delete(Uri uri, String selection, String[] args) {
        if (MATCHER.match(uri) != 1) throw new IllegalArgumentException();
        return helper.getWritableDatabase().delete("accounts", "_id=" + uri.getLastPathSegment(), null);
    }
}
