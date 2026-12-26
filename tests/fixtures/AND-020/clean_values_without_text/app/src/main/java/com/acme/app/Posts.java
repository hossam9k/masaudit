package com.acme.app;

import android.database.sqlite.SQLiteDatabase;

class Posts {
    void markSeen(SQLiteDatabase db, boolean isSeen, String postId) {
        String sql = "UPDATE posts SET is_seen=" + SqlUtils.boolToSql(isSeen)
                     + " WHERE post_id=?";
        db.execSQL(sql, new String[]{postId});
    }

    void markRead(SQLiteDatabase db, Post post) {
        db.execSQL("UPDATE posts SET is_read=" + booleanToInt(post.isRead()));
    }
}
