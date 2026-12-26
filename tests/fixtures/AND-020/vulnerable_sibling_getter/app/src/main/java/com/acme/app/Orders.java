package com.acme.app;

import android.database.sqlite.SQLiteDatabase;

class Orders {
    void coupon(SQLiteDatabase db, Coupon coupon) {
        db.rawQuery("SELECT * FROM coupons WHERE number=" + coupon.getNumber(), null);
    }

    void order(SQLiteDatabase db, Order order) {
        db.rawQuery("SELECT * FROM orders WHERE number=" + order.getNumber(), null);
    }
}
