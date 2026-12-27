package com.example.till

class SaleDb(context: Context) : SQLiteOpenHelper(context, "till.db", null, 1) {
    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE cards (id INTEGER PRIMARY KEY, " + COL_CVV + " TEXT, expiry TEXT)")
    }

    fun remember(prefs: SharedPreferences, code: String) {
        prefs.edit().putString("last_cvv", code).apply()
    }

    fun queue(dir: File, trackData: String, cardNumber: String) {
        File(dir, "pending.txt").appendText(trackData)
    }
}
