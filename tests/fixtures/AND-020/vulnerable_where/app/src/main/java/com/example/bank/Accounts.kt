package com.example.bank

class Accounts(private val db: SQLiteDatabase, private val dao: AccountDao) {
    fun find(name: String) = db.query("accounts", null, "name = '$name'", null, null, null, null)

    fun remove(name: String) = db.delete("accounts", "name='$name'", null)

    fun raw(name: String) = dao.raw(SimpleSQLiteQuery("SELECT * FROM accounts WHERE name = '$name'"))

    fun open(database: SupportSQLiteDatabase, name: String) =
        database.query("SELECT * FROM accounts WHERE name = '$name'")
}
