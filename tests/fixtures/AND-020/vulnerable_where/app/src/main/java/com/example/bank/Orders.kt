package com.example.bank

class Orders(private val driver: SqlDriver) {
    fun find(name: String) = driver.executeQuery(null, "SELECT * FROM orders WHERE name = '$name'", { it }, 0)
}
