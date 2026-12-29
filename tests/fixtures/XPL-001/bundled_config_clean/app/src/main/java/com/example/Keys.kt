package com.example

object Keys {
    const val LOCAL = "postgres://app:q8Zt5vLp2Xw@localhost:5432/users"
    const val SAMPLE = "mongodb://user:password@db.bank.com/users"
    fun url(user: String, password: String) = "mongodb://$user:$password@db.bank.com/users"
}
