package com.demo

import kotlin.uuid.Uuid

class Ids {
    fun sessionUuid(): String = Uuid.random().toString()          // Kotlin's Uuid.random() is cryptographically secure
    fun paymentToken(): String { val token = Uuid.random().toHexString(); return token }
}
