package com.example.till

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "sales", indices = [Index("orderId")])
data class Sale(
    @PrimaryKey val orderId: String,
    val amount: Long,
    val cardNo: String,
    val track2: String?,
    val pinBlock: ByteArray?,
)
