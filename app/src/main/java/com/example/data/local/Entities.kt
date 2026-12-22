package com.example.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "traffic_logs",
    indices = [
        Index(value = ["timestamp"]),
        Index(value = ["packageName"]),
        Index(value = ["threatLevel"]),
    ]
)
data class TrafficLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val timestamp: Long = System.currentTimeMillis(),
    val appName: String,
    val packageName: String,
    val appUid: Int,
    val domain: String,
    val urlOrPath: String,
    val destinationIp: String,
    val destinationPort: Int,
    val protocol: String,
    val direction: String,
    val bytesSent: Long,
    val bytesReceived: Long,
    val threatLevel: String,
    val threatScore: Int,
    val threatReason: String,
    val actionTaken: String,
)

@Entity(
    tableName = "firewall_rules",
    indices = [
        Index(value = ["targetType", "targetValue"], unique = true)
    ]
)
data class FirewallRuleEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val targetType: String,
    val targetValue: String,
    val displayName: String,
    val ruleAction: String,
    val reason: String,
    val createdAt: Long = System.currentTimeMillis(),
)
