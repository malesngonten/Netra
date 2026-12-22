package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface TrafficLogDao {
    @Query("SELECT * FROM traffic_logs ORDER BY timestamp DESC LIMIT :limit")
    fun observeRecentLogs(limit: Int = 300): Flow<List<TrafficLogEntity>>

    @Query("SELECT * FROM traffic_logs WHERE packageName = :packageName ORDER BY timestamp DESC LIMIT 100")
    fun observeLogsForApp(packageName: String): Flow<List<TrafficLogEntity>>

    @Query("SELECT * FROM traffic_logs WHERE threatLevel IN ('MEDIUM', 'HIGH', 'CRITICAL') ORDER BY timestamp DESC LIMIT 150")
    fun observeSuspiciousLogs(): Flow<List<TrafficLogEntity>>

    @Query("SELECT COUNT(*) FROM traffic_logs WHERE threatLevel IN ('HIGH', 'CRITICAL')")
    fun observeThreatCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM traffic_logs WHERE actionTaken = 'BLOCKED'")
    fun observeBlockedCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM traffic_logs WHERE actionTaken = 'PENDING_APPROVAL'")
    fun observePendingCount(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertLog(log: TrafficLogEntity): Long

    @Query("UPDATE traffic_logs SET actionTaken = :actionTaken WHERE id = :id")
    suspend fun updateActionTaken(id: Long, actionTaken: String)

    @Query("UPDATE traffic_logs SET actionTaken = :actionTaken WHERE (domain = :target OR destinationIp = :target OR packageName = :target) AND actionTaken = 'PENDING_APPROVAL'")
    suspend fun resolvePendingForTarget(target: String, actionTaken: String)

    @Query("DELETE FROM traffic_logs WHERE id NOT IN (SELECT id FROM traffic_logs ORDER BY timestamp DESC LIMIT 2000)")
    suspend fun pruneOldLogs()

    @Query("DELETE FROM traffic_logs")
    suspend fun clearAll()
}

@Dao
interface FirewallRuleDao {
    @Query("SELECT * FROM firewall_rules ORDER BY createdAt DESC")
    fun observeAllRules(): Flow<List<FirewallRuleEntity>>

    @Query("SELECT * FROM firewall_rules")
    suspend fun getAllRulesOnce(): List<FirewallRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertRule(rule: FirewallRuleEntity)

    @Query("DELETE FROM firewall_rules WHERE id = :id")
    suspend fun deleteRuleById(id: Long)

    @Query("DELETE FROM firewall_rules WHERE targetType = :targetType AND targetValue = :targetValue")
    suspend fun deleteByTarget(targetType: String, targetValue: String)
}
