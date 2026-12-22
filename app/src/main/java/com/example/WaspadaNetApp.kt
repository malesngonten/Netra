package com.example

import android.app.Application
import com.example.data.LiveTelemetryRepository
import com.example.data.local.AppDatabase
import com.example.data.preferences.SettingsRepository
import com.example.service.ThreatAlertManager

class WaspadaNetApp : Application() {

    lateinit var database: AppDatabase
        private set

    lateinit var settingsRepository: SettingsRepository
        private set

    lateinit var telemetryRepository: LiveTelemetryRepository
        private set

    lateinit var alertManager: ThreatAlertManager
        private set

    lateinit var updateManager: com.example.update.GitHubUpdateManager
        private set

    override fun onCreate() {
        super.onCreate()
        database = AppDatabase.getInstance(this)
        settingsRepository = SettingsRepository(this)
        telemetryRepository = LiveTelemetryRepository(this, database, settingsRepository)
        alertManager = ThreatAlertManager(this)
        alertManager.ensureChannels()
        updateManager = com.example.update.GitHubUpdateManager(this)
    }
}
