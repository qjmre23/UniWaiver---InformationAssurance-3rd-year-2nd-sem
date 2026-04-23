package main

// GetAlerts returns alert history newest-first.
func (a *App) GetAlerts() APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	snapshot := a.store.Snapshot()
	alerts := append([]Alert{}, snapshot.Alerts...)
	sortAlertsNewestFirst(alerts)
	return APIResponse{Success: true, Data: alerts}
}

// GetDashboardSummary returns the main dashboard statistics and recent alerts.
func (a *App) GetDashboardSummary() APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	snapshot := a.store.Snapshot()
	safeFiles := 0
	compromisedFiles := 0

	for _, file := range snapshot.MonitoredFiles {
		if file.Status == "Compromised" || file.Status == "Needs Review" {
			compromisedFiles++
		} else {
			safeFiles++
		}
	}

	return APIResponse{
		Success: true,
		Data: DashboardSummary{
			TotalFiles:       len(snapshot.MonitoredFiles),
			SafeFiles:        safeFiles,
			CompromisedFiles: compromisedFiles,
			TotalAlerts:      len(snapshot.Alerts),
			RecentAlerts:     recentAlerts(snapshot.Alerts, 5),
			MonitoredFiles:   snapshot.MonitoredFiles,
		},
	}
}

// ResolveAlert marks an alert resolved and clears review-state files when appropriate.
func (a *App) ResolveAlert(alertID int) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	resolved := false
	err := a.store.Update(func(state *AppState) error {
		for index := range state.Alerts {
			if state.Alerts[index].ID != alertID {
				continue
			}
			state.Alerts[index].Resolved = true
			state.Alerts[index].ResolvedAt = nowString()
			resolved = true

			if state.Alerts[index].FileID != 0 && (state.Alerts[index].EventType == "Renamed" || state.Alerts[index].EventType == "Moved") {
				for fileIndex := range state.MonitoredFiles {
					if state.MonitoredFiles[fileIndex].ID == state.Alerts[index].FileID {
						state.MonitoredFiles[fileIndex].Status = "Safe"
						state.MonitoredFiles[fileIndex].LastCheckedAt = nowString()
						state.MonitoredFiles[fileIndex].UpdatedAt = nowString()
						break
					}
				}
			}
			return nil
		}
		return ErrNotFound("alert")
	})
	if err != nil {
		return APIResponse{Success: false, Message: err.Error()}
	}
	if !resolved {
		return APIResponse{Success: false, Message: "Alert not found."}
	}
	return APIResponse{Success: true, Message: "Alert marked as resolved."}
}

func (a *App) ReopenAlert(alertID int) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	err := a.store.Update(func(state *AppState) error {
		for index := range state.Alerts {
			if state.Alerts[index].ID != alertID {
				continue
			}
			state.Alerts[index].Resolved = false
			state.Alerts[index].ResolvedAt = ""
			if state.Alerts[index].FileID != 0 && (state.Alerts[index].EventType == "Renamed" || state.Alerts[index].EventType == "Moved") {
				for fileIndex := range state.MonitoredFiles {
					if state.MonitoredFiles[fileIndex].ID == state.Alerts[index].FileID {
						state.MonitoredFiles[fileIndex].Status = "Needs Review"
						state.MonitoredFiles[fileIndex].LastCheckedAt = nowString()
						state.MonitoredFiles[fileIndex].UpdatedAt = nowString()
						break
					}
				}
			}
			return nil
		}
		return ErrNotFound("alert")
	})
	if err != nil {
		return APIResponse{Success: false, Message: err.Error()}
	}
	return APIResponse{Success: true, Message: "Alert reopened."}
}

// SimulateTampering is a demo helper that marks a monitored file as compromised.
func (a *App) SimulateTampering(fileID int) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	var updatedFile MonitoredFile
	alertCreated := false

	err := a.store.Update(func(state *AppState) error {
		for index := range state.MonitoredFiles {
			if state.MonitoredFiles[index].ID != fileID {
				continue
			}

			state.MonitoredFiles[index].Status = "Compromised"
			state.MonitoredFiles[index].LastCheckedAt = nowString()
			state.MonitoredFiles[index].UpdatedAt = nowString()
			updatedFile = state.MonitoredFiles[index]
			break
		}

		if updatedFile.ID == 0 {
			return ErrNotFound("file")
		}

		if shouldCreateAlert(state.Alerts, updatedFile, "Safe", "Demo tampering simulation triggered.") {
			state.Alerts = append([]Alert{{
				ID:        nextAlertID(state.Alerts),
				FileID:    updatedFile.ID,
				FileName:  updatedFile.FileName,
				FilePath:  updatedFile.FilePath,
				EventType: "Simulation",
				Message:   "Simulation detected for monitored file.",
				Details:   "Simulation marked the file as compromised without changing the real file on disk.",
				Status:    updatedFile.Status,
				Timestamp: nowString(),
			}}, state.Alerts...)
			alertCreated = true
		}

		return nil
	})
	if err != nil {
		return APIResponse{Success: false, Message: err.Error()}
	}

	message := "Tampering simulation completed."
	if alertCreated {
		message = "Tampering simulation completed and an alert was created."
	}

	return APIResponse{Success: true, Message: message, Data: updatedFile}
}
