package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// StartRealTimeMonitoring initializes the watcher and background scan loop.
func (a *App) StartRealTimeMonitoring() APIResponse {
	if !IsAdmin() {
		return APIResponse{Success: false, Message: "Real-time monitoring requires Administrator privileges. Please restart the app as Admin."}
	}

	a.mu.Lock()
	if a.watcher != nil {
		a.mu.Unlock()
		return APIResponse{Success: true, Message: "Real-time monitoring is already active."}
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		a.mu.Unlock()
		return APIResponse{Success: false, Message: "Failed to initialize real-time watcher."}
	}

	a.watcher = watcher
	if err := a.refreshWatchedDirectoriesLocked(); err != nil {
		_ = watcher.Close()
		a.watcher = nil
		a.mu.Unlock()
		return APIResponse{Success: false, Message: "Failed to register watched directories."}
	}
	a.mu.Unlock()

	go a.consumeWatcherEvents(watcher)
	go a.runBackgroundScan()

	return APIResponse{Success: true, Message: "Real-time monitoring active with administrative access."}
}

// PickFile opens the native file picker so the frontend can select files cleanly.
func (a *App) PickFile() APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.ctx == nil {
		return APIResponse{Success: false, Message: "Application context is not ready yet."}
	}

	filePath, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Select a file to monitor",
	})
	if err != nil {
		return APIResponse{Success: false, Message: "Unable to open the file picker."}
	}
	if strings.TrimSpace(filePath) == "" {
		return APIResponse{Success: false, Message: "File selection cancelled."}
	}

	return APIResponse{Success: true, Data: map[string]interface{}{"filePath": filePath}}
}

// AddFile registers a file for integrity monitoring and stores a baseline hash.
func (a *App) AddFile(filePath string) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	filePath = filepath.Clean(strings.TrimSpace(filePath))
	if filePath == "" {
		return APIResponse{Success: false, Message: "File path is required."}
	}

	info, err := os.Stat(filePath)
	if err != nil || info.IsDir() {
		return APIResponse{Success: false, Message: "The selected file could not be accessed."}
	}

	checksum, err := hashFile(filePath)
	if err != nil {
		return APIResponse{Success: false, Message: "Unable to hash the selected file."}
	}

	var savedFile MonitoredFile
	err = a.store.Update(func(state *AppState) error {
		for _, existing := range state.MonitoredFiles {
			if strings.EqualFold(existing.FilePath, filePath) {
				return errors.New("this file is already being monitored")
			}
		}

		timestamp := nowString()
		savedFile = MonitoredFile{
			ID:            nextFileID(state.MonitoredFiles),
			FileName:      fileNameFromPath(filePath),
			FilePath:      filePath,
			BaselineHash:  checksum,
			CurrentHash:   checksum,
			Status:        "Safe",
			LastCheckedAt: timestamp,
			CreatedAt:     timestamp,
			UpdatedAt:     timestamp,
		}
		state.MonitoredFiles = append([]MonitoredFile{savedFile}, state.MonitoredFiles...)
		return nil
	})
	if err != nil {
		return APIResponse{Success: false, Message: err.Error()}
	}

	if a.watcher != nil {
		_ = a.refreshWatchedDirectoriesLocked()
	}

	return APIResponse{Success: true, Message: "File added to monitoring.", Data: savedFile}
}

// GetFiles returns all monitored files.
func (a *App) GetFiles() APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	snapshot := a.store.Snapshot()
	return APIResponse{Success: true, Data: snapshot.MonitoredFiles}
}

// RemoveFile unregisters a file from monitoring while keeping alert history for audit purposes.
func (a *App) RemoveFile(fileID int) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	removed := false
	err := a.store.Update(func(state *AppState) error {
		filtered := make([]MonitoredFile, 0, len(state.MonitoredFiles))
		for _, file := range state.MonitoredFiles {
			if file.ID == fileID {
				removed = true
				delete(a.pendingMove, normalizePath(file.FilePath))
				continue
			}
			filtered = append(filtered, file)
		}
		state.MonitoredFiles = filtered
		return nil
	})
	if err != nil {
		return APIResponse{Success: false, Message: "Unable to remove file right now."}
	}
	if !removed {
		return APIResponse{Success: false, Message: "File not found."}
	}
	if a.watcher != nil {
		_ = a.refreshWatchedDirectoriesLocked()
	}

	return APIResponse{Success: true, Message: "File removed from monitoring."}
}

// CheckFileIntegrity recalculates the current file hash and compares it against the baseline.
func (a *App) CheckFileIntegrity(fileID int) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	file, alertCreated, err := a.checkFileIntegrityInternal(fileID)
	if err != nil {
		return APIResponse{Success: false, Message: err.Error()}
	}

	message := "File integrity verified."
	if file.Status == "Compromised" {
		message = "File integrity check detected tampering."
		if alertCreated {
			message = "File integrity check detected tampering and created an alert."
		}
	}

	return APIResponse{Success: true, Message: message, Data: file}
}

// CheckAllFiles runs integrity checks against every monitored file.
func (a *App) CheckAllFiles() APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	snapshot := a.store.Snapshot()
	results := make([]MonitoredFile, 0, len(snapshot.MonitoredFiles))
	safeCount := 0
	compromisedCount := 0

	for _, file := range snapshot.MonitoredFiles {
		checkedFile, _, err := a.checkFileIntegrityInternal(file.ID)
		if err != nil {
			compromisedCount++
			continue
		}
		results = append(results, checkedFile)
		if checkedFile.Status == "Safe" {
			safeCount++
		} else {
			compromisedCount++
		}
	}

	return APIResponse{
		Success: true,
		Message: fmt.Sprintf("Checked %d monitored file(s).", len(snapshot.MonitoredFiles)),
		Data: CheckAllSummary{
			TotalChecked:     len(snapshot.MonitoredFiles),
			SafeCount:        safeCount,
			CompromisedCount: compromisedCount,
			Results:          results,
		},
	}
}

func (a *App) consumeWatcherEvents(watcher *fsnotify.Watcher) {
	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			if a.isMonitoringPaused() {
				continue
			}
			a.handleFileEvent(event)
		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			fmt.Printf("Watcher error: %v\n", err)
		}
	}
}

func (a *App) runBackgroundScan() {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		a.scanMonitoredFiles()
	}
}

func (a *App) scanMonitoredFiles() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Now().Before(a.pausedUntil) {
		return
	}

	snapshot := a.store.Snapshot()
	for _, file := range snapshot.MonitoredFiles {
		if isFilePaused(file.PausedUntil) {
			continue
		}
		_, err := os.Stat(file.FilePath)
		if err != nil {
			a.markFileDeletedAndUnmonitorLocked(file.ID, file.FilePath, "The monitored file can no longer be accessed.")
			continue
		}

		currentHash, hashErr := hashFile(file.FilePath)
		if hashErr == nil && currentHash != file.BaselineHash {
			a.updateMonitoredFileAlertLocked(file.ID, "Modified", file.FilePath, "", "The current SHA-256 hash no longer matches the stored baseline.", "Compromised")
			continue
		}

		a.store.Update(func(state *AppState) error {
			for index := range state.MonitoredFiles {
				if state.MonitoredFiles[index].ID == file.ID {
					if state.MonitoredFiles[index].Status != "Needs Review" {
						state.MonitoredFiles[index].Status = "Safe"
					}
					state.MonitoredFiles[index].FileName = fileNameFromPath(file.FilePath)
					state.MonitoredFiles[index].LastCheckedAt = nowString()
					state.MonitoredFiles[index].UpdatedAt = nowString()
					break
				}
			}
			return nil
		})
	}
}

func (a *App) handleFileEvent(event fsnotify.Event) {
	a.mu.Lock()
	defer a.mu.Unlock()

	path := normalizePath(event.Name)
	snapshot := a.store.Snapshot()

	var matched *MonitoredFile
	for index := range snapshot.MonitoredFiles {
		if normalizePath(snapshot.MonitoredFiles[index].FilePath) == path {
			file := snapshot.MonitoredFiles[index]
			if isFilePaused(file.PausedUntil) {
				return
			}
			matched = &file
			break
		}
	}

	switch {
	case event.Has(fsnotify.Rename):
		if matched != nil {
			a.pendingMove[path] = *matched
		}
	case event.Has(fsnotify.Remove):
		if matched != nil {
			a.markFileDeletedAndUnmonitorLocked(matched.ID, matched.FilePath, "The monitored file was deleted or removed from its original location.")
		}
	case event.Has(fsnotify.Create):
		if a.resolvePendingMoveLocked(path) {
			return
		}
		if isArchivePath(path) {
			a.createLooseAlertLocked(fileNameFromPath(path), path, "", "Archive Created", "A new archive file was created in a watched directory.", "Compromised")
			return
		}
		if duplicateOf := a.detectDuplicateLocked(path); duplicateOf != nil {
			a.createLooseAlertLocked(duplicateOf.FileName, duplicateOf.FilePath, path, "Duplicate Created", fmt.Sprintf("A duplicate-like file was created: %s", fileNameFromPath(path)), "Compromised")
		}
	case event.Has(fsnotify.Write):
		if matched != nil {
			a.updateMonitoredFileAlertLocked(matched.ID, "Modified", matched.FilePath, "", "The monitored file contents changed on disk.", "Compromised")
		}
	}
}

func (a *App) resolvePendingMoveLocked(newPath string) bool {
	newHash, err := hashFile(newPath)
	if err != nil {
		return false
	}

	for oldPath, pending := range a.pendingMove {
		if pending.BaselineHash != newHash {
			continue
		}

		eventType := "Moved"
		details := "The monitored file was moved and now requires operator review before it is considered safe again."
		if filepath.Dir(oldPath) == filepath.Dir(normalizePath(newPath)) {
			eventType = "Renamed"
			details = "The monitored file was renamed in the same directory and now requires operator review before it is considered safe again."
		}

		_ = a.store.Update(func(state *AppState) error {
			for index := range state.MonitoredFiles {
				if state.MonitoredFiles[index].ID != pending.ID {
					continue
				}
				state.MonitoredFiles[index].FilePath = newPath
				state.MonitoredFiles[index].FileName = fileNameFromPath(newPath)
				state.MonitoredFiles[index].Status = "Needs Review"
				state.MonitoredFiles[index].LastCheckedAt = nowString()
				state.MonitoredFiles[index].UpdatedAt = nowString()
				break
			}
			return nil
		})
		delete(a.pendingMove, oldPath)
		if a.watcher != nil {
			_ = a.refreshWatchedDirectoriesLocked()
		}
		a.createLooseAlertLocked(pending.FileName, pending.FilePath, newPath, eventType, details, "Compromised")
		return true
	}

	return false
}

func (a *App) detectDuplicateLocked(newPath string) *MonitoredFile {
	newHash, err := hashFile(newPath)
	if err != nil {
		return nil
	}

	snapshot := a.store.Snapshot()
	for index := range snapshot.MonitoredFiles {
		file := snapshot.MonitoredFiles[index]
		if normalizePath(file.FilePath) == normalizePath(newPath) {
			continue
		}
		if file.BaselineHash == newHash {
			copy := file
			return &copy
		}
	}
	return nil
}

func (a *App) refreshWatchedDirectoriesLocked() error {
	if a.watcher == nil {
		return nil
	}

	for dir := range a.watchedDirs {
		_ = a.watcher.Remove(dir)
	}
	a.watchedDirs = make(map[string]struct{})

	snapshot := a.store.Snapshot()
	for _, file := range snapshot.MonitoredFiles {
		dir := filepath.Dir(file.FilePath)
		if dir == "" {
			continue
		}
		if _, exists := a.watchedDirs[dir]; exists {
			continue
		}
		if err := a.watcher.Add(dir); err != nil {
			return err
		}
		a.watchedDirs[dir] = struct{}{}
	}

	return nil
}

func (a *App) updateMonitoredFileAlertLocked(fileID int, eventType string, filePath string, destinationPath string, details string, status string) {
	var alert Alert
	inserted := false
	_ = a.store.Update(func(state *AppState) error {
		for index := range state.MonitoredFiles {
			if state.MonitoredFiles[index].ID != fileID {
				continue
			}
			state.MonitoredFiles[index].Status = status
			state.MonitoredFiles[index].LastCheckedAt = nowString()
			state.MonitoredFiles[index].UpdatedAt = nowString()
			if destinationPath != "" {
				state.MonitoredFiles[index].FilePath = destinationPath
				state.MonitoredFiles[index].FileName = fileNameFromPath(destinationPath)
			}
			alert = Alert{
				ID:              nextAlertID(state.Alerts),
				FileID:          state.MonitoredFiles[index].ID,
				FileName:        state.MonitoredFiles[index].FileName,
				FilePath:        filePath,
				DestinationPath: destinationPath,
				EventType:       eventType,
				Message:         fmt.Sprintf("%s detected for %s.", eventType, state.MonitoredFiles[index].FileName),
				Details:         details,
				Status:          status,
				Timestamp:       nowString(),
			}
			if !hasRecentDuplicateAlert(state.Alerts, alert) {
				state.Alerts = append([]Alert{alert}, state.Alerts...)
				inserted = true
			}
			break
		}
		return nil
	})
	if inserted {
		a.emitAlertLocked(alert)
	}
}

func (a *App) createLooseAlertLocked(fileName string, filePath string, destinationPath string, eventType string, details string, status string) {
	var alert Alert
	inserted := false
	_ = a.store.Update(func(state *AppState) error {
		alert = Alert{
			ID:              nextAlertID(state.Alerts),
			FileID:          0,
			FileName:        fileName,
			FilePath:        filePath,
			DestinationPath: destinationPath,
			EventType:       eventType,
			Message:         fmt.Sprintf("%s detected for %s.", eventType, fileName),
			Details:         details,
			Status:          status,
			Timestamp:       nowString(),
		}
		if !hasRecentDuplicateAlert(state.Alerts, alert) {
			state.Alerts = append([]Alert{alert}, state.Alerts...)
			inserted = true
		}
		return nil
	})
	if inserted {
		a.emitAlertLocked(alert)
	}
}

func (a *App) emitAlertLocked(alert Alert) {
	if a.ctx == nil {
		return
	}
	runtime.EventsEmit(a.ctx, "file_alert", alert)
	_ = runtime.SendNotification(a.ctx, runtime.NotificationOptions{
		ID:    fmt.Sprintf("alert-%d", alert.ID),
		Title: fmt.Sprintf("UnWaiver: %s", alert.EventType),
		Body:  alert.Details,
	})
	if a.currentUser.Email != "" {
		go func(email string, candidate Alert) {
			if err := a.email.SendAlertEmail(email, candidate); err != nil {
				fmt.Printf("[UnWaiver ERROR] Failed to send alert email: %v\n", err)
			}
		}(a.currentUser.Email, alert)
	}
}

func (a *App) checkFileIntegrityInternal(fileID int) (MonitoredFile, bool, error) {
	snapshot := a.store.Snapshot()
	var target *MonitoredFile
	for index := range snapshot.MonitoredFiles {
		if snapshot.MonitoredFiles[index].ID == fileID {
			target = &snapshot.MonitoredFiles[index]
			break
		}
	}
	if target == nil {
		return MonitoredFile{}, false, errors.New("file not found")
	}

	currentHash, hashErr := hashFile(target.FilePath)
	newStatus := "Safe"
	alertType := ""
	alertDetails := ""

	if hashErr != nil {
		newStatus = "Compromised"
		alertType = "Deleted"
		alertDetails = "File could not be accessed during integrity verification."
	} else if currentHash != target.BaselineHash {
		newStatus = "Compromised"
		alertType = "Modified"
		alertDetails = "Current SHA-256 hash does not match the stored baseline hash."
	} else {
		currentHash = target.BaselineHash
		if target.Status == "Needs Review" {
			newStatus = "Needs Review"
		}
	}

	previousStatus := target.Status
	alertCreated := false
	var updatedFile MonitoredFile

	err := a.store.Update(func(state *AppState) error {
		for index := range state.MonitoredFiles {
			if state.MonitoredFiles[index].ID != fileID {
				continue
			}

			state.MonitoredFiles[index].CurrentHash = currentHash
			state.MonitoredFiles[index].Status = newStatus
			state.MonitoredFiles[index].LastCheckedAt = nowString()
			state.MonitoredFiles[index].UpdatedAt = nowString()
			updatedFile = state.MonitoredFiles[index]
			break
		}

		if updatedFile.ID == 0 {
			return errors.New("file not found")
		}

		if newStatus == "Compromised" && shouldCreateAlert(state.Alerts, updatedFile, previousStatus, alertDetails) {
			alert := Alert{
				ID:        nextAlertID(state.Alerts),
				FileID:    updatedFile.ID,
				FileName:  updatedFile.FileName,
				FilePath:  updatedFile.FilePath,
				EventType: alertType,
				Message:   fmt.Sprintf("%s detected for %s.", alertType, updatedFile.FileName),
				Details:   alertDetails,
				Status:    updatedFile.Status,
				Timestamp: nowString(),
			}
			state.Alerts = append([]Alert{alert}, state.Alerts...)
			alertCreated = true
			a.emitAlertLocked(alert)
		}

		return nil
	})
	if err != nil {
		return MonitoredFile{}, false, err
	}

	return updatedFile, alertCreated, nil
}

func shouldCreateAlert(alerts []Alert, file MonitoredFile, previousStatus string, details string) bool {
	if previousStatus != "Compromised" {
		return true
	}

	for _, alert := range alerts {
		if alert.FileID == file.ID {
			return !(alert.Details == details && alert.Status == file.Status)
		}
	}

	return true
}

func hasRecentDuplicateAlert(alerts []Alert, candidate Alert) bool {
	for _, alert := range alerts {
		if alert.FileName == candidate.FileName &&
			alert.FilePath == candidate.FilePath &&
			alert.DestinationPath == candidate.DestinationPath &&
			alert.EventType == candidate.EventType &&
			alert.Details == candidate.Details &&
			time.Since(parseAlertTime(alert.Timestamp)) < 8*time.Second {
			return true
		}
	}
	return false
}

func (a *App) markFileDeletedAndUnmonitorLocked(fileID int, filePath string, details string) {
	var alert Alert
	inserted := false
	_ = a.store.Update(func(state *AppState) error {
		filtered := make([]MonitoredFile, 0, len(state.MonitoredFiles))
		for _, file := range state.MonitoredFiles {
			if file.ID != fileID {
				filtered = append(filtered, file)
				continue
			}

			alert = Alert{
				ID:        nextAlertID(state.Alerts),
				FileID:    file.ID,
				FileName:  file.FileName,
				FilePath:  filePath,
				EventType: "Deleted",
				Message:   fmt.Sprintf("Deleted detected for %s.", file.FileName),
				Details:   details,
				Status:    "Compromised",
				Timestamp: nowString(),
			}
			if !hasRecentDuplicateAlert(state.Alerts, alert) {
				state.Alerts = append([]Alert{alert}, state.Alerts...)
				inserted = true
			}
		}
		state.MonitoredFiles = filtered
		return nil
	})
	delete(a.pendingMove, normalizePath(filePath))
	if a.watcher != nil {
		_ = a.refreshWatchedDirectoriesLocked()
	}
	if inserted {
		a.emitAlertLocked(alert)
	}
}

func (a *App) isMonitoringPaused() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return time.Now().Before(a.pausedUntil)
}
