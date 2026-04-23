package main

import (
	"context"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type App struct {
	ctx         context.Context
	store       *Store
	email       *EmailService
	mu          sync.Mutex
	watcher     *fsnotify.Watcher
	watchedDirs map[string]struct{}
	pendingMove map[string]MonitoredFile
	currentUser SafeUser
	pausedUntil time.Time
}

type SecurityStatus struct {
	AdminPrivileges   bool   `json:"adminPrivileges"`
	MonitoringRunning bool   `json:"monitoringRunning"`
	MonitoringPaused  bool   `json:"monitoringPaused"`
	PausedUntil       string `json:"pausedUntil,omitempty"`
}

func NewApp() (*App, error) {
	InitDatabase()

	store, _ := NewStore()
	email := NewEmailService()

	return &App{
		store:       store,
		email:       email,
		watchedDirs: make(map[string]struct{}),
		pendingMove: make(map[string]MonitoredFile),
	}, nil
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	_ = runtime.InitializeNotifications(ctx)
	go a.StartRealTimeMonitoring()
}

func (a *App) shutdown(ctx context.Context) {
	a.mu.Lock()
	if a.watcher != nil {
		_ = a.watcher.Close()
		a.watcher = nil
	}
	a.mu.Unlock()
	runtime.CleanupNotifications(ctx)
	_ = a.store.Save()
}

func (a *App) GetSecurityStatus() APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	return APIResponse{
		Success: true,
		Data: SecurityStatus{
			AdminPrivileges:   IsAdmin(),
			MonitoringRunning: a.watcher != nil,
			MonitoringPaused:  time.Now().Before(a.pausedUntil),
			PausedUntil:       formatOptionalTime(a.pausedUntil),
		},
	}
}
