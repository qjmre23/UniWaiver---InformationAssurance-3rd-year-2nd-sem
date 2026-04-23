package main

import "go.mongodb.org/mongo-driver/bson/primitive"

type APIResponse struct {
	Success bool        `json:"success"`
	Message string      `json:"message,omitempty"`
	Data    interface{} `json:"data,omitempty"`
}

type User struct {
	ID           primitive.ObjectID `json:"id" bson:"_id,omitempty"`
	Username     string             `json:"username" bson:"username"`
	Email        string             `json:"email" bson:"email"`
	PasswordHash string             `json:"passwordHash" bson:"passwordHash"`
	PINHash      string             `json:"pinHash" bson:"pinHash"`
	CreatedAt    string             `json:"createdAt" bson:"createdAt"`
	UpdatedAt    string             `json:"updatedAt" bson:"updatedAt"`
}

type SafeUser struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

type MonitoredFile struct {
	ID            int    `json:"id"`
	FileName      string `json:"fileName"`
	FilePath      string `json:"filePath"`
	BaselineHash  string `json:"baselineHash"`
	CurrentHash   string `json:"currentHash"`
	Status        string `json:"status"`
	PausedUntil   string `json:"pausedUntil,omitempty"`
	LastCheckedAt string `json:"lastCheckedAt"`
	CreatedAt     string `json:"createdAt"`
	UpdatedAt     string `json:"updatedAt"`
}

type Alert struct {
	ID              int    `json:"id"`
	FileID          int    `json:"fileId"`
	FileName        string `json:"fileName"`
	FilePath        string `json:"filePath,omitempty"`
	DestinationPath string `json:"destinationPath,omitempty"`
	EventType       string `json:"eventType,omitempty"`
	Message         string `json:"message"`
	Details         string `json:"details,omitempty"`
	Status          string `json:"status"`
	Resolved        bool   `json:"resolved"`
	ResolvedAt      string `json:"resolvedAt,omitempty"`
	Timestamp       string `json:"timestamp"`
}

type OTPRecord struct {
	ID        int    `json:"id"`
	Email     string `json:"email"`
	Purpose   string `json:"purpose"`
	Code      string `json:"code"`
	ExpiresAt string `json:"expiresAt"`
	Used      bool   `json:"used"`
	CreatedAt string `json:"createdAt"`
}

type DashboardSummary struct {
	TotalFiles       int             `json:"totalFiles"`
	SafeFiles        int             `json:"safeFiles"`
	CompromisedFiles int             `json:"compromisedFiles"`
	TotalAlerts      int             `json:"totalAlerts"`
	RecentAlerts     []Alert         `json:"recentAlerts"`
	MonitoredFiles   []MonitoredFile `json:"monitoredFiles,omitempty"`
}

type CheckAllSummary struct {
	TotalChecked     int             `json:"totalChecked"`
	SafeCount        int             `json:"safeCount"`
	CompromisedCount int             `json:"compromisedCount"`
	Results          []MonitoredFile `json:"results"`
}

type AppState struct {
	Users          []User          `json:"users"`
	MonitoredFiles []MonitoredFile `json:"monitoredFiles"`
	Alerts         []Alert         `json:"alerts"`
	OTPRecords     []OTPRecord     `json:"otpRecords"`
}
