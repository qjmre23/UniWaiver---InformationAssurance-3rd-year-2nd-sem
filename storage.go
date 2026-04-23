package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

var client *mongo.Client
var userCollection *mongo.Collection
var fileCollection *mongo.Collection
var alertCollection *mongo.Collection

const MongoURI = "mongodb://mongo:PsBohANCAzOZdxKFcogpTVfIYvKdQdPg@roundhouse.proxy.rlwy.net:58304"

// InitDatabase connects to the Railway MongoDB instance
func InitDatabase() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var err error
	client, err = mongo.Connect(ctx, options.Client().ApplyURI(MongoURI))
	if err != nil {
		log.Fatal("Failed to connect to Railway MongoDB:", err)
	}

	db := client.Database("unwaiver_db")
	userCollection = db.Collection("users")
	fileCollection = db.Collection("monitored_files")
	alertCollection = db.Collection("alerts")

	log.Println("Successfully connected to Railway MongoDB")
}

// Store handles local JSON persistence as a fallback/audit layer
type Store struct {
	mu    sync.Mutex
	state AppState
	path  string
}

// NewStore initializes the local JSON storage
func NewStore() (*Store, error) {
	configDir, _ := os.UserConfigDir()
	appDir := filepath.Join(configDir, "UnWaiver")
	_ = os.MkdirAll(appDir, 0755)
	path := filepath.Join(appDir, "store.json")

	s := &Store{path: path}
	s.state = AppState{
		Users:          []User{},
		MonitoredFiles: []MonitoredFile{},
		Alerts:         []Alert{},
		OTPRecords:     []OTPRecord{},
	}

	// Load existing data if file exists
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &s.state)
	}

	return s, nil
}

// IsAdmin checks if the application is running with administrative privileges
func IsAdmin() bool {
	// On Windows, attempting to open the physical drive requires admin rights
	f, err := os.Open("\\\\.\\PHYSICALDRIVE0")
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func (s *Store) Save() error {
    s.mu.Lock()
    defer s.mu.Unlock()
    return s.saveLocked()
}

func (s *Store) saveLocked() error {
    payload, err := json.MarshalIndent(s.state, "", "  ")
    if err != nil {
        return err
    }

    return os.WriteFile(s.path, payload, 0o644)
}

func (s *Store) Snapshot() AppState {
    s.mu.Lock()
    defer s.mu.Unlock()
    return cloneState(s.state)
}

func (s *Store) Update(mutator func(*AppState) error) error {
    s.mu.Lock()
    defer s.mu.Unlock()

    draft := cloneState(s.state)
    if err := mutator(&draft); err != nil {
        return err
    }

    s.state = draft
    return s.saveLocked()
}
