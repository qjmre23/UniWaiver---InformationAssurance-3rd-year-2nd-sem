# UnWaiver

UnWaiver is a Wails-based desktop application for local authentication, file integrity monitoring, tamper detection, and alert review.

## Project Structure

- `main.go`: Wails application bootstrap and asset serving
- `app.go`: app lifecycle and shared app container
- `models.go`: response and persistence models
- `storage.go`: JSON-backed persistent local storage
- `auth_service.go`: registration, login, OTP, and password reset logic
- `file_service.go`: file registration, hashing, integrity checks, and native file picker support
- `alert_service.go`: dashboard summary, alerts, and demo tampering simulation
- `utils.go`: hashing, OTP generation, timestamps, and helper utilities
- `frontend/index.html`: existing UI structure
- `frontend/styles.css`: existing UI styling
- `frontend/script.js`: FRONTEND EVENT FLOW and DOM rendering
- `frontend/api.js`: BACKEND INTEGRATION POINT and WAILS BINDING CALL layer
- `frontend/data.js`: browser-only fallback mock storage

## How Frontend Talks To Backend

The frontend never talks directly to persistent storage.

Flow:
1. `script.js` listens for UI events and updates the DOM.
2. `script.js` calls functions in `frontend/api.js` only.
3. `frontend/api.js` calls Wails bindings like `window.go.main.App.Login(...)` when running in the desktop app.
4. The Go backend returns structured responses like:
   - `success`
   - `message`
   - `data`

When the Wails backend is not available, `frontend/api.js` falls back to the browser mock data in `frontend/data.js` so the UI can still be previewed.

## Backend Developer Entry Point

The main integration boundary is `frontend/api.js`.

If backend behavior changes later, preserve the exported frontend function names and update the Wails calls inside that file.

The main Go application methods exposed to Wails are:
- `Register`
- `Login`
- `SendOTP`
- `VerifyOTP`
- `ResetPassword`
- `PickFile`
- `AddFile`
- `GetFiles`
- `RemoveFile`
- `CheckFileIntegrity`
- `CheckAllFiles`
- `GetAlerts`
- `GetDashboardSummary`
- `SimulateTampering`

## Authentication

- Passwords are hashed with `bcrypt`
- Users are stored in local persistent JSON storage
- OTPs are generated locally with a 6-digit code
- OTPs expire after 10 minutes
- OTP delivery is simulated for this school project:
  - printed to the backend console
  - also returned in a development-safe success message for testing

## File Integrity Monitoring

When a file is added:
1. The backend validates the file path.
2. The file content is read locally.
3. A real SHA-256 hash is computed.
4. The hash is stored as the baseline hash.

When integrity is checked:
1. The file is re-read from disk.
2. A new SHA-256 hash is computed.
3. The new hash is compared with the baseline hash.
4. The file is marked `Safe` or `Compromised`.
5. A new alert is created if tampering is detected and the compromised state is new.

## Persistence

This implementation uses JSON-based persistent local storage as the fallback persistence layer.

Storage location:
- Windows: `%AppData%/../Local or Roaming config path resolved by Go UserConfigDir()/UnWaiver/store.json`

This keeps data across app restarts without introducing a database dependency.

## Running The Project

### Prerequisites

Install these first:
1. Go 1.22+
2. Wails v2 CLI

Examples:
```powershell
winget install GoLang.Go
# Then install Wails after Go is available
# go install github.com/wailsapp/wails/v2/cmd/wails@latest
```

### Start the desktop app

From the project root:
```powershell
wails dev
```

### Build the desktop app

```powershell
wails build
```

### Browser-only frontend preview

If you only want to inspect the UI without Wails:
```powershell
cd frontend
python -m http.server 8000
```
Then open `http://localhost:8000`.

## Notes

- This environment did not have `go`, `gofmt`, or `wails` installed, so the code was implemented but not compiled locally here.
- The frontend was preserved and only minimally updated to support:
  - native file picking
  - single-file check
  - check-all-files
  - real backend response handling
