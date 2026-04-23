import {
    initializeMockData,
    getUsers,
    saveUsers,
    getFilesStore,
    saveFilesStore,
    getAlertsStore,
    saveAlertsStore,
    getOtpStore,
    saveOtpStore,
} from './data.js';

initializeMockData();

function delay(ms = 120) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function createTimestamp() {
    const now = new Date();
    const pad = (value) => String(value).padStart(2, '0');
    return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

function nextId(items) {
    return items.length ? Math.max(...items.map((item) => item.id)) + 1 : 1;
}

function getWailsApp() {
    return window?.go?.main?.App || null;
}

async function callBackend(methodName, args, fallback) {
    const wailsApp = getWailsApp();
    if (wailsApp && typeof wailsApp[methodName] === 'function') {
        // WAILS BINDING CALL
        return wailsApp[methodName](...args);
    }

    return fallback();
}

function normalizeSuccess(data, message = '') {
    return { success: true, message, data };
}

function normalizeFailure(message) {
    return { success: false, message };
}

// ================= BACKEND INTEGRATION START =================
// Replace frontend-side fallbacks by keeping the Wails calls below as the primary execution path.
// The fallback logic remains so the UI can still run in a plain browser during frontend-only preview.
// ================= BACKEND INTEGRATION END =================

export async function login(username, password) {
    return callBackend('Login', [username, password], async () => {
        await delay();
        const user = getUsers().find((entry) => entry.username === username && entry.password === password);
        if (!user) {
            return normalizeFailure('Invalid username or password.');
        }
        return normalizeSuccess({ user: { id: user.id, username: user.username, email: user.email, fullName: user.fullName || user.username } }, 'Login successful.');
    });
}

export async function register(payload) {
    return callBackend('Register', [payload.username, payload.email, payload.password, payload.pin], async () => {
        await delay();
        const users = getUsers();
        if (users.some((entry) => entry.username === payload.username)) {
            return normalizeFailure('username already exists');
        }
        if (users.some((entry) => entry.email === payload.email)) {
            return normalizeFailure('email already exists');
        }
        users.push({
            id: nextId(users),
            fullName: payload.name,
            username: payload.username,
            email: payload.email,
            password: payload.password,
            pin: payload.pin,
        });
        saveUsers(users);
        return normalizeSuccess(null, 'Account created successfully.');
    });
}

export async function verifyPIN(username, pin) {
    return callBackend('VerifyPIN', [username, pin], async () => {
        await delay();
        return normalizeFailure('PIN verification mock not implemented.');
    });
}

export async function sendOTP(email) {
    return callBackend('SendOTP', [email], async () => {
        await delay();
        const users = getUsers();
        if (!users.some((entry) => entry.email === email)) {
            return normalizeFailure('No account found for that email.');
        }
        const otp = String(Math.floor(100000 + Math.random() * 900000));
        const otpEntries = getOtpStore().filter((entry) => entry.email !== email);
        otpEntries.push({ id: nextId(otpEntries), email, otp, createdAt: createTimestamp(), expiresAt: createTimestamp(), used: false });
        saveOtpStore(otpEntries);
        return normalizeSuccess({ email, devOTP: otp }, `OTP generated successfully. Development code: ${otp}`);
    });
}

export async function verifyOTP(email, code) {
    return callBackend('VerifyOTP', [email, code], async () => {
        await delay();
        const entry = getOtpStore().find((record) => record.email === email && record.otp === code && !record.used);
        if (!entry) {
            return normalizeFailure('Invalid OTP code.');
        }
        return normalizeSuccess(null, 'OTP verified successfully.');
    });
}

export async function resetPassword(email, otp, newPassword) {
    return callBackend('ResetPassword', [email, otp, newPassword], async () => {
        await delay();
        const otpEntries = getOtpStore();
        const otpIndex = otpEntries.findIndex((entry) => entry.email === email && entry.otp === otp && !entry.used);
        if (otpIndex === -1) {
            return normalizeFailure('Invalid OTP code.');
        }
        const users = getUsers();
        const userIndex = users.findIndex((entry) => entry.email === email);
        if (userIndex === -1) {
            return normalizeFailure('No account found for that email.');
        }
        users[userIndex].password = newPassword;
        saveUsers(users);
        otpEntries[otpIndex].used = true;
        saveOtpStore(otpEntries);
        return normalizeSuccess(null, 'Password reset successfully.');
    });
}

export async function pickFile() {
    return callBackend('PickFile', [], async () => {
        await delay();
        return normalizeFailure('Native file picker is only available inside the Wails desktop app.');
    });
}

export async function addFile(filePath) {
    return callBackend('AddFile', [filePath], async () => {
        await delay();
        const files = getFilesStore();
        const file = {
            id: nextId(files),
            fileName: filePath.split(/[/\\]/).pop() || filePath,
            filePath,
            baselineHash: 'mock-baseline-hash',
            currentHash: 'mock-baseline-hash',
            status: 'Safe',
            lastCheckedAt: createTimestamp(),
            createdAt: createTimestamp(),
            updatedAt: createTimestamp(),
        };
        files.unshift(file);
        saveFilesStore(files);
        return normalizeSuccess(file, 'File added to monitoring list.');
    });
}

export async function getFiles() {
    return callBackend('GetFiles', [], async () => {
        await delay();
        return normalizeSuccess(getFilesStore());
    });
}

export async function removeFile(fileId) {
    return callBackend('RemoveFile', [fileId], async () => {
        await delay();
        saveFilesStore(getFilesStore().filter((entry) => entry.id !== fileId));
        return normalizeSuccess(null, 'File removed from monitoring.');
    });
}

export async function checkFileIntegrity(fileId) {
    return callBackend('CheckFileIntegrity', [fileId], async () => {
        await delay();
        const files = getFilesStore();
        const fileIndex = files.findIndex((entry) => entry.id === fileId);
        if (fileIndex === -1) {
            return normalizeFailure('File not found.');
        }
        files[fileIndex].lastCheckedAt = createTimestamp();
        saveFilesStore(files);
        return normalizeSuccess(files[fileIndex], 'File integrity verified.');
    });
}

export async function checkAllFiles() {
    return callBackend('CheckAllFiles', [], async () => {
        await delay();
        const files = getFilesStore();
        return normalizeSuccess({ totalChecked: files.length, safeCount: files.length, compromisedCount: 0, results: files }, `Checked ${files.length} monitored file(s).`);
    });
}

export async function getAlerts() {
    return callBackend('GetAlerts', [], async () => {
        await delay();
        return normalizeSuccess(getAlertsStore());
    });
}

export async function getDashboardSummary() {
    return callBackend('GetDashboardSummary', [], async () => {
        await delay();
        const files = getFilesStore();
        const alerts = getAlertsStore();
        return normalizeSuccess({
            totalFiles: files.length,
            safeFiles: files.filter((file) => file.status === 'Safe').length,
            compromisedFiles: files.filter((file) => file.status === 'Compromised').length,
            totalAlerts: alerts.length,
            recentAlerts: alerts.slice(0, 5),
            monitoredFiles: files,
        });
    });
}

export async function simulateTampering(fileId) {
    return callBackend('SimulateTampering', [fileId], async () => {
        await delay();
        const files = getFilesStore();
        const alerts = getAlertsStore();
        const fileIndex = files.findIndex((entry) => entry.id === fileId);
        if (fileIndex === -1) {
            return normalizeFailure('Unable to locate the selected file.');
        }
        files[fileIndex].status = 'Compromised';
        files[fileIndex].lastCheckedAt = createTimestamp();
        alerts.unshift({ id: nextId(alerts), fileId, fileName: files[fileIndex].fileName, message: 'Demo tampering simulation triggered.', status: 'Compromised', timestamp: createTimestamp() });
        saveFilesStore(files);
        saveAlertsStore(alerts);
        return normalizeSuccess(files[fileIndex], 'Tampering simulation completed and an alert was created.');
    });
}

export async function getSecurityStatus() {
    return callBackend('GetSecurityStatus', [], async () => {
        await delay();
        return normalizeSuccess({ adminPrivileges: false, monitoringRunning: false });
    });
}

export async function requestAccountDeletionOTP(email) {
    return callBackend('RequestAccountDeletionOTP', [email], async () => {
        await delay();
        return normalizeSuccess({ email }, 'OTP sent to your email. Check your inbox (and spam folder).');
    });
}

export async function deleteAccount(email, code) {
    return callBackend('DeleteAccount', [email, code], async () => {
        await delay();
        return normalizeSuccess(null, 'Your account has been permanently deleted.');
    });
}

export async function requestMonitoringPauseOTP(email) {
    return callBackend('RequestMonitoringPauseOTP', [email], async () => {
        await delay();
        return normalizeSuccess({ email }, 'OTP sent to your email. Check your inbox (and spam folder).');
    });
}

export async function pauseMonitoring(email, code, fileId, minutes) {
    return callBackend('PauseMonitoring', [email, code, fileId, minutes], async () => {
        await delay();
        return normalizeSuccess({ minutes, fileId }, `Monitoring paused for ${minutes} minute(s).`);
    });
}
