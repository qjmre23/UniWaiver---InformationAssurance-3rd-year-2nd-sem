// Browser-only mock storage used when the Wails backend is not available.
export const LOCAL_STORAGE_KEYS = {
    users: 'unwaiver.mock.users',
    files: 'unwaiver.mock.files',
    alerts: 'unwaiver.mock.alerts',
    otp: 'unwaiver.mock.otp',
};

const defaultUsers = [
    {
        id: 1,
        fullName: 'System Administrator',
        email: 'admin@unwaiver.local',
        username: 'admin',
        password: '1234',
    },
];

const defaultFiles = [
    {
        id: 1,
        fileName: 'vault/financial-report.pdf',
        status: 'Safe',
        lastChecked: '2026-04-10 08:15:22',
    },
    {
        id: 2,
        fileName: 'vault/audit-log.zip',
        status: 'Safe',
        lastChecked: '2026-04-10 08:17:41',
    },
    {
        id: 3,
        fileName: 'vault/customer-evidence.enc',
        status: 'Compromised',
        lastChecked: '2026-04-10 08:19:08',
    },
];

const defaultAlerts = [
    {
        id: 1,
        fileId: 3,
        fileName: 'vault/customer-evidence.enc',
        status: 'Compromised',
        timestamp: '2026-04-10 08:19:08',
    },
    {
        id: 2,
        fileId: 2,
        fileName: 'vault/audit-log.zip',
        status: 'Safe',
        timestamp: '2026-04-10 08:17:41',
    },
];

const defaultOtpEntries = [];

function clone(value) {
    return JSON.parse(JSON.stringify(value));
}

function loadCollection(key, fallback) {
    const existing = localStorage.getItem(key);
    if (existing) {
        return JSON.parse(existing);
    }

    const seeded = clone(fallback);
    localStorage.setItem(key, JSON.stringify(seeded));
    return seeded;
}

function saveCollection(key, value) {
    localStorage.setItem(key, JSON.stringify(value));
}

export function initializeMockData() {
    loadCollection(LOCAL_STORAGE_KEYS.users, defaultUsers);
    loadCollection(LOCAL_STORAGE_KEYS.files, defaultFiles);
    loadCollection(LOCAL_STORAGE_KEYS.alerts, defaultAlerts);
    loadCollection(LOCAL_STORAGE_KEYS.otp, defaultOtpEntries);
}

export function getUsers() {
    return loadCollection(LOCAL_STORAGE_KEYS.users, defaultUsers);
}

export function saveUsers(users) {
    saveCollection(LOCAL_STORAGE_KEYS.users, users);
}

export function getFilesStore() {
    return loadCollection(LOCAL_STORAGE_KEYS.files, defaultFiles);
}

export function saveFilesStore(files) {
    saveCollection(LOCAL_STORAGE_KEYS.files, files);
}

export function getAlertsStore() {
    return loadCollection(LOCAL_STORAGE_KEYS.alerts, defaultAlerts);
}

export function saveAlertsStore(alerts) {
    saveCollection(LOCAL_STORAGE_KEYS.alerts, alerts);
}

export function getOtpStore() {
    return loadCollection(LOCAL_STORAGE_KEYS.otp, defaultOtpEntries);
}

export function saveOtpStore(otpEntries) {
    saveCollection(LOCAL_STORAGE_KEYS.otp, otpEntries);
}
