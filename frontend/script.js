import {
    login,
    register,
    sendOTP,
    resetPassword,
    verifyPIN,
    getFiles,
    addFile,
    removeFile,
    getAlerts,
    simulateTampering,
    pickFile,
    checkFileIntegrity,
    checkAllFiles,
    getDashboardSummary,
    getSecurityStatus,
    requestAccountDeletionOTP,
    deleteAccount,
    requestMonitoringPauseOTP,
    pauseMonitoring,
} from './api.js';
import { BrowserOpenURL, EventsOn, InitializeNotifications, IsNotificationAvailable, RequestNotificationAuthorization, SendNotification } from './wailsjs/runtime/runtime.js';

const STORAGE_KEYS = {
    session: 'unwaiver.session',
    uiState: 'unwaiver.ui.state',
};

const state = {
    user: readStorage(STORAGE_KEYS.session, null),
    needsPin: false,
    privacyAccepted: false,
    activeAuthView: 'login',
    activePage: readStorage(STORAGE_KEYS.uiState, { activePage: 'dashboard' }).activePage || 'dashboard',
    files: [],
    alerts: [],
    summary: null,
    security: null,
    confirmAction: null,
    confirmCountdownTimer: null,
    pendingPauseFileId: null,
};

const elements = {
    authView: document.querySelector('#auth-view'),
    dashboardView: document.querySelector('#dashboard-view'),
    authTitle: document.querySelector('#auth-title'),
    authSubtitle: document.querySelector('#auth-subtitle'),
    authFeedback: document.querySelector('#auth-feedback'),
    authForms: document.querySelectorAll('.auth-form'),
    authTabs: document.querySelectorAll('.tab-button'),
    authViewTriggers: document.querySelectorAll('[data-auth-view-target]'),
    loginForm: document.querySelector('#login-form'),
    registerForm: document.querySelector('#register-form'),
    forgotForm: document.querySelector('#forgot-form'),
    resetForm: document.querySelector('#reset-form'),
    pinForm: document.querySelector('#pin-form'),
    deleteAccountForm: document.querySelector('#delete-account-form'),
    pauseMonitoringForm: document.querySelector('#pause-monitoring-form'),
    navButtons: document.querySelectorAll('.nav-button'),
    pageHeading: document.querySelector('#page-heading'),
    pages: {
        dashboard: document.querySelector('#dashboard-page'),
        files: document.querySelector('#files-page'),
        alerts: document.querySelector('#alerts-page'),
        settings: document.querySelector('#settings-page'),
    },
    currentUserName: document.querySelector('#current-user-name'),
    registerPassword: document.querySelector('#register-password'),
    registerEmail: document.querySelector('#register-email'),
    passwordStrength: document.querySelector('#password-strength'),
    passwordStrengthLabel: document.querySelector('#password-strength-label'),
    privacyStatus: document.querySelector('#privacy-status'),
    createAccountButton: document.querySelector('#create-account-button'),
    openPrivacyPolicyButton: document.querySelector('#open-privacy-policy-button'),
    openSettingsPrivacyButton: document.querySelector('#open-settings-privacy-button'),
    privacyModal: document.querySelector('#privacy-modal'),
    privacyScroll: document.querySelector('#privacy-scroll'),
    privacyAgreeButton: document.querySelector('#privacy-agree-button'),
    deleteAccountModal: document.querySelector('#delete-account-modal'),
    deletePolicyScroll: document.querySelector('#delete-policy-scroll'),
    deleteAccountRequestButton: document.querySelector('#delete-account-request-button'),
    deleteAccountStageReview: document.querySelector('#delete-account-stage-review'),
    deleteAccountStageOtp: document.querySelector('#delete-account-stage-otp'),
    deleteAccountOtp: document.querySelector('#delete-account-otp'),
    openDeleteAccountButton: document.querySelector('#open-delete-account-button'),
    logoutButton: document.querySelector('#logout-button'),
    securityBanner: document.querySelector('#security-banner'),
    securityBannerTitle: document.querySelector('#security-banner-title'),
    securityBannerText: document.querySelector('#security-banner-text'),
    filesTableBody: document.querySelector('#files-table-body'),
    alertsList: document.querySelector('#alerts-list'),
    dashboardAlertList: document.querySelector('#dashboard-alert-list'),
    openAddFileButton: document.querySelector('#open-add-file-button'),
    checkAllFilesButton: document.querySelector('#check-all-files-button'),
    addFileModal: document.querySelector('#add-file-modal'),
    addFileForm: document.querySelector('#add-file-form'),
    addFileName: document.querySelector('#add-file-name'),
    pickFileButton: document.querySelector('#pick-file-button'),
    confirmModal: document.querySelector('#confirm-modal'),
    confirmTitle: document.querySelector('#confirm-modal-title'),
    confirmMessage: document.querySelector('#confirm-modal-message'),
    confirmDetails: document.querySelector('#confirm-modal-details'),
    confirmCountdown: document.querySelector('#confirm-modal-countdown'),
    confirmPrimaryButton: document.querySelector('#confirm-remove-button'),
    modalCloseButtons: document.querySelectorAll('[data-close-modal]'),
    deleteResetButtons: document.querySelectorAll('[data-delete-reset="true"]'),
    pauseMonitoringModal: document.querySelector('#pause-monitoring-modal'),
    pauseMonitoringTitle: document.querySelector('#pause-monitoring-title'),
    pauseMonitoringCopy: document.querySelector('#pause-monitoring-copy'),
    pauseMonitoringMinutes: document.querySelector('#pause-monitoring-minutes'),
    pauseMonitoringOtp: document.querySelector('#pause-monitoring-otp'),
    pauseMonitoringSubmit: document.querySelector('#pause-monitoring-submit'),
    toastContainer: document.querySelector('#toast-container'),
    tamperFileSelect: document.querySelector('#tamper-file-select'),
    simulateButton: document.querySelector('#simulate-button'),
    statTotalFiles: document.querySelector('#stat-total-files'),
    statSafeFiles: document.querySelector('#stat-safe-files'),
    statCompromisedFiles: document.querySelector('#stat-compromised-files'),
    statAlertCount: document.querySelector('#stat-alert-count'),
};

const authMeta = {
    login: {
        title: 'Sign In',
        subtitle: 'Use your local UnWaiver account to access the monitoring dashboard.',
    },
    register: {
        title: 'Register Account',
        subtitle: 'Create a monitored desktop account after reviewing the privacy policy.',
    },
    forgot: {
        title: 'Recover Access',
        subtitle: 'Generate a password-reset OTP for your registered email.',
    },
    reset: {
        title: 'Reset Password',
        subtitle: 'Enter the OTP and assign a new password to complete recovery.',
    },
    pin: {
        title: 'Unlock Session',
        subtitle: 'Enter your 6-digit PIN to resume your monitoring session.',
    },
};

initialize();

function initialize() {
    bindEvents();
    updatePasswordStrengthMeter();
    refreshPrivacyStatus();

    if (window.runtime) {
        initializeDesktopNotifications();
        EventsOn('file_alert', async (alert) => {
            showToast(alert?.message || 'File activity detected.', true);
            await sendDesktopNotification(alert);
            refreshDashboardData();
        });
    }

    if (state.user) {
        state.needsPin = true;
        renderAuthView('pin');
    } else {
        renderAuthView(state.activeAuthView);
    }
    renderAppShell();
}

function bindEvents() {
    elements.authTabs.forEach((button) => {
        button.addEventListener('click', () => renderAuthView(button.dataset.authView));
    });

    elements.authViewTriggers.forEach((button) => {
        button.addEventListener('click', () => renderAuthView(button.dataset.authViewTarget));
    });

    elements.loginForm.addEventListener('submit', handleLoginSubmit);
    elements.registerForm.addEventListener('submit', handleRegisterSubmit);
    elements.forgotForm.addEventListener('submit', handleForgotSubmit);
    elements.resetForm.addEventListener('submit', handleResetSubmit);
    elements.pinForm.addEventListener('submit', handlePinSubmit);
    elements.deleteAccountForm.addEventListener('submit', handleDeleteAccountSubmit);
    elements.pauseMonitoringForm.addEventListener('submit', handlePauseMonitoringSubmit);

    elements.registerPassword.addEventListener('input', updatePasswordStrengthMeter);
    elements.registerEmail.addEventListener('input', updatePasswordStrengthMeter);

    elements.navButtons.forEach((button) => {
        button.addEventListener('click', () => setActivePage(button.dataset.page));
    });

    elements.logoutButton.addEventListener('click', handleLogout);
    elements.openAddFileButton.addEventListener('click', () => openModal(elements.addFileModal));
    elements.checkAllFilesButton.addEventListener('click', handleCheckAllFiles);
    elements.addFileForm.addEventListener('submit', handleAddFileSubmit);
    elements.pickFileButton.addEventListener('click', handlePickFile);
    elements.confirmPrimaryButton.addEventListener('click', handleConfirmPrimaryAction);
    elements.simulateButton.addEventListener('click', handleSimulateTamper);

    elements.openPrivacyPolicyButton.addEventListener('click', openPrivacyPolicyModal);
    elements.openSettingsPrivacyButton.addEventListener('click', openPrivacyPolicyModal);
    elements.privacyAgreeButton.addEventListener('click', handlePrivacyAgreement);
    elements.openDeleteAccountButton.addEventListener('click', openDeleteAccountModal);
    elements.deleteAccountRequestButton.addEventListener('click', handleDeleteAccountOtpRequest);

    bindScrollGate(elements.privacyScroll, elements.privacyAgreeButton);
    bindScrollGate(elements.deletePolicyScroll, elements.deleteAccountRequestButton);

    elements.modalCloseButtons.forEach((button) => {
        button.addEventListener('click', () => closeModal(document.querySelector(`#${button.dataset.closeModal}`)));
    });

    elements.deleteResetButtons.forEach((button) => {
        button.addEventListener('click', resetDeleteAccountFlow);
    });

    [elements.addFileModal, elements.confirmModal, elements.privacyModal, elements.deleteAccountModal, elements.pauseMonitoringModal].forEach((modal) => {
        modal.addEventListener('click', (event) => {
            if (event.target === modal) {
                closeModal(modal);
            }
        });
    });

    document.addEventListener('click', handleDocumentClick);
}

async function initializeDesktopNotifications() {
    try {
        await InitializeNotifications();
        if (await IsNotificationAvailable()) {
            await RequestNotificationAuthorization();
        }
    } catch (error) {
        // Optional capability.
    }
}

function renderAuthView(viewName) {
    state.activeAuthView = viewName;
    const currentMeta = authMeta[viewName] || authMeta.login;

    elements.authTitle.textContent = currentMeta.title;
    elements.authSubtitle.textContent = currentMeta.subtitle;

    elements.authForms.forEach((form) => {
        form.classList.toggle('active', form.id === `${viewName}-form`);
    });

    elements.authTabs.forEach((button) => {
        button.classList.toggle('active', button.dataset.authView === viewName || (viewName === 'reset' && button.dataset.authView === 'forgot'));
    });

    clearInlineMessage();
}

async function renderAppShell() {
    const loggedIn = Boolean(state.user) && !state.needsPin;
    elements.authView.classList.toggle('hidden', loggedIn);
    elements.dashboardView.classList.toggle('hidden', !loggedIn);

    if (!loggedIn) {
        return;
    }

    elements.currentUserName.textContent = state.user.username || state.user.fullName || 'Operator';
    setActivePage(state.activePage);
    await refreshDashboardData();
}

async function refreshDashboardData() {
    const [filesResult, alertsResult, summaryResult, securityResult] = await Promise.all([
        getFiles(),
        getAlerts(),
        getDashboardSummary(),
        getSecurityStatus(),
    ]);

    state.files = filesResult.success ? (filesResult.data || []) : [];
    state.alerts = alertsResult.success ? (alertsResult.data || []) : [];
    state.summary = summaryResult.success ? (summaryResult.data || null) : null;
    state.security = securityResult.success ? (securityResult.data || null) : null;

    if (!filesResult.success) showToast(filesResult.message || 'Unable to load monitored files.', true);
    if (!alertsResult.success) showToast(alertsResult.message || 'Unable to load alerts.', true);
    if (!summaryResult.success) showToast(summaryResult.message || 'Unable to load dashboard summary.', true);
    if (!securityResult.success) showToast(securityResult.message || 'Unable to verify monitoring security.', true);

    renderStats();
    renderFilesTable();
    renderAlertsList();
    renderDashboardAlerts();
    renderTamperSelect();
    renderSecurityBanner();
}

function renderSecurityBanner() {
    const security = state.security || { adminPrivileges: false, monitoringRunning: false };
    elements.securityBanner.classList.remove('safe', 'warning');

    if (security.adminPrivileges && security.monitoringRunning) {
        elements.securityBanner.classList.add('safe');
        if (security.monitoringPaused) {
            elements.securityBannerTitle.textContent = 'Monitoring temporarily paused';
            elements.securityBannerText.textContent = `Monitoring resumes at ${security.pausedUntil || 'the scheduled time'}.`;
            return;
        }
        elements.securityBannerTitle.textContent = 'Administrator monitoring active';
        elements.securityBannerText.textContent = 'Real-time watcher is running with elevated privileges.';
        return;
    }

    elements.securityBanner.classList.add('warning');
    elements.securityBannerTitle.textContent = 'Administrator monitoring required';
    elements.securityBannerText.textContent = 'Launch the packaged app with elevation so real-time scanning can access protected filesystem events.';
}

function renderStats() {
    const summary = state.summary || {
        totalFiles: state.files.length,
        safeFiles: state.files.filter((file) => file.status === 'Safe').length,
        compromisedFiles: state.files.filter((file) => file.status === 'Compromised').length,
        totalAlerts: state.alerts.length,
    };

    elements.statTotalFiles.textContent = String(summary.totalFiles || 0);
    elements.statSafeFiles.textContent = String(summary.safeFiles || 0);
    elements.statCompromisedFiles.textContent = String(summary.compromisedFiles || 0);
    elements.statAlertCount.textContent = String(summary.totalAlerts || 0);
}

function renderFilesTable() {
    if (!state.files.length) {
        elements.filesTableBody.innerHTML = '<tr><td colspan="4"><div class="empty-state">No files are being monitored yet.</div></td></tr>';
        return;
    }

    elements.filesTableBody.innerHTML = state.files.map((file) => {
        const lastChecked = file.lastCheckedAt || file.lastChecked || 'Not checked yet';
        return `
            <tr>
                <td>
                    <strong>${escapeHtml(file.fileName)}</strong>
                    <div class="hint-text">${escapeHtml(file.filePath || '')}</div>
                </td>
                <td>${renderStatusBadge(file.status)}</td>
                <td>${escapeHtml(lastChecked)}</td>
                <td>
                    <div class="action-group">
                        <button class="action-link" type="button" data-action="check" data-file-id="${file.id}">Check</button>
                        <button class="action-link" type="button" data-action="simulate" data-file-id="${file.id}">Simulate</button>
                        <button class="action-link" type="button" data-action="pause" data-file-id="${file.id}" data-file-name="${escapeHtml(file.fileName)}">Pause</button>
                        <button class="action-link" type="button" data-action="remove" data-file-id="${file.id}" data-file-name="${escapeHtml(file.fileName)}">Remove</button>
                    </div>
                </td>
            </tr>
        `;
    }).join('');

    elements.filesTableBody.querySelectorAll('[data-action="remove"]').forEach((button) => {
        button.addEventListener('click', () => promptRemoveFile(Number(button.dataset.fileId), button.dataset.fileName));
    });

    elements.filesTableBody.querySelectorAll('[data-action="simulate"]').forEach((button) => {
        button.addEventListener('click', async () => {
            elements.tamperFileSelect.value = button.dataset.fileId;
            await handleSimulateTamper();
        });
    });

    elements.filesTableBody.querySelectorAll('[data-action="pause"]').forEach((button) => {
        button.addEventListener('click', () => openPauseMonitoringModal(Number(button.dataset.fileId), button.dataset.fileName));
    });

    elements.filesTableBody.querySelectorAll('[data-action="check"]').forEach((button) => {
        button.addEventListener('click', async () => {
            await handleCheckSingleFile(Number(button.dataset.fileId));
        });
    });
}

function renderAlertsList() {
    elements.alertsList.innerHTML = renderAlertMarkup(state.alerts, 'No alerts recorded yet.');
}

function renderDashboardAlerts() {
    const recentAlerts = state.summary?.recentAlerts || state.alerts.slice(0, 4);
    elements.dashboardAlertList.innerHTML = renderAlertMarkup(recentAlerts, 'No recent alerts to display.');
}

function renderAlertMarkup(alerts, emptyMessage) {
    if (!alerts.length) {
        return `<div class="empty-state">${emptyMessage}</div>`;
    }

    return alerts.map((alert) => `
        <article class="stack-item">
            <div class="stack-item-meta" style="flex: 1; min-width: 0;">
                <strong>${escapeHtml(alert.fileName)}</strong>
                <p>${escapeHtml(alert.eventType || alert.message || '')}</p>
                <p>${escapeHtml(alert.details || alert.message || '')}</p>
                ${renderAlertPathLink(alert.filePath)}
                ${renderAlertPathLink(alert.destinationPath, 'Destination')}
                <p>${escapeHtml(alert.timestamp || '')}</p>
                <p>${alert.resolved ? `Resolved at ${escapeHtml(alert.resolvedAt || '')}` : 'Open incident'}</p>
            </div>
            <div class="action-group">
                <button class="action-link" type="button" data-alert-action="${alert.resolved ? 'reopen' : 'resolve'}" data-alert-id="${alert.id}">${alert.resolved ? 'Reopen' : 'Resolve'}</button>
                ${renderStatusBadge(alert.status)}
            </div>
        </article>
    `).join('');
}

function renderTamperSelect() {
    const options = state.files.map((file) => `<option value="${file.id}">${escapeHtml(file.fileName)}</option>`).join('');
    elements.tamperFileSelect.innerHTML = options || '<option value="">No files available</option>';
    elements.simulateButton.disabled = state.files.length === 0;
}

function setActivePage(pageName) {
    state.activePage = pageName;
    writeStorage(STORAGE_KEYS.uiState, { activePage: pageName });

    elements.pageHeading.textContent = capitalize(pageName);
    Object.entries(elements.pages).forEach(([key, page]) => {
        page.classList.toggle('active', key === pageName);
    });

    elements.navButtons.forEach((button) => {
        button.classList.toggle('active', button.dataset.page === pageName);
    });
}

async function handlePinSubmit(event) {
    event.preventDefault();
    const pin = document.querySelector('#pin-input').value;

    if (!/^\d{6}$/.test(pin)) {
        showInlineMessage('Please enter a valid 6-digit PIN.', true);
        return;
    }

    const result = await verifyPIN(state.user.username, pin);
    if (!result.success) {
        showInlineMessage(result.message || 'Invalid PIN.', true);
        return;
    }

    state.needsPin = false;
    showToast('Session resumed.');
    await renderAppShell();
}

async function handleLoginSubmit(event) {
    event.preventDefault();

    const formData = new FormData(elements.loginForm);
    const username = String(formData.get('username') || '').trim();
    const password = String(formData.get('password') || '').trim();

    if (!username || !password) {
        showInlineMessage('Please enter both username and password.', true);
        return;
    }

    const result = await login(username, password);
    if (!result.success) {
        showInlineMessage(result.message || 'Login failed.', true);
        return;
    }

    state.user = result.data?.user || { username };
    state.needsPin = false;
    writeStorage(STORAGE_KEYS.session, state.user);
    elements.loginForm.reset();
    showToast(result.message || 'Login successful.');
    await renderAppShell();
}

async function handleRegisterSubmit(event) {
    event.preventDefault();

    const formData = new FormData(elements.registerForm);
    const payload = {
        name: String(formData.get('name') || '').trim(),
        email: String(formData.get('email') || '').trim(),
        username: String(formData.get('username') || '').trim(),
        password: String(formData.get('password') || '').trim(),
        pin: String(formData.get('pin') || '').trim(),
    };

    if (!state.privacyAccepted) {
        showInlineMessage('Please review and agree to the privacy policy before creating an account.', true);
        return;
    }
    if (!payload.name || !payload.email || !payload.username || !payload.password || !payload.pin) {
        showInlineMessage('Please complete every registration field.', true);
        return;
    }
    if (!payload.email.includes('@')) {
        showInlineMessage('Please enter a valid email address.', true);
        return;
    }
    if (passwordContainsEmail(payload.password, payload.email)) {
        showInlineMessage('Password cannot contain your email address.', true);
        return;
    }
    if (!/^\d{6}$/.test(payload.pin)) {
        showInlineMessage('Please enter a valid 6-digit PIN.', true);
        return;
    }

    const result = await register(payload);
    if (!result.success) {
        showInlineMessage(result.message || 'Registration failed.', true);
        return;
    }

    elements.registerForm.reset();
    state.privacyAccepted = false;
    updatePasswordStrengthMeter();
    refreshPrivacyStatus();
    renderAuthView('login');
    showInlineMessage(result.message || 'Account created successfully.', false);
}

async function handleForgotSubmit(event) {
    event.preventDefault();

    const email = String(new FormData(elements.forgotForm).get('email') || '').trim();
    if (!email || !email.includes('@')) {
        showInlineMessage('Enter the email linked to your account.', true);
        return;
    }

    const result = await sendOTP(email);
    if (!result.success) {
        showInlineMessage(result.message || 'Unable to generate OTP.', true);
        return;
    }

    document.querySelector('#reset-email').value = email;
    document.querySelector('#reset-otp').value = '';
    document.querySelector('#reset-password').value = '';
    renderAuthView('reset');
    showInlineMessage(result.message || 'OTP generated successfully.', false);
}

async function handleResetSubmit(event) {
    event.preventDefault();

    const formData = new FormData(elements.resetForm);
    const email = String(formData.get('email') || '').trim();
    const otp = String(formData.get('otp') || '').trim();
    const newPassword = String(formData.get('password') || '').trim();

    if (!email || !otp || !newPassword) {
        showInlineMessage('Fill in email, OTP, and new password.', true);
        return;
    }
    if (passwordContainsEmail(newPassword, email)) {
        showInlineMessage('Password cannot contain your email address.', true);
        return;
    }

    const result = await resetPassword(email, otp, newPassword);
    if (!result.success) {
        showInlineMessage(result.message || 'Password reset failed.', true);
        return;
    }

    elements.resetForm.reset();
    renderAuthView('login');
    showInlineMessage(result.message || 'Password reset successfully.', false);
}

async function handlePickFile() {
    const result = await pickFile();
    if (!result.success) {
        if (!String(result.message || '').toLowerCase().includes('cancelled')) {
            showToast(result.message || 'Unable to open native file picker.', true);
        }
        return;
    }

    elements.addFileName.value = result.data?.filePath || '';
}

async function handleAddFileSubmit(event) {
    event.preventDefault();

    const filePath = String(new FormData(elements.addFileForm).get('fileName') || '').trim();
    if (!filePath) {
        showToast('Enter or choose a file path before continuing.', true);
        return;
    }

    openTimedConfirmation({
        title: 'Add File To Monitoring',
        message: 'You are about to add a file to administrator-level monitoring.',
        details: `UnWaiver will watch this path in real time: ${filePath}`,
        buttonLabel: 'Confirm Add File',
        action: { type: 'add-file', filePath },
    });
}

function promptRemoveFile(fileId, fileName) {
    openTimedConfirmation({
        title: 'Remove Monitored File',
        message: `You are about to remove ${fileName} from active monitoring.`,
        details: 'Real-time integrity checks and event tracking for this path will stop after confirmation.',
        buttonLabel: 'Confirm Remove File',
        action: { type: 'remove-file', fileId },
    });
}

async function handleConfirmPrimaryAction() {
    if (!state.confirmAction) {
        return;
    }

    const action = state.confirmAction;
    let result = { success: false, message: 'Unknown action.' };

    if (action.type === 'add-file') {
        result = await addFile(action.filePath);
        if (result.success) {
            elements.addFileForm.reset();
            closeModal(elements.addFileModal);
        }
    } else if (action.type === 'remove-file') {
        result = await removeFile(action.fileId);
    }

    closeModal(elements.confirmModal);
    showToast(result.message || 'Action complete.', !result.success);
    if (result.success) {
        await refreshDashboardData();
    }
}

async function handleCheckSingleFile(fileId) {
    const result = await checkFileIntegrity(fileId);
    showToast(result.message || 'File check complete.', !result.success);
    if (result.success) {
        await refreshDashboardData();
    }
}

async function handleCheckAllFiles() {
    const result = await checkAllFiles();
    showToast(result.message || 'Checked all monitored files.', !result.success);
    if (result.success) {
        await refreshDashboardData();
    }
}

async function handleSimulateTamper() {
    const fileId = Number(elements.tamperFileSelect.value);
    if (!fileId) {
        showToast('Select a file to simulate tampering.', true);
        return;
    }

    const result = await simulateTampering(fileId);
    showToast(result.message || 'Simulation complete.', !result.success);
    if (result.success) {
        await refreshDashboardData();
        setActivePage('alerts');
    }
}

function openPrivacyPolicyModal() {
    elements.privacyScroll.scrollTop = 0;
    elements.privacyAgreeButton.disabled = true;
    openModal(elements.privacyModal);
}

function handlePrivacyAgreement() {
    state.privacyAccepted = true;
    refreshPrivacyStatus();
    closeModal(elements.privacyModal);
    showToast('Privacy policy accepted.');
}

function refreshPrivacyStatus() {
    elements.createAccountButton.disabled = !state.privacyAccepted;
    elements.privacyStatus.classList.remove('hidden', 'error');
    if (state.privacyAccepted) {
        elements.privacyStatus.textContent = 'Privacy policy reviewed and accepted.';
        return;
    }
    elements.privacyStatus.textContent = 'Create account is disabled until you review and agree to the privacy policy.';
    elements.privacyStatus.classList.add('error');
}

function openDeleteAccountModal() {
    resetDeleteAccountFlow();
    openModal(elements.deleteAccountModal);
}

async function openPauseMonitoringModal(fileId, fileName) {
    if (!state.user?.email) {
        showToast('Login is required before monitoring can be paused.', true);
        return;
    }

    state.pendingPauseFileId = fileId;
    elements.pauseMonitoringTitle.textContent = `Pause Monitoring For ${fileName}`;
    elements.pauseMonitoringCopy.textContent = 'The modal opens immediately. OTP delivery starts now; choose a duration and enter the code when it arrives.';
    elements.pauseMonitoringForm.reset();
    elements.pauseMonitoringMinutes.value = '5';
    openModal(elements.pauseMonitoringModal);

    requestMonitoringPauseOTP(state.user.email).then((otpResult) => {
        if (!otpResult.success) {
            showToast(otpResult.message || 'Unable to send monitoring pause OTP.', true);
            return;
        }
        showToast(otpResult.message || 'Monitoring pause OTP sent.');
    });
}

async function handleDeleteAccountOtpRequest() {
    if (!state.user?.email) {
        showToast('No signed-in email is available for deletion verification.', true);
        return;
    }

    const result = await requestAccountDeletionOTP(state.user.email);
    if (!result.success) {
        showToast(result.message || 'Unable to send deletion OTP.', true);
        return;
    }

    elements.deleteAccountStageReview.classList.add('hidden');
    elements.deleteAccountStageOtp.classList.remove('hidden');
    showToast(result.message || 'Deletion OTP sent.');
}

async function handleDeleteAccountSubmit(event) {
    event.preventDefault();

    const code = String(new FormData(elements.deleteAccountForm).get('deleteOtp') || '').trim();
    if (!/^\d{6}$/.test(code)) {
        showToast('Enter the 6-digit deletion OTP from your email.', true);
        return;
    }

    const result = await deleteAccount(state.user?.email || '', code);
    if (!result.success) {
        showToast(result.message || 'Account deletion failed.', true);
        return;
    }

    closeModal(elements.deleteAccountModal);
    handleLogout(false);
    renderAuthView('login');
    showToast(result.message || 'Your account has been permanently deleted.');
}

function resetDeleteAccountFlow() {
    elements.deletePolicyScroll.scrollTop = 0;
    elements.deleteAccountRequestButton.disabled = true;
    elements.deleteAccountStageReview.classList.remove('hidden');
    elements.deleteAccountStageOtp.classList.add('hidden');
    elements.deleteAccountForm.reset();
}

async function handlePauseMonitoringSubmit(event) {
    event.preventDefault();

    const formData = new FormData(elements.pauseMonitoringForm);
    const code = String(formData.get('pauseOtp') || '').trim();
    const minutes = Number(formData.get('pauseMinutes') || 0);
    if (!/^\d{6}$/.test(code)) {
        showToast('Enter the 6-digit OTP from your email.', true);
        return;
    }

    const result = await pauseMonitoring(state.user?.email || '', code, state.pendingPauseFileId, minutes);
    if (!result.success) {
        showToast(result.message || 'Unable to pause monitoring.', true);
        return;
    }

    closeModal(elements.pauseMonitoringModal);
    await refreshDashboardData();
    showToast(result.message || 'Monitoring paused.');
}

function openTimedConfirmation({ title, message, details, buttonLabel, action }) {
    clearConfirmCountdown();
    state.confirmAction = action;
    elements.confirmTitle.textContent = title;
    elements.confirmMessage.textContent = message;
    elements.confirmDetails.textContent = details;
    elements.confirmPrimaryButton.textContent = `${buttonLabel} (5)`;
    elements.confirmPrimaryButton.disabled = true;
    elements.confirmCountdown.textContent = 'Please wait 5 seconds before continuing.';
    openModal(elements.confirmModal);

    let seconds = 5;
    state.confirmCountdownTimer = window.setInterval(() => {
        seconds -= 1;
        if (seconds <= 0) {
            clearConfirmCountdown();
            elements.confirmPrimaryButton.disabled = false;
            elements.confirmPrimaryButton.textContent = buttonLabel;
            elements.confirmCountdown.textContent = 'Confirmation unlocked. Review the text above before continuing.';
            return;
        }

        elements.confirmPrimaryButton.textContent = `${buttonLabel} (${seconds})`;
        elements.confirmCountdown.textContent = `Please wait ${seconds} second${seconds === 1 ? '' : 's'} before continuing.`;
    }, 1000);
}

function clearConfirmCountdown() {
    if (state.confirmCountdownTimer) {
        window.clearInterval(state.confirmCountdownTimer);
        state.confirmCountdownTimer = null;
    }
}

function handleLogout(showMessage = true) {
    state.user = null;
    state.files = [];
    state.alerts = [];
    state.summary = null;
    state.security = null;
    state.needsPin = false;
    localStorage.removeItem(STORAGE_KEYS.session);
    if (showMessage) {
        showToast('You have been logged out.');
    }
    renderAuthView('login');
    renderAppShell();
}

function bindScrollGate(scrollEl, button) {
    scrollEl.addEventListener('scroll', () => {
        const reachedBottom = scrollEl.scrollTop + scrollEl.clientHeight >= scrollEl.scrollHeight - 8;
        button.disabled = !reachedBottom;
    });
}

function showInlineMessage(message, isError = false) {
    elements.authFeedback.textContent = message;
    elements.authFeedback.classList.remove('hidden', 'error');
    elements.authFeedback.classList.toggle('error', isError);
}

function clearInlineMessage() {
    elements.authFeedback.textContent = '';
    elements.authFeedback.classList.add('hidden');
    elements.authFeedback.classList.remove('error');
}

function openModal(modal) {
    modal.classList.remove('hidden');
    modal.setAttribute('aria-hidden', 'false');
}

function closeModal(modal) {
    if (modal === elements.confirmModal) {
        clearConfirmCountdown();
        state.confirmAction = null;
    }
    if (modal === elements.deleteAccountModal) {
        resetDeleteAccountFlow();
    }
    if (modal === elements.pauseMonitoringModal) {
        state.pendingPauseFileId = null;
        elements.pauseMonitoringForm.reset();
    }
    modal.classList.add('hidden');
    modal.setAttribute('aria-hidden', 'true');
}

function showToast(message, isError = false) {
    const toast = document.createElement('div');
    toast.className = `toast${isError ? ' error' : ''}`;
    toast.textContent = message;
    elements.toastContainer.appendChild(toast);
    window.setTimeout(() => toast.remove(), 3600);
}

function renderAlertPathLink(path, label = 'Path') {
    if (!path) {
        return '';
    }
    return `<a class="alert-path" href="#" data-open-path="${escapeHtml(path)}">${escapeHtml(label)}: ${escapeHtml(path)}</a>`;
}

async function handleDocumentClick(event) {
    const alertTrigger = event.target.closest('[data-alert-action]');
    if (alertTrigger) {
        event.preventDefault();
        const alertId = Number(alertTrigger.dataset.alertId);
        const action = alertTrigger.dataset.alertAction;
        const fn = action === 'resolve' ? window.go.main.App.ResolveAlert : window.go.main.App.ReopenAlert;
        const result = await fn(alertId);
        showToast(result.message || 'Alert updated.', !result.success);
        if (result.success) {
            await refreshDashboardData();
        }
        return;
    }

    const trigger = event.target.closest('[data-open-path]');
    if (!trigger) {
        return;
    }

    event.preventDefault();
    const path = trigger.dataset.openPath;
    if (!path) {
        return;
    }

    const url = `file:///${path.replaceAll('\\', '/')}`;
    try {
        if (window.runtime) {
            await BrowserOpenURL(url);
            return;
        }
        window.open(url, '_blank');
    } catch (error) {
        showToast('Unable to open that file path.', true);
    }
}

async function sendDesktopNotification(alert) {
    if (!alert) {
        return;
    }
    try {
        await SendNotification({
            id: `alert-${alert.id || Date.now()}`,
            title: `UnWaiver: ${alert.eventType || 'File activity detected'}`,
            body: alert.details || alert.message || alert.filePath || '',
        });
    } catch (error) {
        // Ignore notification delivery failures.
    }
}

function updatePasswordStrengthMeter() {
    const strength = getPasswordStrength(elements.registerPassword.value || '', elements.registerEmail.value || '');
    elements.passwordStrength.dataset.strength = strength.key;
    elements.passwordStrengthLabel.textContent = `Password strength: ${strength.label}`;
}

function getPasswordStrength(password, email) {
    const normalizedPassword = normalizeAuthValue(password);
    const normalizedEmail = normalizeAuthValue(email);
    let score = 0;

    if (password.length >= 8) score++;
    if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score++;
    if (/\d/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password) || password.length >= 12) score++;

    if (!password || passwordContainsEmail(password, email)) {
        score = 0;
    }

    if (score <= 1) return { key: 'weak', label: 'weak' };
    if (score === 2) return { key: 'fair', label: 'fair' };
    if (score === 3) return { key: 'good', label: 'good' };
    return { key: 'strong', label: 'strong' };
}

function renderStatusBadge(status) {
    const normalized = String(status || 'Safe').toLowerCase();
    return `<span class="status-pill ${normalized}">${escapeHtml(status || 'Safe')}</span>`;
}

function capitalize(value) {
    return value.charAt(0).toUpperCase() + value.slice(1);
}

function escapeHtml(value) {
    return String(value ?? '')
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#39;');
}

function readStorage(key, fallback) {
    try {
        const raw = localStorage.getItem(key);
        return raw ? JSON.parse(raw) : fallback;
    } catch (error) {
        return fallback;
    }
}

function writeStorage(key, value) {
    localStorage.setItem(key, JSON.stringify(value));
}

function normalizeAuthValue(value) {
    return String(value || '').trim().toLowerCase();
}

function passwordContainsEmail(password, email) {
    const normalizedPassword = normalizeAuthValue(password);
    const normalizedEmail = normalizeAuthValue(email);
    if (!normalizedPassword || !normalizedEmail) {
        return false;
    }
    if (normalizedPassword.includes(normalizedEmail)) {
        return true;
    }

    const localPart = normalizedEmail.split('@')[0];
    return localPart.length >= 3 && normalizedPassword.includes(localPart);
}
