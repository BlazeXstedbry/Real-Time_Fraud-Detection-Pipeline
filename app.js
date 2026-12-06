/**
 * Real-Time Fraud Detection Pipeline (PST_AD_171)
 * Monochrome FinTech Dashboard Client
 * 
 * Features:
 * - Google OAuth & Firebase Authentication with Firestore RBAC
 * - Strict Role-Based Access Control (Admin vs Analyst)
 * - Dynamic 2D Financial Analytics Charts (Chart.js)
 * - XSS-proof DOM rendering strictly via textContent
 * - Functional filtering, search, sorting, and CSV export
 */

(function () {
  'use strict';

  // Constants
  const ADMIN_EMAILS = [
    'avyukt.blazex@gmail.com',
    'tanay1453ag@gmail.com'
  ];

  const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  const STORAGE_KEY_AUTH = 'pst_ad_171_session';
  const STORAGE_KEY_FILTER = 'pst_ad_171_filter';
  const STORAGE_KEY_THEME = 'pst_ad_171_theme';

  // Application State
  let currentUser = null; // { email, role, name, photoURL, loginTime }
  let allFlags = [];
  let filteredFlags = [];
  let currentFilter = 'ALL';
  let currentSearch = '';
  let currentSort = { column: 'timestamp', ascending: true };
  let currentPage = 1;
  let pageSize = 25;

  let hourlyChartInstance = null;
  let bracketChartInstance = null;
  let rulesConfig = [];
  let liveStats = null;

  // DOM Elements
  const loginGateModal = document.getElementById('loginGateModal');
  const btnGoogleAdminSignIn = document.getElementById('btnGoogleAdminSignIn');
  const btnContinueAnalyst = document.getElementById('btnContinueAnalyst');
  const btnGoogleAnalystSignIn = document.getElementById('btnGoogleAnalystSignIn');
  const loginFeedback = document.getElementById('loginFeedback');
  
  const userProfileStrip = document.getElementById('userProfileStrip');
  const userAvatar = document.getElementById('userAvatar');
  const userEmailDisplay = document.getElementById('userEmailDisplay');
  const userRoleBadge = document.getElementById('userRoleBadge');
  const btnSignOut = document.getElementById('btnSignOut');
  const btnOpenRulesModal = document.getElementById('btnOpenRulesModal');
  const btnRefreshData = document.getElementById('btnRefreshData');
  const btnThemeToggle = document.getElementById('btnThemeToggle');
  const btnLoginThemeToggle = document.getElementById('btnLoginThemeToggle');

  const kpiTotalAnalyzed = document.getElementById('kpiTotalAnalyzed');
  const kpiTotalFlagged = document.getElementById('kpiTotalFlagged');
  const kpiFraudRate = document.getElementById('kpiFraudRate');
  const kpiNormalCount = document.getElementById('kpiNormalCount');
  const kpiNormalMeta = document.getElementById('kpiNormalMeta');
  const kpiFlaggedVolume = document.getElementById('kpiFlaggedVolume');
  const hourlyChartCaption = document.getElementById('hourlyChartCaption');
  const bracketChartCaption = document.getElementById('bracketChartCaption');

  const flaggedTableBody = document.getElementById('flaggedTableBody');
  const tableStatusBanner = document.getElementById('tableStatusBanner');
  const tableStatusText = document.getElementById('tableStatusText');
  const searchInput = document.getElementById('searchInput');
  const btnExportCSV = document.getElementById('btnExportCSV');

  const countAll = document.getElementById('countAll');
  const countVelocity = document.getElementById('countVelocity');
  const countCardTest = document.getElementById('countCardTest');
  const countHighAmount = document.getElementById('countHighAmount');

  const paginationStatus = document.getElementById('paginationStatus');
  const pageSizeSelect = document.getElementById('pageSizeSelect');
  const btnPrevPage = document.getElementById('btnPrevPage');
  const btnNextPage = document.getElementById('btnNextPage');

  const rulesModalEl = document.getElementById('rulesModal');
  let rulesModal = null;
  const modalRoleBadge = document.getElementById('modalRoleBadge');
  const ruleLockBanner = document.getElementById('ruleLockBanner');
  const btnSaveRules = document.getElementById('btnSaveRules');
  const btnDownloadRules = document.getElementById('btnDownloadRules');
  const ruleValidationAlert = document.getElementById('ruleValidationAlert');

  // Rule Form Inputs
  const ruleVelEnabled = document.getElementById('ruleVelEnabled');
  const ruleVelWindow = document.getElementById('ruleVelWindow');
  const ruleVelMax = document.getElementById('ruleVelMax');
  const ruleCardTestEnabled = document.getElementById('ruleCardTestEnabled');
  const ruleCardTestWindow = document.getElementById('ruleCardTestWindow');
  const ruleCardTestMax = document.getElementById('ruleCardTestMax');
  const ruleHighAmtEnabled = document.getElementById('ruleHighAmtEnabled');
  const ruleHighAmtLimit = document.getElementById('ruleHighAmtLimit');

  // Helper: Safe localStorage operations (PRD Section 11)
  function safeStorageGet(key) {
    try {
      return localStorage.getItem(key);
    } catch (e) {
      console.warn('localStorage read blocked/failed:', e);
      return null;
    }
  }

  function safeStorageSet(key, value) {
    try {
      localStorage.setItem(key, value);
    } catch (e) {
      console.warn('localStorage write blocked/failed:', e);
    }
  }

  function safeStorageRemove(key) {
    try {
      localStorage.removeItem(key);
    } catch (e) {
      console.warn('localStorage remove blocked/failed:', e);
    }
  }

  // Toast Notifications
  function showToast(message, type = 'info') {
    const container = document.getElementById('toastContainer');
    if (!container) return;
    container.replaceChildren();
    const toast = document.createElement('div');
    toast.className = 'mono-toast';
    
    const textSpan = document.createElement('span');
    textSpan.textContent = message;
    toast.appendChild(textSpan);
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(6px)';
      toast.style.transition = 'all 0.2s ease';
      setTimeout(() => toast.remove(), 250);
    }, 3200);
  }

  // ==========================================
  // Authentication & Role-Based Access Control
  // ==========================================
  function normalizeEmail(email) {
    return (email || '').trim().toLowerCase();
  }

  function determineRole(email) {
    const normalized = normalizeEmail(email);
    if (ADMIN_EMAILS.includes(normalized)) {
      return 'RISK_ADMIN';
    }
    return 'RISK_ANALYST';
  }

  function showLoginError(message) {
    if (!loginFeedback) return;
    loginFeedback.textContent = message;
    loginFeedback.classList.remove('d-none');
  }

  function clearLoginError() {
    if (!loginFeedback) return;
    loginFeedback.textContent = '';
    loginFeedback.classList.add('d-none');
  }

  async function initAuthSession() {
    // 1. Verify active Firebase Google session first
    if (window.FirebaseManager && window.FirebaseManager.auth && window.FirebaseManager.isConfigured()) {
      window.FirebaseManager.auth.onAuthStateChanged((user) => {
        if (user) {
          const email = normalizeEmail(user.email);
          const role = determineRole(email);
          currentUser = {
            email: email,
            role: role,
            name: user.displayName || email.split('@')[0],
            photoURL: user.photoURL,
            authProvider: 'google',
            loginTime: new Date().toISOString()
          };
          safeStorageSet(STORAGE_KEY_AUTH, JSON.stringify(currentUser));
          hideLoginModal();
          applyUserSession();
        }
      });
    }

    // 2. Only auto-restore Analyst sessions from localStorage; Admin requires verified Firebase OAuth
    const raw = safeStorageGet(STORAGE_KEY_AUTH);
    if (raw) {
      try {
        const session = JSON.parse(raw);
        if (session && session.email && EMAIL_REGEX.test(session.email) && session.role === 'RISK_ANALYST') {
          currentUser = {
            ...session,
            role: 'RISK_ANALYST'
          };
          hideLoginModal();
          applyUserSession();
          return;
        }
      } catch (e) {
        console.warn('Session parse error:', e);
      }
      safeStorageRemove(STORAGE_KEY_AUTH);
    }

    // Otherwise show login modal
    showLoginModal();
  }

  function showLoginModal() {
    loginGateModal.classList.remove('d-none');
    document.body.classList.add('auth-locked');
    clearLoginError();
  }

  function hideLoginModal() {
    loginGateModal.classList.add('d-none');
    document.body.classList.remove('auth-locked');
  }

  async function handleGoogleAdminSignIn() {
    clearLoginError();

    if (!window.FirebaseManager || !window.FirebaseManager.auth || !window.FirebaseManager.isConfigured()) {
      showLoginError('Google Sign-In requires live Firebase OAuth credentials in firebase-config.js. Admin access cannot be bypassed without Google verification.');
      return;
    }

    try {
      const provider = new firebase.auth.GoogleAuthProvider();
      provider.setCustomParameters({ prompt: 'select_account' });
      const result = await window.FirebaseManager.auth.signInWithPopup(provider);
      const email = normalizeEmail(result.user.email);

      if (!ADMIN_EMAILS.includes(email)) {
        await window.FirebaseManager.auth.signOut().catch(() => {});
        safeStorageRemove(STORAGE_KEY_AUTH);
        showLoginError(`Access denied for ${email}. Only authorized Risk Admin Google accounts are accepted here. Use Risk Analyst access below.`);
        return;
      }

      currentUser = {
        email: email,
        role: 'RISK_ADMIN',
        name: result.user.displayName || email.split('@')[0],
        photoURL: result.user.photoURL,
        authProvider: 'google',
        loginTime: new Date().toISOString()
      };
      safeStorageSet(STORAGE_KEY_AUTH, JSON.stringify(currentUser));
      hideLoginModal();
      applyUserSession();
      showToast(`Verified Risk Admin: ${email}`);
    } catch (err) {
      console.error('Firebase Admin Google Sign-In error:', err);
      showLoginError(err.message || 'Google Sign-In failed. Please try again.');
    }
  }

  function handleContinueAsAnalyst() {
    clearLoginError();
    currentUser = {
      email: 'analyst@riskshield.local',
      role: 'RISK_ANALYST',
      name: 'Risk Analyst',
      photoURL: null,
      authProvider: 'open',
      loginTime: new Date().toISOString()
    };
    safeStorageSet(STORAGE_KEY_AUTH, JSON.stringify(currentUser));
    hideLoginModal();
    applyUserSession();
    showToast('Signed in as Risk Analyst (read-only)');
  }

  async function handleGoogleAnalystSignIn() {
    clearLoginError();

    if (window.FirebaseManager && window.FirebaseManager.auth && window.FirebaseManager.isConfigured()) {
      try {
        const provider = new firebase.auth.GoogleAuthProvider();
        provider.setCustomParameters({ prompt: 'select_account' });
        const result = await window.FirebaseManager.auth.signInWithPopup(provider);
        const email = normalizeEmail(result.user.email);
        currentUser = {
          email: email,
          role: 'RISK_ANALYST',
          name: result.user.displayName || email.split('@')[0],
          photoURL: result.user.photoURL,
          authProvider: 'google',
          loginTime: new Date().toISOString()
        };
        safeStorageSet(STORAGE_KEY_AUTH, JSON.stringify(currentUser));
        hideLoginModal();
        applyUserSession();
        showToast(`Signed in as Risk Analyst: ${email}`);
      } catch (err) {
        console.error('Firebase Analyst Google Sign-In error:', err);
        showLoginError(err.message || 'Google Sign-In failed.');
      }
      return;
    }

    handleContinueAsAnalyst();
  }

  function applyUserSession() {
    if (!currentUser) return;

    userEmailDisplay.textContent = currentUser.email;
    const initial = (currentUser.name || currentUser.email || 'U').charAt(0).toUpperCase();
    userAvatar.textContent = initial;

    if (currentUser.role === 'RISK_ADMIN') {
      userRoleBadge.textContent = 'Risk Admin';
      userRoleBadge.className = 'badge-role-admin';
      modalRoleBadge.textContent = 'Risk Admin';
      modalRoleBadge.className = 'badge-role-admin ms-1';
      ruleLockBanner.classList.add('d-none');
      setRuleInputsEditable(true);
      btnSaveRules.classList.remove('d-none');
    } else {
      userRoleBadge.textContent = 'Risk Analyst';
      userRoleBadge.className = 'badge-role-analyst';
      modalRoleBadge.textContent = 'Risk Analyst';
      modalRoleBadge.className = 'badge-role-analyst ms-1';
      ruleLockBanner.classList.remove('d-none');
      setRuleInputsEditable(false);
      btnSaveRules.classList.add('d-none');
    }
  }

  function setRuleInputsEditable(editable) {
    ruleVelEnabled.disabled = !editable;
    ruleVelWindow.disabled = !editable;
    ruleVelMax.disabled = !editable;
    ruleCardTestEnabled.disabled = !editable;
    ruleCardTestWindow.disabled = !editable;
    ruleCardTestMax.disabled = !editable;
    ruleHighAmtEnabled.disabled = !editable;
    ruleHighAmtLimit.disabled = !editable;
  }

  function handleSignOut() {
    if (window.FirebaseManager && window.FirebaseManager.auth) {
      try {
        window.FirebaseManager.auth.signOut();
      } catch (e) {
        console.warn('Firebase signout:', e);
      }
    }
    currentUser = null;
    safeStorageRemove(STORAGE_KEY_AUTH);
    showLoginModal();
    showToast('Signed out of session');
  }

  // ==========================================
  // Pipeline Data Ingestion & KPIs
  // ==========================================
  async function loadPipelineData() {
    tableStatusBanner.classList.remove('d-none');
    tableStatusText.textContent = 'Loading flags from output/flags.json...';

    try {
      // 1. Fetch flags
      const res = await fetch('output/flags.json', { cache: 'no-store' });
      if (!res.ok) {
        tableStatusBanner.classList.remove('d-none');
        tableStatusText.textContent = 'No run yet — run fraud_engine.py first';
        allFlags = [];
        updateKPIs();
        renderTable();
        return;
      }
      const data = await res.json();
      allFlags = Array.isArray(data) ? data : [];
      tableStatusBanner.classList.add('d-none');

      // 2. Fetch server stats if available, or compute locally
      await updateKPIs();

      // Retrieve saved filter
      const savedFilter = safeStorageGet(STORAGE_KEY_FILTER);
      if (savedFilter && ['ALL', 'VELOCITY', 'CARD_TEST', 'HIGH_AMOUNT'].includes(savedFilter)) {
        currentFilter = savedFilter;
        updateFilterButtons();
      }

      applyFiltersAndSort();
      renderMonochromeCharts();
    } catch (err) {
      console.warn('Error loading pipeline data:', err);
      tableStatusBanner.classList.remove('d-none');
      tableStatusText.textContent = 'No run yet — run fraud_engine.py first';
      allFlags = [];
      updateKPIs();
      renderTable();
    }
  }

  function renderKPIDisplay(stats) {
    liveStats = stats || null;
    const totalFlagged = allFlags.length;
    let totalAnalyzed = totalFlagged;
    const totalVolume = allFlags.reduce((sum, f) => sum + (Number(f.amount) || 0), 0);

    if (liveStats && typeof liveStats.total_transactions === 'number' && liveStats.total_transactions > 0) {
      totalAnalyzed = liveStats.total_transactions;
    }

    const normalCount = Math.max(0, totalAnalyzed - totalFlagged);
    const fraudRate = totalAnalyzed > 0 ? (totalFlagged / totalAnalyzed * 100) : 0;
    const cleanShare = totalAnalyzed > 0 ? Math.max(0, 100 - fraudRate) : 0;

    kpiTotalAnalyzed.textContent = liveStats ? totalAnalyzed.toLocaleString() : `${totalFlagged.toLocaleString()} flagged`;
    kpiTotalFlagged.textContent = totalFlagged.toLocaleString();
    kpiNormalCount.textContent = liveStats ? normalCount.toLocaleString() : '—';
    kpiFraudRate.textContent = liveStats ? `${fraudRate.toFixed(2)}% fraud rate` : 'Static JSON view';
    if (kpiNormalMeta) {
      kpiNormalMeta.textContent = liveStats ? `${cleanShare.toFixed(2)}% clean traffic` : 'Start server.py for full batch total';
    }
    kpiFlaggedVolume.textContent = `₹${Math.round(totalVolume).toLocaleString('en-IN')}`;

    // Rule counts
    const ruleCounts = { VELOCITY: 0, CARD_TEST: 0, HIGH_AMOUNT: 0 };
    allFlags.forEach(f => {
      (f.rules_hit || []).forEach(r => {
        if (ruleCounts[r] !== undefined) ruleCounts[r]++;
      });
    });

    countAll.textContent = totalFlagged;
    countVelocity.textContent = ruleCounts.VELOCITY;
    countCardTest.textContent = ruleCounts.CARD_TEST;
    countHighAmount.textContent = ruleCounts.HIGH_AMOUNT;
  }

  async function updateKPIs() {
    let fetchedStats = null;
    try {
      const statsRes = await fetch('/api/stats', { cache: 'no-store' });
      if (statsRes.ok) {
        fetchedStats = await statsRes.json();
      }
    } catch (e) {
      // Offline or static file mode
    }
    renderKPIDisplay(fetchedStats);
  }

  // ==========================================
  // Table Filtering, Sorting & Safe Rendering
  // ==========================================
  function applyFiltersAndSort() {
    filteredFlags = allFlags.filter(item => {
      // Rule Filter
      if (currentFilter !== 'ALL') {
        if (!item.rules_hit || !item.rules_hit.includes(currentFilter)) {
          return false;
        }
      }
      // Query Search
      if (currentSearch) {
        const query = currentSearch.toLowerCase();
        const matchesTxn = (item.txn_id || '').toLowerCase().includes(query);
        const matchesCard = (item.card_id || '').toLowerCase().includes(query);
        const matchesCat = (item.merchant_category || '').toLowerCase().includes(query);
        if (!matchesTxn && !matchesCard && !matchesCat) return false;
      }
      return true;
    });

    // Sort
    filteredFlags.sort((a, b) => {
      let valA = a[currentSort.column];
      let valB = b[currentSort.column];

      if (currentSort.column === 'amount') {
        valA = Number(valA) || 0;
        valB = Number(valB) || 0;
      } else {
        valA = String(valA || '').toLowerCase();
        valB = String(valB || '').toLowerCase();
      }

      if (valA < valB) return currentSort.ascending ? -1 : 1;
      if (valA > valB) return currentSort.ascending ? 1 : -1;
      return 0;
    });

    currentPage = 1;
    renderTable();
  }

  function renderTable() {
    flaggedTableBody.replaceChildren();

    if (allFlags.length === 0) {
      tableStatusBanner.classList.remove('d-none');
      tableStatusText.textContent = 'No transactions flagged';
      paginationStatus.textContent = '0 flags';
      return;
    }

    if (filteredFlags.length === 0) {
      tableStatusBanner.classList.remove('d-none');
      tableStatusText.textContent = 'No transactions match current filters';
      paginationStatus.textContent = '0 matching flags';
      return;
    }

    tableStatusBanner.classList.add('d-none');

    const totalItems = filteredFlags.length;
    const perPage = pageSize === 'all' ? totalItems : parseInt(pageSize, 10);
    const totalPages = Math.ceil(totalItems / perPage);
    if (currentPage > totalPages) currentPage = totalPages;
    if (currentPage < 1) currentPage = 1;

    const startIdx = (currentPage - 1) * perPage;
    const endIdx = Math.min(startIdx + perPage, totalItems);
    const pageItems = filteredFlags.slice(startIdx, endIdx);

    const fragment = document.createDocumentFragment();

    pageItems.forEach(item => {
      const tr = document.createElement('tr');

      // Txn ID
      const tdTxn = document.createElement('td');
      tdTxn.className = 'mono-cell fw-bold text-dark';
      tdTxn.textContent = item.txn_id || '--';
      tr.appendChild(tdTxn);

      // Card ID
      const tdCard = document.createElement('td');
      tdCard.className = 'mono-cell text-secondary';
      tdCard.textContent = item.card_id || '--';
      tr.appendChild(tdCard);

      // Timestamp
      const tdTime = document.createElement('td');
      tdTime.className = 'mono-cell text-muted';
      const rawTs = item.timestamp || '';
      tdTime.textContent = rawTs.replace('T', ' ');
      tr.appendChild(tdTime);

      // Amount (right aligned)
      const tdAmt = document.createElement('td');
      tdAmt.className = 'mono-cell text-end fw-semibold text-dark';
      const amtNum = Number(item.amount) || 0;
      tdAmt.textContent = `₹${amtNum.toLocaleString('en-IN')}`;
      tr.appendChild(tdAmt);

      // Category
      const tdCat = document.createElement('td');
      tdCat.className = 'text-secondary';
      const cat = item.merchant_category || 'other';
      tdCat.textContent = cat.charAt(0).toUpperCase() + cat.slice(1);
      tr.appendChild(tdCat);

      // Rules Hit
      const tdRules = document.createElement('td');
      (item.rules_hit || []).forEach(rule => {
        const span = document.createElement('span');
        span.className = 'pill-badge';
        if (rule === 'HIGH_AMOUNT') span.classList.add('pill-high-amount');
        else if (rule === 'CARD_TEST') span.classList.add('pill-card-test');
        else span.classList.add('pill-velocity');
        span.textContent = rule;
        tdRules.appendChild(span);
      });
      tr.appendChild(tdRules);

      // Explanation
      const tdReason = document.createElement('td');
      tdReason.className = 'text-secondary';
      tdReason.textContent = item.reason || '--';
      tr.appendChild(tdReason);

      fragment.appendChild(tr);
    });

    flaggedTableBody.appendChild(fragment);

    paginationStatus.textContent = `Showing ${startIdx + 1} to ${endIdx} of ${totalItems} flags`;
    btnPrevPage.disabled = currentPage <= 1;
    btnNextPage.disabled = currentPage >= totalPages;
  }

  function updateFilterButtons() {
    const btns = document.querySelectorAll('#ruleFilterButtonGroup button');
    btns.forEach(b => {
      if (b.dataset.filter === currentFilter) {
        b.classList.add('active');
      } else {
        b.classList.remove('active');
      }
    });
  }

  // ==========================================
  // CSV Export Functionality
  // ==========================================
  function exportFilteredCSV() {
    if (filteredFlags.length === 0) {
      showToast('No flagged records to export', 'error');
      return;
    }

    const headers = ['txn_id', 'card_id', 'timestamp', 'amount', 'merchant_category', 'rules_hit', 'reason'];
    const escapeCsv = (str) => {
      const s = String(str === null || str === undefined ? '' : str);
      if (s.includes(',') || s.includes('"') || s.includes('\n')) {
        return `"${s.replace(/"/g, '""')}"`;
      }
      return s;
    };

    const rows = [headers.join(',')];
    filteredFlags.forEach(f => {
      const row = [
        escapeCsv(f.txn_id),
        escapeCsv(f.card_id),
        escapeCsv(f.timestamp),
        escapeCsv(f.amount),
        escapeCsv(f.merchant_category),
        escapeCsv((f.rules_hit || []).join(';')),
        escapeCsv(f.reason)
      ];
      rows.push(row.join(','));
    });

    const csvContent = 'data:text/csv;charset=utf-8,\uFEFF' + encodeURIComponent(rows.join('\n'));
    const link = document.createElement('a');
    link.setAttribute('href', csvContent);
    link.setAttribute('download', `fraud_flags_${currentFilter.toLowerCase()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);

    showToast(`Exported ${filteredFlags.length} records to CSV`);
  }

  // ==========================================
  // Dual-Mode Theme Management (Light + Dark)
  // ==========================================
  function getActiveTheme() {
    const explicit = document.documentElement.dataset.theme;
    if (explicit === 'dark' || explicit === 'light') {
      return explicit;
    }
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
    return 'light';
  }

  function updateThemeToggleButtons(theme) {
    const isDark = theme === 'dark';
    const nextLabel = isDark ? 'Switch to light mode' : 'Switch to dark mode';
    [btnThemeToggle, btnLoginThemeToggle].forEach(btn => {
      if (!btn) return;
      btn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
      btn.setAttribute('aria-label', nextLabel);
    });
  }

  function applyTheme(theme, persist = true) {
    const normalized = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.dataset.theme = normalized;
    if (persist) {
      safeStorageSet(STORAGE_KEY_THEME, normalized);
    }
    updateThemeToggleButtons(normalized);
    if (allFlags.length > 0 || liveStats) {
      renderMonochromeCharts();
    }
  }

  function toggleTheme() {
    const next = getActiveTheme() === 'dark' ? 'light' : 'dark';
    applyTheme(next, true);
  }

  function initTheme() {
    const saved = safeStorageGet(STORAGE_KEY_THEME);
    if (saved === 'dark' || saved === 'light') {
      applyTheme(saved, false);
    } else {
      const osTheme = getActiveTheme();
      document.documentElement.dataset.theme = osTheme;
      updateThemeToggleButtons(osTheme);
    }
  }

  function getThemeChartPalette() {
    const styles = getComputedStyle(document.documentElement);
    const readVar = (name, fallback) => (styles.getPropertyValue(name) || '').trim() || fallback;
    return {
      normal: readVar('--chart-normal', '#0F172A'),
      fraud: readVar('--chart-fraud', '#DC2626'),
      bracket: readVar('--chart-bracket', '#0F766E'),
      grid: readVar('--chart-grid', '#E2E8F0'),
      tick: readVar('--chart-tick', '#5B6B82'),
      textPrimary: readVar('--text-primary', '#0F172A'),
      textSecondary: readVar('--text-secondary', '#475569'),
      fraudTick: readVar('--rule-high-text', '#B91C1C'),
      tooltipBg: readVar('--chart-tooltip-bg', '#0B1120'),
      tooltipBorder: readVar('--chart-tooltip-border', '#23304A'),
      textInverse: readVar('--text-inverse', '#F8FAFC')
    };
  }

  // ==========================================
  // Real Telemetry Charts (Chart.js)
  // ==========================================
  function renderMonochromeCharts() {
    renderHourlyVolumeChart();
    renderBracketRateChart();
  }

  function renderHourlyVolumeChart() {
    const canvas = document.getElementById('chartHourlyCanvas');
    if (!canvas || typeof Chart === 'undefined') return;

    if (hourlyChartInstance) {
      hourlyChartInstance.destroy();
    }

    const palette = getThemeChartPalette();
    const hours = Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, '0')}:00`);
    const hasServerHourly =
      liveStats &&
      Array.isArray(liveStats.hourly_normal) &&
      Array.isArray(liveStats.hourly_fraud) &&
      liveStats.hourly_normal.length === 24 &&
      liveStats.hourly_fraud.length === 24;

    const fraudHourly = hasServerHourly ? liveStats.hourly_fraud : new Array(24).fill(0);
    if (!hasServerHourly) {
      allFlags.forEach(f => {
        if (f.timestamp) {
          const h = new Date(f.timestamp).getHours();
          if (!isNaN(h) && h >= 0 && h < 24) {
            fraudHourly[h]++;
          }
        }
      });
    }

    if (hourlyChartCaption) {
      hourlyChartCaption.textContent = hasServerHourly
        ? 'Normal vs. Flagged traffic'
        : 'Flagged incidents by hour (static mode)';
    }

    const datasets = [];
    if (hasServerHourly) {
      datasets.push({
        label: 'Normal Volume',
        data: liveStats.hourly_normal,
        backgroundColor: palette.normal,
        borderRadius: 3,
        yAxisID: 'y'
      });
    }
    datasets.push({
      label: 'Flagged Incidents',
      data: fraudHourly,
      backgroundColor: palette.fraud,
      borderRadius: 3,
      yAxisID: hasServerHourly ? 'y1' : 'y'
    });

    const scales = {
      x: {
        grid: { display: false },
        ticks: { font: { size: 10, family: 'Source Code Pro' }, color: palette.tick, maxRotation: 45 }
      },
      y: {
        type: 'linear',
        position: 'left',
        beginAtZero: true,
        grid: { color: palette.grid },
        ticks: { font: { size: 10, family: 'Source Code Pro' }, color: palette.textPrimary }
      }
    };

    if (hasServerHourly) {
      scales.y1 = {
        type: 'linear',
        position: 'right',
        beginAtZero: true,
        grid: { display: false },
        ticks: { font: { size: 10, family: 'Source Code Pro' }, color: palette.fraudTick }
      };
    }

    const ctx = canvas.getContext('2d');
    hourlyChartInstance = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: hours,
        datasets: datasets
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: 'top',
            align: 'end',
            labels: {
              boxWidth: 10,
              boxHeight: 10,
              usePointStyle: true,
              pointStyle: 'rectRounded',
              font: { size: 11, family: 'Public Sans', weight: '500' },
              color: palette.textPrimary
            }
          },
          tooltip: {
            backgroundColor: palette.tooltipBg,
            borderColor: palette.tooltipBorder,
            borderWidth: 1,
            titleColor: palette.textInverse,
            bodyColor: palette.textInverse,
            titleFont: { family: 'Public Sans', size: 11, weight: '600' },
            bodyFont: { family: 'Source Code Pro', size: 11 },
            padding: 10,
            cornerRadius: 6
          }
        },
        scales: scales
      }
    });
  }

  function renderBracketRateChart() {
    const canvas = document.getElementById('chartBracketCanvas');
    if (!canvas || typeof Chart === 'undefined') return;

    if (bracketChartInstance) {
      bracketChartInstance.destroy();
    }

    const palette = getThemeChartPalette();
    const hasServerBrackets =
      liveStats &&
      Array.isArray(liveStats.amount_brackets) &&
      liveStats.amount_brackets.length > 0;

    let labels = [];
    let values = [];
    let datasetLabel = 'Fraud Rate (%)';
    let isRateMode = false;

    if (hasServerBrackets) {
      isRateMode = true;
      labels = liveStats.amount_brackets.map(b => b.label);
      values = liveStats.amount_brackets.map(b => b.fraud_rate_pct);
      if (bracketChartCaption) {
        bracketChartCaption.textContent = '% Incidents by amount tier';
      }
    } else {
      const bracketDefs = [
        { label: '₹0–100', min: 0, max: 100 },
        { label: '₹100–500', min: 100, max: 500 },
        { label: '₹500–2k', min: 500, max: 2000 },
        { label: '₹2k–10k', min: 2000, max: 10000 },
        { label: '₹10k–50k', min: 10000, max: 50000 },
        { label: '>₹50k', min: 50000, max: Infinity }
      ];
      const counts = new Array(bracketDefs.length).fill(0);
      allFlags.forEach(f => {
        const amt = Number(f.amount) || 0;
        const idx = bracketDefs.findIndex(b => amt >= b.min && amt < b.max);
        if (idx !== -1) counts[idx]++;
      });
      labels = bracketDefs.map(b => b.label);
      values = counts;
      datasetLabel = 'Flagged Count';
      if (bracketChartCaption) {
        bracketChartCaption.textContent = 'Flagged count by tier (static mode)';
      }
    }

    const ctx = canvas.getContext('2d');
    bracketChartInstance = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: labels,
        datasets: [{
          label: datasetLabel,
          data: values,
          backgroundColor: palette.bracket,
          borderRadius: 3
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: palette.tooltipBg,
            borderColor: palette.tooltipBorder,
            borderWidth: 1,
            titleColor: palette.textInverse,
            bodyColor: palette.textInverse,
            titleFont: { family: 'Public Sans', size: 11, weight: '600' },
            bodyFont: { family: 'Source Code Pro', size: 11 },
            padding: 10,
            cornerRadius: 6,
            callbacks: {
              label: (context) => {
                if (isRateMode && liveStats && liveStats.amount_brackets[context.dataIndex]) {
                  const b = liveStats.amount_brackets[context.dataIndex];
                  return `Fraud Rate: ${b.fraud_rate_pct.toFixed(1)}% (${b.flagged}/${b.total.toLocaleString()})`;
                }
                return `Flagged Txns: ${context.parsed.y}`;
              }
            }
          }
        },
        scales: {
          x: {
            grid: { display: false },
            ticks: { font: { size: 10, family: 'Public Sans' }, color: palette.textSecondary }
          },
          y: {
            beginAtZero: true,
            grid: { color: palette.grid },
            ticks: {
              font: { size: 10, family: 'Source Code Pro' },
              color: palette.tick,
              callback: (val) => isRateMode ? `${val}%` : `${val}`
            }
          }
        }
      }
    });
  }

  // ==========================================
  // Rule Settings Management
  // ==========================================
  async function loadRulesConfig() {
    try {
      const res = await fetch('config/rules.json', { cache: 'no-store' });
      if (!res.ok) return;
      rulesConfig = await res.json();
      populateRulesForm(rulesConfig);
    } catch (e) {
      console.warn('Error loading config/rules.json:', e);
    }
  }

  function populateRulesForm(rules) {
    if (!Array.isArray(rules)) return;
    rules.forEach(r => {
      if (r.rule_id === 'VELOCITY') {
        ruleVelEnabled.checked = !!r.enabled;
        ruleVelWindow.value = r.window_minutes || 10;
        ruleVelMax.value = r.max_count || 5;
      } else if (r.rule_id === 'CARD_TEST') {
        ruleCardTestEnabled.checked = !!r.enabled;
        ruleCardTestWindow.value = r.window_minutes || 5;
        ruleCardTestMax.value = r.max_count || 3;
      } else if (r.rule_id === 'HIGH_AMOUNT') {
        ruleHighAmtEnabled.checked = !!r.enabled;
        ruleHighAmtLimit.value = r.limit || 50000;
      }
    });
  }

  function validateRulesForm() {
    ruleValidationAlert.classList.add('d-none');
    ruleValidationAlert.textContent = '';

    const velWin = parseInt(ruleVelWindow.value, 10);
    const velMax = parseInt(ruleVelMax.value, 10);
    if (isNaN(velWin) || velWin < 1 || velWin > 1440) {
      ruleValidationAlert.textContent = 'Invalid rule VELOCITY: window_minutes must be 1–1440';
      ruleValidationAlert.classList.remove('d-none');
      return null;
    }
    if (isNaN(velMax) || velMax <= 0) {
      ruleValidationAlert.textContent = 'Invalid rule VELOCITY: max_count must be > 0';
      ruleValidationAlert.classList.remove('d-none');
      return null;
    }

    const ctWin = parseInt(ruleCardTestWindow.value, 10);
    const ctMax = parseInt(ruleCardTestMax.value, 10);
    if (isNaN(ctWin) || ctWin < 1 || ctWin > 1440) {
      ruleValidationAlert.textContent = 'Invalid rule CARD_TEST: window_minutes must be 1–1440';
      ruleValidationAlert.classList.remove('d-none');
      return null;
    }
    if (isNaN(ctMax) || ctMax <= 0) {
      ruleValidationAlert.textContent = 'Invalid rule CARD_TEST: max_count must be > 0';
      ruleValidationAlert.classList.remove('d-none');
      return null;
    }

    const haLimit = parseFloat(ruleHighAmtLimit.value);
    if (isNaN(haLimit) || haLimit <= 0) {
      ruleValidationAlert.textContent = 'Invalid rule HIGH_AMOUNT: limit must be > 0';
      ruleValidationAlert.classList.remove('d-none');
      return null;
    }

    return [
      {
        rule_id: 'VELOCITY',
        enabled: ruleVelEnabled.checked,
        window_minutes: velWin,
        max_count: velMax
      },
      {
        rule_id: 'CARD_TEST',
        enabled: ruleCardTestEnabled.checked,
        window_minutes: ctWin,
        max_count: ctMax
      },
      {
        rule_id: 'HIGH_AMOUNT',
        enabled: ruleHighAmtEnabled.checked,
        limit: haLimit
      }
    ];
  }

  async function handleSaveRules() {
    if (!currentUser || currentUser.role !== 'RISK_ADMIN') {
      showToast('Unauthorized: Only Risk Admins can update rule thresholds', 'error');
      return;
    }

    const updated = validateRulesForm();
    if (!updated) return;

    rulesConfig = updated;

    // Send authenticated request with X-User-Email header to server
    try {
      const res = await fetch('/api/rules', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Email': currentUser.email
        },
        body: JSON.stringify(updated)
      });
      if (res.ok) {
        const resData = await res.json().catch(() => ({}));
        if (Array.isArray(resData.flags)) {
          allFlags = resData.flags;
          renderKPIDisplay(resData.stats || liveStats);
          applyFiltersAndSort();
          renderMonochromeCharts();
          showToast(resData.message || 'Rule thresholds applied to live telemetry');
        } else {
          showToast('Rule thresholds updated and pipeline re-run completed');
          setTimeout(loadPipelineData, 400);
        }
        if (rulesModal) rulesModal.hide();
        return;
      } else {
        const errData = await res.json().catch(() => ({}));
        showToast(errData.message || 'Server rejected rule update', 'error');
        return;
      }
    } catch (e) {
      console.warn('Backend unavailable, offering download:', e);
    }

    downloadRulesJSON(updated);
    showToast('Updated rules.json downloaded');
    if (rulesModal) rulesModal.hide();
  }

  function downloadRulesJSON(data) {
    const jsonStr = JSON.stringify(data || rulesConfig, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'rules.json';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  // ==========================================
  // Event Bindings & Setup
  // ==========================================
  function setupEvents() {
    // Theme toggles (header & login portal)
    if (btnThemeToggle) {
      btnThemeToggle.addEventListener('click', toggleTheme);
    }
    if (btnLoginThemeToggle) {
      btnLoginThemeToggle.addEventListener('click', toggleTheme);
    }

    // Role-separated authentication bindings
    if (btnGoogleAdminSignIn) {
      btnGoogleAdminSignIn.addEventListener('click', handleGoogleAdminSignIn);
    }
    if (btnContinueAnalyst) {
      btnContinueAnalyst.addEventListener('click', handleContinueAsAnalyst);
    }
    if (btnGoogleAnalystSignIn) {
      btnGoogleAnalystSignIn.addEventListener('click', handleGoogleAnalystSignIn);
    }

    // Sign out
    btnSignOut.addEventListener('click', handleSignOut);

    // Rules modal
    if (rulesModalEl && window.bootstrap) {
      rulesModal = new bootstrap.Modal(rulesModalEl);
    }
    btnOpenRulesModal.addEventListener('click', () => {
      loadRulesConfig();
      if (rulesModal) rulesModal.show();
    });
    document.querySelectorAll('.nav-tab-btn[data-section="settings"]').forEach(link => {
      link.addEventListener('click', (e) => {
        e.preventDefault();
        loadRulesConfig();
        if (rulesModal) rulesModal.show();
      });
    });

    btnSaveRules.addEventListener('click', handleSaveRules);
    btnDownloadRules.addEventListener('click', () => {
      const validated = validateRulesForm();
      downloadRulesJSON(validated || rulesConfig);
    });

    // Refresh data button
    btnRefreshData.addEventListener('click', () => {
      loadPipelineData();
      showToast('Reloaded stream data');
    });

    // Rule filter buttons
    document.getElementById('ruleFilterButtonGroup').addEventListener('click', (e) => {
      const btn = e.target.closest('button');
      if (!btn) return;
      const filter = btn.dataset.filter;
      if (filter) {
        currentFilter = filter;
        safeStorageSet(STORAGE_KEY_FILTER, filter);
        updateFilterButtons();
        applyFiltersAndSort();
      }
    });

    // Search query with debounce
    let searchTimeout = null;
    searchInput.addEventListener('input', (e) => {
      clearTimeout(searchTimeout);
      searchTimeout = setTimeout(() => {
        currentSearch = e.target.value.trim();
        applyFiltersAndSort();
      }, 150);
    });

    // CSV Export
    btnExportCSV.addEventListener('click', exportFilteredCSV);

    // Table sorting (click & keyboard Enter/Space)
    const sortHeaders = document.querySelectorAll('#flaggedTable th[data-sort]');
    function updateSortHeaders() {
      sortHeaders.forEach(h => {
        const col = h.dataset.sort;
        const isCurrent = currentSort.column === col;
        h.classList.toggle('sort-active', isCurrent);
        h.setAttribute('aria-sort', isCurrent ? (currentSort.ascending ? 'ascending' : 'descending') : 'none');
      });
    }
    sortHeaders.forEach(th => {
      const triggerSort = () => {
        const col = th.dataset.sort;
        if (currentSort.column === col) {
          currentSort.ascending = !currentSort.ascending;
        } else {
          currentSort.column = col;
          currentSort.ascending = true;
        }
        updateSortHeaders();
        applyFiltersAndSort();
      };
      th.addEventListener('click', triggerSort);
      th.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          triggerSort();
        }
      });
    });

    // Pagination controls
    pageSizeSelect.addEventListener('change', (e) => {
      pageSize = e.target.value;
      currentPage = 1;
      renderTable();
    });

    btnPrevPage.addEventListener('click', () => {
      if (currentPage > 1) {
        currentPage--;
        renderTable();
      }
    });

    btnNextPage.addEventListener('click', () => {
      currentPage++;
      renderTable();
    });

    // Toggle Interactive Charts vs Matplotlib Artifacts
    const btnViewInteractive = document.getElementById('btnViewInteractive');
    const btnToggleMatplotlib = document.getElementById('btnToggleMatplotlib');
    const interactiveRow = document.getElementById('interactiveChartsRow');
    const matplotRow = document.getElementById('matplotlibArtifactsRow');

    function setTelemetryMode(showMatplot) {
      if (showMatplot) {
        interactiveRow.classList.add('d-none');
        matplotRow.classList.remove('d-none');
        btnToggleMatplotlib.classList.add('active');
        btnToggleMatplotlib.setAttribute('aria-pressed', 'true');
        if (btnViewInteractive) {
          btnViewInteractive.classList.remove('active');
          btnViewInteractive.setAttribute('aria-pressed', 'false');
        }
      } else {
        matplotRow.classList.add('d-none');
        interactiveRow.classList.remove('d-none');
        btnToggleMatplotlib.classList.remove('active');
        btnToggleMatplotlib.setAttribute('aria-pressed', 'false');
        if (btnViewInteractive) {
          btnViewInteractive.classList.add('active');
          btnViewInteractive.setAttribute('aria-pressed', 'true');
        }
      }
    }

    if (btnViewInteractive) {
      btnViewInteractive.addEventListener('click', () => setTelemetryMode(false));
    }
    btnToggleMatplotlib.addEventListener('click', () => {
      const isMatplotHidden = matplotRow.classList.contains('d-none');
      setTelemetryMode(isMatplotHidden);
    });

    // Navigation tabs smooth scroll
    document.querySelectorAll('.nav-tab-btn[data-section]').forEach(link => {
      link.addEventListener('click', (e) => {
        const sec = link.dataset.section;
        if (sec === 'settings') return; // Handled by modal
        e.preventDefault();
        document.querySelectorAll('.nav-tab-btn').forEach(l => {
          l.classList.toggle('active', l.dataset.section === sec);
        });

        if (sec === 'overview') {
          document.getElementById('overviewSection').scrollIntoView({ behavior: 'smooth' });
        } else if (sec === 'alerts') {
          document.getElementById('alertsSection').scrollIntoView({ behavior: 'smooth' });
        } else if (sec === 'analytics') {
          document.getElementById('analyticsSection').scrollIntoView({ behavior: 'smooth' });
        }
      });
    });
  }

  // Lifecycle Initialization
  document.addEventListener('DOMContentLoaded', () => {
    initTheme();
    setupEvents();
    initAuthSession();
    loadPipelineData();
    loadRulesConfig();
  });

})();
