// OWS Hub — cliente de escritorio (frontend mínimo)
// Secciones: Inicio · Lanzamientos · Actualizaciones · OWS Hub Apps · Surface

'use strict';

// ── API base (con failover ows-api-failover.js) ──────────────────────────────
const OWS_DEFAULT_API = 'https://owsdatabase.onrender.com';

function resolveOwsApiBase() {
  try {
    const params = new URLSearchParams(window.location.search || '');
    const override = (params.get('api') || localStorage.getItem('ows_api_base') || '').trim();
    if (override && /^https?:\/\//i.test(override)) return override.replace(/\/+$/, '');
  } catch (_) {}
  return OWS_DEFAULT_API;
}

var API_BASE = resolveOwsApiBase();
// Proyectos de lanzamientos (los lee también library.js como releasesCache)
var releasesCache = [];

// Claves compatibles con Surface / Ocean Pay y el resto del ecosistema
const TOKEN_KEY = 'ocean_pay_token';
const USER_KEY = 'ocean_pay_user';
const OWS_SETUP_DONE_KEY = 'ows_setup_done_v1';
const OWS_SETTINGS_KEY = 'ows_settings_v1';
const OWS_ADMIN_USERNAME = 'oceanandwild';

let currentUser = null;
let owsSetupReturn = 'auth';
let owsDetectedLibraryDir = '';

// Estado de datos
let releasesState = { loaded: false, loading: false, error: '', projects: [] };
let updatesState = {
  loaded: false,
  loading: false,
  error: '',
  checkedAt: '',
  platform: 'windows',
  hub: null,
  projects: [],
  counts: { total: 0, installed: 0, with_build: 0, updates: 0, pending: 0 },
};
let hubUpdateError = '';
let currentView = 'inicio';

// Tareas activas (instalaciones, actualizaciones, desinstalaciones y Hub)
const activeTasks = new Map();

// ── Utilidades generales ─────────────────────────────────────────────────────
function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (!isFinite(n) || n <= 0) return '0 B';
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return Math.round(n / 1024) + ' KB';
  return Math.round(n) + ' B';
}

function formatDate(value) {
  if (!value) return '';
  let dateOnly = null;
  if (typeof value === 'string') {
    const s = value.trim();
    // Las fechas sin hora (DATE de Postgres) llegan como medianoche UTC; se
    // formatean como fecha calendario para que no retrocedan un día en UTC-3.
    const m = s.match(/^(\d{4})-(\d{2})-(\d{2})(?:[T ]00:00:00(?:\.0+)?(?:Z|[+-]00:?00)?)?$/);
    if (m) dateOnly = { y: Number(m[1]), m: Number(m[2]), d: Number(m[3]) };
  }
  const d = dateOnly
    ? new Date(Date.UTC(dateOnly.y, dateOnly.m - 1, dateOnly.d))
    : new Date(value);
  if (!d || isNaN(d.getTime())) return '';
  try {
    return new Intl.DateTimeFormat('es-AR', Object.assign(
      { day: '2-digit', month: 'short', year: 'numeric' },
      dateOnly ? { timeZone: 'UTC' } : null
    )).format(d);
  } catch (_) {
    return d.toLocaleDateString();
  }
}

function cleanNotes(value, maxLen) {
  let s = String(value || '').replace(/\r/g, '');
  s = s
    .replace(/!\[[^\]]*\]\([^)]*\)/g, ' ')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/[*_`~]+/g, '')
    .replace(/^#{1,6}\s*/gm, '');
  s = s
    .split(/\n+/)
    .map((line) => line.trim())
    .map((line) => line.replace(/^[-*•]\s+/, ''))
    .filter((line) => {
      if (!line) return false;
      if (/^OWS Hub\s+v?\d+(?:\.\d+)*\b/i.test(line)) return false;
      if (/^Re\s+releases\b/i.test(line)) return false;
      return true;
    })
    .join(' ')
    .replace(/\s+/g, ' ')
    .trim();
  const limit = Number(maxLen) || 0;
  if (limit > 0 && s.length > limit) s = s.slice(0, limit - 1).trimEnd() + '…';
  return s;
}

function prettySlug(slug) {
  return String(slug || '')
    .split(/[-_]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ') || 'Juego';
}

function initialFor(name) {
  const m = String(name || '').trim().match(/[a-zA-Z0-9\u00c0-\u00ff]/);
  return m ? m[0].toUpperCase() : '?';
}

function isSafeHttpUrl(url) {
  return /^https?:\/\//i.test(String(url || '').trim());
}

// ── Toasts ───────────────────────────────────────────────────────────────────
function showToast(message, kind) {
  const wrap = document.getElementById('toast-wrap');
  if (!wrap) return;
  while (wrap.children.length >= 4) {
    try { wrap.removeChild(wrap.firstElementChild); } catch (_) { break; }
  }
  const el = document.createElement('div');
  el.className = 'toast' + (kind === 'success' ? ' is-success' : kind === 'error' ? ' is-error' : '');
  el.textContent = String(message || '');
  wrap.appendChild(el);
  setTimeout(() => {
    el.classList.add('is-leaving');
    setTimeout(() => { try { el.remove(); } catch (_) {} }, 240);
  }, 3600);
}

// ── Fetch con timeout y reintentos para GET ──────────────────────────────────
async function fetchWithTimeout(url, timeoutMs, init) {
  const controller = new AbortController();
  const timer = setTimeout(() => { try { controller.abort(); } catch (_) {} }, Math.max(1000, Number(timeoutMs) || 20000));
  try {
    return await fetch(url, Object.assign({ signal: controller.signal }, init || {}));
  } catch (err) {
    if (err && (err.name === 'AbortError' || /aborted/i.test(String(err.message || '')))) {
      throw new Error('timeout');
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJsonWithRetry(url, opts) {
  const attempts = Math.max(1, Number(opts && opts.attempts) || 2);
  const timeoutMs = Number(opts && opts.timeoutMs) || 25000;
  let lastErr = null;
  for (let i = 0; i < attempts; i += 1) {
    try {
      const res = await fetchWithTimeout(url, timeoutMs, { cache: 'no-store' });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        const e = new Error((data && data.error) || ('HTTP ' + res.status));
        e.status = res.status;
        throw e;
      }
      if (!data) throw new Error('Respuesta inválida del servidor');
      return data;
    } catch (err) {
      lastErr = err;
      const status = Number(err && err.status);
      const retryable = !status || status >= 500 || status === 429;
      if (!retryable || i === attempts - 1) break;
      await sleep(700 * (i + 1));
    }
  }
  throw lastErr || new Error('No se pudo conectar con el servidor');
}

function friendlyError(err) {
  const msg = String((err && err.message) || err || '').trim();
  if (!msg || /Failed to fetch|NetworkError|Load failed|fetch failed|timeout/i.test(msg)) {
    return 'No se pudo conectar con el servidor. Revisá tu conexión e intentá de nuevo.';
  }
  return msg;
}

// ── Puente Tauri ─────────────────────────────────────────────────────────────
function tauriCore() {
  try {
    const t = window.__TAURI__;
    if (t && t.core && typeof t.core.invoke === 'function') return t.core;
  } catch (_) {}
  return null;
}

function tauriInternalsInvoke() {
  try {
    const n = window.__TAURI_INTERNALS__;
    if (n && typeof n.invoke === 'function') return n.invoke.bind(n);
  } catch (_) {}
  return null;
}

function hasTauriBridge() {
  return !!(tauriCore() || tauriInternalsInvoke());
}

let owsAndroidPlatformHint = false;
try {
  const cap0 = window.Capacitor;
  owsAndroidPlatformHint = !!(cap0 && typeof cap0.getPlatform === 'function' && cap0.getPlatform() === 'android');
} catch (_) {}

function isAndroidApp() {
  try {
    const cap = window.Capacitor;
    if (cap && typeof cap.getPlatform === 'function') {
      const platform = cap.getPlatform();
      if (platform === 'android') { owsAndroidPlatformHint = true; return true; }
      if (platform === 'ios') return false;
    }
  } catch (_) {}
  return owsAndroidPlatformHint;
}

function isDesktopApp() {
  return hasTauriBridge() && !isAndroidApp();
}

function owsEnv() {
  if (isDesktopApp()) return 'desktop';
  if (isAndroidApp()) return 'android';
  return 'browser';
}

function tauriInvokeRaw(cmd, args) {
  const core = tauriCore();
  if (core) return Promise.resolve().then(() => core.invoke(cmd, args || {}));
  const inv = tauriInternalsInvoke();
  if (inv) return Promise.resolve().then(() => inv(cmd, args || {}));
  return Promise.reject(new Error('WebView sin puente de Tauri'));
}

function tauriInvoke(cmd, args, timeoutMs) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('timeout')), Number(timeoutMs) || 6000);
    tauriInvokeRaw(cmd, args)
      .then((v) => { clearTimeout(timer); resolve(v); })
      .catch((e) => { clearTimeout(timer); reject(e); });
  });
}

function openExternal(url) {
  const u = String(url || '').trim();
  if (!isSafeHttpUrl(u)) return;
  if (isDesktopApp()) {
    tauriInvokeRaw('plugin:opener|open_url', { url: u }).catch(() => {
      try { window.open(u, '_blank', 'noopener'); } catch (_) {}
    });
    return;
  }
  try { window.open(u, '_blank', 'noopener'); } catch (_) {}
}

// ── Android (Capacitor): bundle nativo y canal de APKs ──────────────────────
const OWS_NATIVE_BUNDLE_URL = './vendor/cap-native.js';
const OWS_ANDROID_CHANNEL = 'owshub';
const OWS_ANDROID_INSTALLED_KEY = 'ows_android_installed_v1';
let owsNativePromise = null;
const androidReleaseCache = {};

function loadOwsNative() {
  if (window.OWSNative) return Promise.resolve(window.OWSNative);
  if (owsNativePromise) return owsNativePromise;
  owsNativePromise = new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = OWS_NATIVE_BUNDLE_URL;
    s.async = true;
    s.onload = () => resolve(window.OWSNative || null);
    s.onerror = () => { owsNativePromise = null; reject(new Error('Módulo nativo no disponible')); };
    document.head.appendChild(s);
  });
  return owsNativePromise;
}

function isUsableOwsNative(native) {
  if (!native || native.isNative === false) return false;
  if (native.platform && native.platform !== 'android') return false;
  return !!(native.FileTransfer && native.Filesystem && native.FileOpener && native.Directory);
}

function bootAndroidNative() {
  loadOwsNative().then((native) => {
    if (!isUsableOwsNative(native)) return;
    try {
      if (native.StatusBar) {
        native.StatusBar.setBackgroundColor({ color: '#050a12' });
        native.StatusBar.setStyle({ style: 'LIGHT' });
      }
    } catch (_) {}
    try { if (native.SplashScreen) native.SplashScreen.hide(); } catch (_) {}
  }).catch(() => {});
}

// ── Compatibilidad Android para hub-apps.js ─────────────────────────────────
function getAndroidInstalledMap() {
  try {
    const raw = localStorage.getItem(OWS_ANDROID_INSTALLED_KEY);
    const obj = raw ? JSON.parse(raw) : {};
    if (obj && typeof obj === 'object') {
      const out = {};
      Object.keys(obj).forEach((k) => {
        const v = String(obj[k] || '').trim();
        if (k && v) out[String(k)] = v;
      });
      return out;
    }
  } catch (_) {}
  return {};
}

function saveAndroidInstalled(slug, version) {
  const s = String(slug || '').trim();
  const v = String(version || '').trim();
  if (!s || !v || s === OWS_ANDROID_CHANNEL) return;
  try {
    const map = getAndroidInstalledMap();
    map[s] = v;
    localStorage.setItem(OWS_ANDROID_INSTALLED_KEY, JSON.stringify(map));
  } catch (_) {}
}

async function fetchAndroidApkRelease(slug) {
  const s = String(slug || '').trim();
  if (!s) throw new Error('Sin APK disponible');
  if (androidReleaseCache[s]) return androidReleaseCache[s];
  const fo = window.OWS_API_FAILOVER;
  const pref = (u) => ((fo && typeof fo.preferredUrl === 'function') ? fo.preferredUrl(u) : u);
  const url = pref(API_BASE + '/ows-store/android/releases/' + encodeURIComponent(s) + '/latest');
  const data = await fetchJsonWithRetry(url, { timeoutMs: 20000, attempts: 2 });
  const rel = (data && data.release) || (data && data.id ? data : null);
  if (!rel || !isSafeHttpUrl(rel.apk_url)) throw new Error('Sin APK disponible');
  androidReleaseCache[s] = rel;
  return rel;
}

function nativeFilePath(uri) {
  let p = String(uri || '').replace(/^file:\/\//, '');
  try { p = decodeURIComponent(p); } catch (_) {}
  return p;
}

function openApkInBrowser(url) {
  const u = String(url || '').trim();
  if (!isSafeHttpUrl(u)) return;
  if (window.androidBridge) {
    try { window.location.href = u; return; } catch (_) {}
  }
  openExternal(u);
}

function describeNativeError(err) {
  if (err == null) return 'error desconocido';
  if (typeof err === 'string') return err;
  const parts = [];
  const msg = err.message || err.errorMessage || err.error;
  if (msg) parts.push(String(msg));
  if (err.code) parts.push('código ' + err.code);
  const d = err.data && typeof err.data === 'object' ? err.data : {};
  if (d.httpStatus) parts.push('HTTP ' + d.httpStatus);
  if (!parts.length) {
    try { parts.push(JSON.stringify(err)); } catch (_) { parts.push(String(err)); }
  }
  return parts.join(' · ');
}

async function startAndroidApkInstall(slug, name, rel, opts) {
  const s = String(slug || '').trim();
  const displayName = name || prettySlug(s);
  const cached = androidReleaseCache[s];
  const release = rel && isSafeHttpUrl(rel.apk_url)
    ? rel
    : (cached && isSafeHttpUrl(cached.apk_url) ? cached : await fetchAndroidApkRelease(s));
  const url = String(release.apk_url || '').trim();
  if (!isSafeHttpUrl(url)) throw new Error('Sin APK disponible');
  androidReleaseCache[s] = release;

  const native = await loadOwsNative().catch(() => null);
  if (!isUsableOwsNative(native)) {
    openApkInBrowser(url);
    showToast('Descargando el APK de ' + displayName + '…');
    return release;
  }

  const taskId = (opts && opts.taskId) || ('op:' + s);
  if (activeTasks.get(taskId)) return release;
  const kind = (opts && opts.kind) || 'install';
  const task = makeTask(taskId, {
    kind: kind,
    slug: s,
    name: displayName,
    statusText: 'Preparando descarga del APK…',
    indeterminate: true,
    cancellable: false,
  });
  addTask(task);

  let handle = null;
  try {
    task.statusText = 'Descargando APK…';
    scheduleTaskRender();
    handle = await native.FileTransfer.addListener('progress', (p) => {
      if (!p || p.type !== 'download') return;
      const bytes = Number(p.bytes || 0);
      const expected = Number(release.size_bytes || release.sizeBytes || 0) || 0;
      const total = Number(p.contentLength || expected || 0);
      task.indeterminate = !(total > 0);
      task.pct = total > 0 ? Math.min(100, (bytes / total) * 100) : 0;
      task.statusText = total > 0
        ? ('Descargando APK · ' + formatBytes(bytes) + ' / ' + formatBytes(total))
        : ('Descargando APK · ' + formatBytes(bytes));
      scheduleTaskRender();
    });

    const fname = 'ows-' + s + '-' + String(release.version_name || release.version || 'latest').replace(/[^\w.-]+/g, '_') + '.apk';
    const roots = [['Cache', native.Directory.Cache], ['Data', native.Directory.Data]];
    const diag = [];
    let savedPath = '';
    for (let r = 0; r < roots.length && !savedPath; r += 1) {
      const rootName = roots[r][0];
      const rootDir = roots[r][1];
      let fileUri = '';
      try {
        try { await native.Filesystem.mkdir({ path: 'owshub-apk', directory: rootDir, recursive: true }); } catch (_) {}
        const uriRes = await native.Filesystem.getUri({ directory: rootDir, path: 'owshub-apk/' + fname });
        fileUri = String((uriRes && uriRes.uri) || '');
        if (!fileUri) throw new Error('no se pudo resolver la ruta de descarga');
      } catch (pathErr) {
        diag.push('[' + rootName + '] ruta: ' + describeNativeError(pathErr));
        continue;
      }
      const plain = nativeFilePath(fileUri);
      const forms = [fileUri, plain].filter((v, i, a) => v && a.indexOf(v) === i);
      for (let f = 0; f < forms.length && !savedPath; f += 1) {
        try {
          await native.Filesystem.deleteFile({ path: 'owshub-apk/' + fname, directory: rootDir }).catch(() => {});
          task.indeterminate = true;
          task.pct = 0;
          task.statusText = 'Descargando APK…';
          scheduleTaskRender();
          await native.FileTransfer.downloadFile({
            url: url,
            path: forms[f],
            progress: true,
            connectTimeout: 30000,
            readTimeout: 60000,
          });
          const expected = Number(release.size_bytes || release.sizeBytes || 0) || 0;
          if (expected > 0) {
            let actual = -1;
            try {
              const st = await native.Filesystem.stat({ path: 'owshub-apk/' + fname, directory: rootDir });
              actual = Number(st && st.size);
            } catch (_) { actual = -1; }
            if (Number.isFinite(actual) && actual >= 0 && actual !== expected) {
              try { await native.Filesystem.deleteFile({ path: 'owshub-apk/' + fname, directory: rootDir }); } catch (_) {}
              throw new Error('descarga incompleta (' + formatBytes(actual) + ' de ' + formatBytes(expected) + '): reintentá con WiFi estable');
            }
          }
          savedPath = plain;
        } catch (dlErr) {
          diag.push('[' + rootName + ' ' + (forms[f] === fileUri ? 'uri' : 'ruta') + '] descarga: ' + describeNativeError(dlErr));
        }
      }
    }
    if (!savedPath) {
      const detail = diag.join('\n');
      throw new Error(detail || 'no se pudo guardar el APK');
    }

    task.indeterminate = false;
    task.pct = 100;
    task.statusText = 'APK listo · abriendo instalador…';
    scheduleTaskRender();

    let opened = false;
    const openDiag = [];
    const openForms = [savedPath, 'file://' + savedPath];
    for (let o = 0; o < openForms.length && !opened; o += 1) {
      try {
        await native.FileOpener.open({
          filePath: openForms[o],
          contentType: 'application/vnd.android.package-archive',
          openWithDefault: true,
        });
        opened = true;
      } catch (openErr) {
        openDiag.push('abrir: ' + describeNativeError(openErr));
      }
    }
    if (!opened) throw new Error(openDiag.join('\n') || 'Android no permitió abrir el instalador');

    saveAndroidInstalled(s, release.version_name || release.version || '');
    removeTask(task.id);
    showToast('APK de ' + displayName + ' listo · confirmá la instalación 📲', 'success');
    if (s !== OWS_ANDROID_CHANNEL) {
      try {
        renderInstalled();
        renderHighlights();
        renderReleases();
        updateHomeSummary();
        loadUpdates({ background: true, force: true });
      } catch (_) {}
    }
    return release;
  } catch (err) {
    const detail = describeNativeError(err);
    task.error = detail;
    task.indeterminate = false;
    task.pct = 0;
    renderTasks();
    let fallbackOpened = false;
    if (opts && opts.openFallbackOnError !== false) {
      try { openApkInBrowser(url); fallbackOpened = true; } catch (_) {}
    }
    const wrapped = new Error(detail || 'No se pudo instalar el APK');
    wrapped.androidDetail = detail;
    wrapped.fallbackOpened = fallbackOpened;
    throw wrapped;
  } finally {
    try { if (handle && typeof handle.remove === 'function') await handle.remove(); } catch (_) {}
  }
}

// ── Ajustes / setup ──────────────────────────────────────────────────────────
function defaultDownloadDir() {
  return 'C:\\Juegos\\OWS';
}

function getOwsSettings() {
  const defaults = {
    downloadDir: defaultDownloadDir(),
    downloadMode: 'managed',
    libraryVerified: false,
    nick: '',
    notifs: true,
    contentNotifs: true,
    autoLaunch: true,
    showNews: true,
  };
  try {
    const raw = localStorage.getItem(OWS_SETTINGS_KEY);
    if (raw) return Object.assign(defaults, JSON.parse(raw));
  } catch (_) {}
  return defaults;
}

function saveOwsSettings(patch) {
  const next = Object.assign(getOwsSettings(), patch || {});
  try { localStorage.setItem(OWS_SETTINGS_KEY, JSON.stringify(next)); } catch (_) {}
  try { window.OWSSettings = next; } catch (_) {}
  return next;
}

function isSetupDone() {
  try { return localStorage.getItem(OWS_SETUP_DONE_KEY) === '1'; } catch (_) { return false; }
}

function markSetupDone() {
  try { localStorage.setItem(OWS_SETUP_DONE_KEY, '1'); } catch (_) {}
}

function isValidLibraryDir(p) {
  const s = String(p || '').trim();
  if (s.length < 3) return false;
  return /^[a-zA-Z]:[\\/]/.test(s) || s.startsWith('\\\\') || s.startsWith('/');
}

function showAlert(target, message, type) {
  const el = typeof target === 'string' ? document.getElementById(target) : target;
  if (!el) return;
  el.textContent = String(message || '');
  el.className = 'inline-alert ' + (type === 'success' ? 'success' : 'error');
  el.classList.remove('hidden');
}

function hideAlert(target) {
  const el = typeof target === 'string' ? document.getElementById(target) : target;
  if (!el) return;
  el.classList.add('hidden');
  el.textContent = '';
}

function setBtnBusy(btn, busy, busyText, idleText) {
  if (!btn) return;
  if (busy) {
    if (!btn.dataset.origHtml && !idleText) btn.dataset.origHtml = btn.innerHTML;
    btn.disabled = true;
    btn.classList.add('is-busy');
    if (busyText) btn.textContent = busyText;
  } else {
    btn.disabled = false;
    btn.classList.remove('is-busy');
    if (idleText) btn.textContent = idleText;
    else if (btn.dataset.origHtml) {
      btn.innerHTML = btn.dataset.origHtml;
      delete btn.dataset.origHtml;
    }
  }
}

// ── Versión del Hub ──────────────────────────────────────────────────────────
let hubVersionPromise = null;

function resolveHubVersion() {
  if (hubVersionPromise) return hubVersionPromise;
  hubVersionPromise = (async () => {
    let v = '';
    if (isDesktopApp()) {
      try {
        v = String(await tauriInvoke('plugin:app|version', {}, 4000) || '').trim().replace(/^[vV]/, '');
      } catch (_) { v = ''; }
    } else if (isAndroidApp()) {
      try {
        const native = await loadOwsNative();
        if (native && native.App && typeof native.App.getInfo === 'function' && isUsableOwsNative(native)) {
          const info = await native.App.getInfo();
          v = String((info && info.version) || '').trim().replace(/^[vV]/, '');
        }
      } catch (_) { v = ''; }
    }
    if (!/^\d+(\.\d+)*$/.test(v)) {
      const el = document.getElementById('hub-version-label');
      const m = String((el && el.textContent) || '').match(/v?(\d+(?:\.\d+)+)/);
      v = m ? m[1] : '3.7.1';
    }
    const label = document.getElementById('hub-version-label');
    if (label) label.textContent = 'v' + v;
    return v;
  })();
  return hubVersionPromise;
}

function isOwsOwnerUser() {
  if (!currentUser) return false;
  return String(currentUser.username || '').trim().toLowerCase() === OWS_ADMIN_USERNAME;
}

function updateAdminVisibility() {
  const link = document.getElementById('nav-admin-link');
  if (link) link.classList.toggle('hidden', !isOwsOwnerUser());
}

// ── Pantallas: setup, acceso y app ──────────────────────────────────────────
function hideAllScreens() {
  ['setup-screen', 'auth-screen', 'app-screen'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.classList.add('hidden');
  });
}

let setupDetectPromise = null;
function detectLibraryDirOnce() {
  if (!setupDetectPromise) {
    setupDetectPromise = (async () => {
      if (!isDesktopApp()) return '';
      try {
        return String(await tauriInvoke('get_library_dir', {}, 6000) || '').trim();
      } catch (_) {
        return '';
      }
    })();
  }
  return setupDetectPromise;
}

function normDir(p) {
  return String(p || '').trim().replace(/[\/]+$/, '').toLowerCase();
}

function syncSetupResetBtn() {
  const input = document.getElementById('setup-dir-input');
  const reset = document.getElementById('setup-reset');
  if (!input || !reset) return;
  const cur = String(input.value || '').trim();
  const show = owsEnv() === 'desktop' && !!owsDetectedLibraryDir && !!cur && normDir(cur) !== normDir(owsDetectedLibraryDir);
  reset.classList.toggle('hidden', !show);
}

async function renderSetupScreen() {
  hideAlert('setup-alert');
  const input = document.getElementById('setup-dir-input');
  const browse = document.getElementById('setup-browse');
  const reset = document.getElementById('setup-reset');
  const hint = document.getElementById('setup-hint');
  const lead = document.getElementById('setup-lead');
  if (!input) return;
  const env = owsEnv();
  if (env === 'desktop') {
    input.readOnly = false;
    input.disabled = false;
    input.placeholder = 'Detectando biblioteca…';
    if (browse) { browse.hidden = false; browse.classList.remove('hidden'); browse.disabled = false; }
    if (reset) reset.classList.add('hidden');
    if (hint) hint.textContent = 'Detectando tu biblioteca…';
    if (lead) lead.textContent = 'OWS Hub usa una carpeta propia para instalar y mantener tus juegos.';
    const settings = getOwsSettings();
    const savedDir = String(settings.downloadDir || '').trim();
    const detected = await detectLibraryDirOnce();
    if (detected) owsDetectedLibraryDir = detected;
    if (!String(input.value || '').trim()) {
      if (savedDir && isValidLibraryDir(savedDir) && settings.downloadMode === 'custom') input.value = savedDir;
      else if (detected) input.value = detected;
      else if (savedDir && isValidLibraryDir(savedDir)) input.value = savedDir;
      else input.value = defaultDownloadDir();
    }
    input.placeholder = 'Ej: C:\\Juegos\\OWS';
    const cur = String(input.value || '').trim();
    if (owsDetectedLibraryDir && normDir(cur) === normDir(owsDetectedLibraryDir)) {
      if (hint) hint.textContent = 'Biblioteca predeterminada detectada. Podés escribir otra ruta o elegirla con el explorador.';
    } else if (cur) {
      if (hint) hint.textContent = 'Carpeta personalizada: se usará al instalar.';
    } else if (hint) {
      hint.textContent = 'Escribí una ruta absoluta o elegila con el explorador.';
    }
    syncSetupResetBtn();
    return;
  }

  if (browse) { browse.hidden = true; browse.classList.add('hidden'); }
  if (reset) reset.classList.add('hidden');
  input.readOnly = true;
  if (env === 'android') {
    input.value = 'Almacenamiento de la app';
    if (hint) hint.textContent = 'En Android las descargas se gestionan desde el sistema.';
    if (lead) lead.textContent = 'Tu biblioteca se administra automáticamente en el teléfono.';
  } else {
    input.value = 'Carpeta de descargas del navegador';
    if (hint) hint.textContent = 'En el navegador las descargas van a la carpeta de tu navegador. Instalá OWS Hub para gestionar tu biblioteca, actualizaciones delta y juegos con un clic.';
    if (lead) lead.textContent = 'Desde el navegador podés explorar el catálogo; para instalar y jugar usá la app de escritorio.';
  }
}

async function setupBrowse() {
  if (owsEnv() !== 'desktop') return;
  const input = document.getElementById('setup-dir-input');
  const hint = document.getElementById('setup-hint');
  try {
    if (hint) hint.textContent = 'Abriendo el explorador…';
    const picked = await tauriInvoke('plugin:dialog|open', {
      options: { directory: true, multiple: false, title: 'Elige tu biblioteca de juegos OWS' },
    }, 60000);
    const dir = String(picked || '').trim();
    if (!dir) { syncSetupResetBtn(); if (hint) hint.textContent = 'Escribí una ruta absoluta o elegila con el explorador.'; return; }
    if (input) input.value = dir;
    if (hint) hint.textContent = 'Carpeta elegida. Se usará al instalar.';
    syncSetupResetBtn();
  } catch (_) {
    if (hint) hint.textContent = 'No se pudo abrir el explorador; escribí la ruta manualmente.';
    if (input) input.focus();
  }
}

function setupResetDir() {
  const input = document.getElementById('setup-dir-input');
  const hint = document.getElementById('setup-hint');
  if (!input) return;
  input.value = owsDetectedLibraryDir || defaultDownloadDir();
  if (hint) hint.textContent = 'Biblioteca predeterminada. Podés escribir otra ruta o elegirla con el explorador.';
  syncSetupResetBtn();
  input.focus();
}

function handleSetupContinue() {
  hideAlert('setup-alert');
  const env = owsEnv();
  const input = document.getElementById('setup-dir-input');
  if (env === 'desktop') {
    const dir = String((input && input.value) || '').trim();
    if (!dir || !isValidLibraryDir(dir)) {
      showAlert('setup-alert', 'Escribí una carpeta válida (por ejemplo C:\\Juegos\\OWS).', 'error');
      if (input) input.focus();
      return;
    }
    const custom = !owsDetectedLibraryDir || normDir(dir) !== normDir(owsDetectedLibraryDir);
    const nick = currentUser ? String(currentUser.username || '').trim().slice(0, 24) : String(getOwsSettings().nick || '').trim();
    saveOwsSettings({
      downloadDir: dir,
      downloadMode: custom ? 'custom' : 'managed',
      libraryVerified: !custom,
      nick,
    });
  } else if (env === 'android') {
    saveOwsSettings({ downloadMode: 'android', downloadDir: '', libraryVerified: false });
  } else {
    saveOwsSettings({ downloadMode: 'browser', downloadDir: '', libraryVerified: false });
  }
  markSetupDone();
  document.getElementById('setup-screen').classList.add('hidden');
  if (currentUser && localStorage.getItem(TOKEN_KEY)) showApp();
  else showAuth();
}

function showSetup(returnTo) {
  owsSetupReturn = returnTo === 'app' || returnTo === 'dashboard' ? 'app' : 'auth';
  hideAllScreens();
  const screen = document.getElementById('setup-screen');
  if (!screen) {
    markSetupDone();
    if (owsSetupReturn === 'app' && currentUser) showApp(); else showAuth();
    return;
  }
  screen.classList.remove('hidden');
  renderSetupScreen();
}

function switchAuthTab(tab, keepAlert) {
  const isLogin = tab !== 'register';
  const loginForm = document.getElementById('login-form');
  const registerForm = document.getElementById('register-form');
  if (loginForm) loginForm.classList.toggle('hidden', !isLogin);
  if (registerForm) registerForm.classList.toggle('hidden', isLogin);
  const tabLogin = document.getElementById('tab-login');
  const tabRegister = document.getElementById('tab-register');
  if (tabLogin) {
    tabLogin.classList.toggle('is-active', isLogin);
    tabLogin.setAttribute('aria-selected', isLogin ? 'true' : 'false');
  }
  if (tabRegister) {
    tabRegister.classList.toggle('is-active', !isLogin);
    tabRegister.setAttribute('aria-selected', !isLogin ? 'true' : 'false');
  }
  if (!keepAlert) hideAlert('auth-alert');
  if (isLogin) {
    const u = document.getElementById('login-user');
    if (u && !u.value) u.focus();
  } else {
    const u = document.getElementById('reg-user');
    if (u) u.focus();
  }
}

function showAuth() {
  hideAllScreens();
  const screen = document.getElementById('auth-screen');
  if (screen) screen.classList.remove('hidden');
  hideAlert('auth-alert');
  switchAuthTab('login', true);
  const loginBtn = document.getElementById('btn-login');
  if (loginBtn) setBtnBusy(loginBtn, false, null, 'Entrar');
  const regBtn = document.getElementById('btn-register');
  if (regBtn) setBtnBusy(regBtn, false, null, 'Crear cuenta');
}

async function handleLogin(e) {
  if (e && e.preventDefault) e.preventDefault();
  hideAlert('auth-alert');
  const userInput = document.getElementById('login-user');
  const passInput = document.getElementById('login-pass');
  const username = String((userInput && userInput.value) || '').trim();
  const password = String((passInput && passInput.value) || '');
  if (!username || !password) {
    showAlert('auth-alert', 'Ingresá tu usuario y contraseña.', 'error');
    return;
  }
  const btn = document.getElementById('btn-login');
  setBtnBusy(btn, true, 'Conectando…');
  try {
    const res = await fetchWithTimeout(API_BASE + '/ocean-pay/login', 20000, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ('Error del servidor (' + res.status + ')'));
    if (!data.token) throw new Error('No se recibió token de acceso');
    const user = Object.assign({}, data.user || {});
    if (!user.username) user.username = username;
    if (user.id === undefined && data.id !== undefined) user.id = data.id;
    currentUser = user;
    localStorage.setItem(TOKEN_KEY, data.token);
    localStorage.setItem(USER_KEY, JSON.stringify(currentUser));
    saveOwsSettings({ nick: String(currentUser.username || username || '').trim().slice(0, 24) });
    if (passInput) passInput.value = '';
    showToast('¡Bienvenido a OWS Hub, ' + (currentUser.username || username) + '!', 'success');
    showApp();
  } catch (err) {
    showAlert('auth-alert', friendlyError(err), 'error');
  } finally {
    setBtnBusy(btn, false, null, 'Entrar');
  }
}

async function handleRegister(e) {
  if (e && e.preventDefault) e.preventDefault();
  hideAlert('auth-alert');
  const userInput = document.getElementById('reg-user');
  const passInput = document.getElementById('reg-pass');
  const username = String((userInput && userInput.value) || '').trim();
  const password = String((passInput && passInput.value) || '').trim();
  if (!username || !password) {
    showAlert('auth-alert', 'Completá usuario y contraseña.', 'error');
    return;
  }
  if (password.length < 6) {
    showAlert('auth-alert', 'La contraseña debe tener al menos 6 caracteres.', 'error');
    return;
  }
  const btn = document.getElementById('btn-register');
  setBtnBusy(btn, true, 'Creando cuenta…');
  try {
    const res = await fetchWithTimeout(API_BASE + '/ocean-pay/register', 20000, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || 'No se pudo crear la cuenta');
    const loginUser = document.getElementById('login-user');
    const loginPass = document.getElementById('login-pass');
    if (loginUser) loginUser.value = username;
    if (loginPass) loginPass.value = '';
    if (passInput) passInput.value = '';
    switchAuthTab('login', true);
    showAlert('auth-alert', '¡Cuenta creada! Ya podés iniciar sesión.', 'success');
  } catch (err) {
    showAlert('auth-alert', friendlyError(err), 'error');
  } finally {
    setBtnBusy(btn, false, null, 'Crear cuenta');
  }
}

function handleLogout() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
  currentUser = null;
  updateAdminVisibility();
  showToast('Sesión cerrada.');
  showAuth();
}

function showApp() {
  hideAllScreens();
  const appScreen = document.getElementById('app-screen');
  if (appScreen) appScreen.classList.remove('hidden');
  const username = currentUser ? String(currentUser.username || currentUser.id || 'Jugador') : 'Jugador';
  const navName = document.getElementById('nav-username');
  if (navName) navName.textContent = username;
  const avatar = document.getElementById('nav-avatar');
  if (avatar) avatar.textContent = initialFor(username);
  updateAdminVisibility();
  resolveHubVersion().catch(() => {});
  if (isDesktopApp() && window.OWSHubLibrary && typeof window.OWSHubLibrary.sweepPendingRemovals === 'function') {
    try { window.OWSHubLibrary.sweepPendingRemovals().catch(() => {}); } catch (_) {}
  }
  switchView('inicio');
  renderInstalled();
  renderHighlights();
  renderTasks();
  updateHomeSummary();
  loadReleases({ background: true });
  loadUpdates({ background: true });
}

function switchView(view) {
  const allowed = ['inicio', 'lanzamientos', 'actualizaciones', 'apps', 'surface'];
  const next = allowed.indexOf(view) >= 0 ? view : 'inicio';
  currentView = next;
  document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
    btn.classList.toggle('is-active', btn.getAttribute('data-view') === next);
  });
  document.querySelectorAll('.view[data-view-panel]').forEach((panel) => {
    panel.classList.toggle('hidden', panel.getAttribute('data-view-panel') !== next);
  });
  try {
    const activeNav = document.querySelector('.nav-item.is-active');
    const nav = activeNav && activeNav.closest('.nav');
    if (activeNav && nav && nav.scrollWidth > nav.clientWidth + 4) {
      const delta = activeNav.getBoundingClientRect().left - nav.getBoundingClientRect().left;
      const left = Math.max(0, nav.scrollLeft + delta - (nav.clientWidth - activeNav.offsetWidth) / 2);
      nav.scrollTo({ left: left, behavior: 'smooth' });
    }
  } catch (_) {}
  if (next === 'inicio') {
    renderInstalled();
    renderHighlights();
    renderTasks();
    updateHomeSummary();
  } else if (next === 'lanzamientos') {
    renderReleases();
    if (!releasesState.loaded && !releasesState.loading) loadReleases({});
  } else if (next === 'actualizaciones') {
    renderUpdates();
    if (!updatesState.loaded && !updatesState.loading) loadUpdates({});
  } else if (next === 'apps') {
    if (typeof window.loadHubApps === 'function') {
      try { Promise.resolve(window.loadHubApps()).catch(() => {}); } catch (_) {}
    }
  }
}

function updateHomeSummary() {
  const sub = document.getElementById('home-sub');
  if (!sub) return;
  if (!releasesState.loaded && !releasesState.error) {
    sub.textContent = 'Cargando catálogo…';
    return;
  }
  const installed = getInstalledList();
  const updates = updatesState.loaded
    ? (updatesState.projects || []).filter((p) => p && p.installed && p.update_available).length
    : 0;
  const parts = [];
  parts.push(installed.length === 0 ? 'Sin juegos instalados' : installed.length + (installed.length === 1 ? ' juego instalado' : ' juegos instalados'));
  if (updates > 0) parts.push(updates + (updates === 1 ? ' actualización disponible' : ' actualizaciones disponibles'));
  sub.textContent = parts.join(' · ');
}

// ── Biblioteca local (Instalados / Disponibles) ─────────────────────────────
function getInstalledList() {
  let list = [];
  try {
    if (window.OWSHubLibrary && typeof window.OWSHubLibrary.installedList === 'function') {
      list = (window.OWSHubLibrary.installedList() || []).filter((x) => x && x.slug && (x.dir || x.exePath));
    }
  } catch (_) { list = []; }
  if (isAndroidApp()) {
    try {
      const map = getAndroidInstalledMap();
      Object.keys(map).forEach((slug) => {
        if (!list.some((x) => String(x.slug) === slug)) {
          list.push({ slug: slug, version: map[slug], android: true });
        }
      });
    } catch (_) {}
  }
  return list;
}

function findReleaseProject(slug) {
  const s = String(slug || '');
  if (!s) return null;
  const list = Array.isArray(releasesCache) ? releasesCache : [];
  return list.find((p) => p && String(p.slug) === s) || null;
}

function remoteVersionFor(project, slug) {
  const p = project || {};
  const rel = p.latest_release || p.latestRelease;
  if (rel && rel.version) return String(rel.version).trim();
  if (p.itch_version) return String(p.itch_version).trim();
  if (p.itchVersion) return String(p.itchVersion).trim();
  const s = String(slug || p.slug || '').trim();
  if (s) {
    const row = (updatesState.projects || []).find((x) => x && String(x.slug) === s);
    if (row && row.latest_version) return String(row.latest_version).trim();
  }
  return '';
}

function projectHasBuild(p) {
  if (!p) return false;
  return !!(p.has_release || p.hasRelease || p.latest_release || p.latestRelease || p.itch_version || p.itchVersion);
}

function releaseLocked(p) {
  const rel = p && (p.latest_release || p.latestRelease);
  if (!rel) return false;
  return rel.is_available === false || rel.download_locked === true || rel.downloadLocked === true || rel.scheduled === true;
}

function lockLabelFor(p) {
  const rel = (p && (p.latest_release || p.latestRelease)) || {};
  const up = (p && (p.upcoming_release || p.upcomingRelease)) || {};
  const date = formatDate(rel.available_at || rel.availableAt || up.available_at || up.availableAt || p.expected_date || p.expectedDate);
  return date ? 'Disponible ' + date : 'Próximamente';
}

function gameIconHtml(project, name, extraCls) {
  const url = project && (project.icon_url || project.iconUrl) ? String(project.icon_url || project.iconUrl) : '';
  const cls = 'game-icon' + (extraCls ? ' ' + extraCls : '');
  if (url) {
    return '<div class="' + cls + '"><img src="' + escapeHtml(url) + '" alt="" loading="lazy" /></div>';
  }
  return '<div class="' + cls + '">' + escapeHtml(initialFor(name)) + '</div>';
}

function installedCardHtml(inst) {
  const slug = String(inst.slug || '');
  const project = platformReleaseProject(findReleaseProject(slug));
  const name = project && project.name ? String(project.name) : prettySlug(slug);
  const localVer = String(inst.version || '').trim();
  const remoteVer = remoteVersionFor(project, slug);
  let hasUpdate = false;
  try {
    hasUpdate = !!(window.OWSHubLibrary && remoteVer && typeof window.OWSHubLibrary.needsUpdate === 'function' && window.OWSHubLibrary.needsUpdate(slug, remoteVer));
  } catch (_) {}
  if (!hasUpdate && updatesState.loaded) {
    const row = (updatesState.projects || []).find((p) => p && String(p.slug) === slug);
    if (row && row.update_available) hasUpdate = true;
  }
  const busy = isSlugBusy(slug);
  const genre = project ? String(project.genre || '').trim() : '';
  const subText = hasUpdate ? ('Actualización disponible' + (remoteVer ? ' · v' + remoteVer : '')) : genre;
  const subClass = 'game-sub' + (hasUpdate ? ' is-update' : '');
  const disabled = busy ? ' disabled' : '';
  const actions = [];
  if (isAndroidApp()) {
    if (hasUpdate) {
      actions.push('<button class="btn btn-primary btn-sm" type="button" data-action="update-game" data-slug="' + escapeHtml(slug) + '" data-version="' + escapeHtml(remoteVer) + '"' + disabled + '>Actualizar</button>');
    }
  } else {
    actions.push('<button class="btn ' + (hasUpdate ? 'btn-ghost' : 'btn-primary') + ' btn-sm" type="button" data-action="launch-game" data-slug="' + escapeHtml(slug) + '"' + disabled + '>Jugar</button>');
    if (hasUpdate) {
      actions.push('<button class="btn btn-primary btn-sm" type="button" data-action="update-game" data-slug="' + escapeHtml(slug) + '" data-version="' + escapeHtml(remoteVer) + '"' + disabled + '>Actualizar</button>');
    }
    actions.push('<button class="btn btn-ghost btn-sm btn-danger" type="button" data-action="uninstall-game" data-slug="' + escapeHtml(slug) + '"' + disabled + '>Desinstalar</button>');
  }
  return '<article class="game-card" data-slug="' + escapeHtml(slug) + '">' +
    '<div class="game-top">' +
      gameIconHtml(project, name) +
      '<div class="game-head">' +
        '<div class="game-name-row">' +
          '<h3>' + escapeHtml(name) + '</h3>' +
          '<span class="version-chip">' + escapeHtml(localVer ? 'v' + localVer : 'Instalado') + '</span>' +
        '</div>' +
        (subText ? '<p class="' + subClass + '">' + escapeHtml(subText) + '</p>' : '') +
      '</div>' +
    '</div>' +
    '<div class="game-actions">' + actions.join('') + '</div>' +
  '</article>';
}

function renderInstalled() {
  const grid = document.getElementById('installed-grid');
  const empty = document.getElementById('installed-empty');
  const count = document.getElementById('installed-count');
  if (!grid) return;
  const list = getInstalledList();
  if (count) count.textContent = String(list.length);
  if (!list.length) {
    grid.innerHTML = '';
    if (empty) empty.classList.remove('hidden');
    return;
  }
  if (empty) empty.classList.add('hidden');
  grid.innerHTML = list.map(installedCardHtml).join('');
}

function highlightCardHtml(p) {
  const slug = String(p.slug || '');
  const name = p.name ? String(p.name) : prettySlug(slug);
  const ver = remoteVersionFor(p, slug);
  const busy = isSlugBusy(slug);
  const genre = String(p.genre || '').trim();
  const desc = String(p.description || '').trim();
  const sub = genre || desc;
  const pageUrl = p.link_url || p.linkUrl || p.itch_url || p.itchUrl || '';
  const actions = [];
  if (releaseLocked(p)) {
    actions.push('<button class="btn btn-ghost btn-sm" type="button" disabled>' + escapeHtml(lockLabelFor(p)) + '</button>');
  } else {
    const label = isDesktopApp() || isAndroidApp() ? 'Instalar' : 'Descargar';
    actions.push('<button class="btn btn-primary btn-sm" type="button" data-action="install-game" data-slug="' + escapeHtml(slug) + '" data-version="' + escapeHtml(ver) + '"' + (busy ? ' disabled' : '') + '>' + label + '</button>');
  }
  if (isSafeHttpUrl(pageUrl)) {
    actions.push('<button class="btn btn-ghost btn-sm" type="button" data-action="open-external" data-url="' + escapeHtml(pageUrl) + '">Ver página</button>');
  }
  return '<article class="game-card" data-slug="' + escapeHtml(slug) + '">' +
    '<div class="game-top">' +
      gameIconHtml(p, name) +
      '<div class="game-head">' +
        '<div class="game-name-row">' +
          '<h3>' + escapeHtml(name) + '</h3>' +
          (ver ? '<span class="version-chip">v' + escapeHtml(ver) + '</span>' : '') +
        '</div>' +
        (sub ? '<p class="game-sub">' + escapeHtml(sub) + '</p>' : '') +
      '</div>' +
    '</div>' +
    '<div class="game-actions">' + actions.join('') + '</div>' +
  '</article>';
}

function renderHighlights() {
  const grid = document.getElementById('home-highlights');
  const empty = document.getElementById('home-highlights-empty');
  const block = document.getElementById('home-highlights-block');
  if (!grid) return;
  const installed = new Set(getInstalledList().map((x) => String(x.slug)));
  const projects = (Array.isArray(releasesCache) ? releasesCache : []).map(platformReleaseProject);
  const available = projects.filter((p) => p && p.slug && !installed.has(String(p.slug)) && projectHasBuild(p) && !p.admin_only && !p.adminOnly);
  const list = available.slice(0, 6);
  if (!list.length) {
    grid.innerHTML = '';
    const hideBlock = releasesState.loaded && !releasesState.error;
    if (block) block.classList.toggle('hidden', hideBlock);
    if (empty) {
      if (!releasesState.loaded && !releasesState.error) empty.textContent = 'Cargando catálogo…';
      else if (releasesState.error) empty.textContent = 'No se pudo cargar el catálogo de juegos.';
      else empty.textContent = 'No hay juegos nuevos para instalar.';
      empty.classList.remove('hidden');
    }
    return;
  }
  if (block) block.classList.remove('hidden');
  if (empty) empty.classList.add('hidden');
  grid.innerHTML = list.map(highlightCardHtml).join('');
}

// ── Motor de tareas (descargas / actualizaciones / desinstalaciones) ─────────
function makeTask(id, fields) {
  return Object.assign({
    id: id,
    kind: 'install',
    slug: '',
    name: '',
    statusText: '',
    pct: 0,
    indeterminate: false,
    cancellable: false,
    cancelling: false,
    cancelledFlag: false,
    error: '',
    createdAt: Date.now(),
  }, fields || {});
}

function taskForSlug(slug) {
  const s = String(slug || '');
  if (!s) return null;
  for (const task of activeTasks.values()) {
    if (String(task.slug) === s) return task;
  }
  return null;
}

function isSlugBusy(slug) {
  return !!taskForSlug(slug);
}

function taskKindLabel(kind) {
  if (kind === 'update') return 'Actualizando';
  if (kind === 'uninstall') return 'Desinstalando';
  if (kind === 'hub') return 'Actualizando Hub';
  return 'Instalando';
}

function refreshActionLists() {
  try { renderInstalled(); } catch (_) {}
  try { renderHighlights(); } catch (_) {}
  try { renderReleases(); } catch (_) {}
  try { if (updatesState.loaded || updatesState.error) renderUpdatesGames(); } catch (_) {}
  try { updateHomeSummary(); } catch (_) {}
}

function addTask(task) {
  activeTasks.set(task.id, task);
  refreshActionLists();
  renderTasks();
  if (task.kind === 'hub') renderHubCard();
}

function removeTask(id) {
  const existed = activeTasks.delete(id);
  if (!existed) return;
  refreshActionLists();
  renderTasks();
  if (document.getElementById('hub-update-card')) renderHubCard();
}

let taskRenderTimer = 0;
function scheduleTaskRender() {
  if (taskRenderTimer) return;
  taskRenderTimer = setTimeout(() => {
    taskRenderTimer = 0;
    renderTasks();
    const hub = activeTasks.get('hub:self');
    if (hub && document.getElementById('hub-update-card')) renderHubCard();
  }, 140);
}

function applyTaskEvent(task, e) {
  if (!task || !e) return;
  if (e.type === 'status') {
    const phase = String(e.phase || '');
    if (phase === 'manifest') {
      task.indeterminate = true; task.pct = 0; task.error = '';
      task.statusText = 'Comparando archivos con el servidor…';
    } else if (phase === 'preparing') {
      const n = Number(e.filesToDownload || e.files_to_download || 0);
      const total = Number(e.filesTotal || e.files_total || 0);
      task.indeterminate = true; task.pct = 0; task.error = '';
      task.statusText = n > 0
        ? ('Preparando ' + n + (n === 1 ? ' archivo' : ' archivos') + (total ? ' de ' + total : '') + '…')
        : 'Preparando actualización…';
    } else if (phase === 'cleanup') {
      task.indeterminate = true; task.error = '';
      task.statusText = 'Limpiando archivos anteriores…';
    } else if (phase === 'downloading') {
      if (Number(e.filesToDownload || e.files_to_download || 0) > 0) {
        task.indeterminate = false; task.error = '';
        task.statusText = 'Descargando archivos…';
      } else {
        task.indeterminate = true; task.pct = 2; task.error = '';
        task.statusText = e.zipSize ? ('Descargando ZIP (' + e.zipSize + ')…') : 'Descargando ZIP…';
      }
    } else if (phase === 'fallback') {
      task.indeterminate = true; task.pct = 2; task.error = '';
      task.statusText = 'Descargando instalador completo…';
    } else if (phase === 'extracting') {
      task.indeterminate = false; task.pct = 100; task.error = '';
      task.statusText = 'Extrayendo archivos…';
    } else if (phase === 'searching') {
      task.indeterminate = false; task.pct = 100; task.error = '';
      task.statusText = 'Buscando el ejecutable…';
    } else if (phase === 'launching') {
      task.indeterminate = false; task.pct = 100; task.error = '';
      task.statusText = 'Iniciando el juego…';
    }
  } else if (e.type === 'progress') {
    const phase = String(e.phase || '');
    const downloaded = Number(e.downloaded || 0);
    const total = Number(e.total || 0);
    const filesDone = Number(e.filesDone || e.files_done || 0);
    const filesToDownload = Number(e.filesToDownload || e.files_to_download || 0);
    if (phase === 'downloading' && filesToDownload <= 0) {
      task.indeterminate = false; task.error = '';
      task.pct = total > 0 ? (downloaded / total) * 100 : 0;
      task.statusText = total > 0
        ? ('Descargando ZIP · ' + formatBytes(downloaded) + ' / ' + formatBytes(total))
        : ('Descargando ZIP · ' + formatBytes(downloaded));
    } else {
      task.indeterminate = false; task.error = '';
      task.pct = total > 0 ? (downloaded / total) * 100 : (filesToDownload > 0 ? (filesDone / filesToDownload) * 100 : 0);
      const cur = String(e.currentPath || e.current_path || '').split(/[\\/]/).pop();
      const base = filesToDownload > 0
        ? ('Archivo ' + Math.min(filesDone + 1, filesToDownload) + ' de ' + filesToDownload)
        : 'Descargando archivos';
      task.statusText = cur ? (base + ' · ' + cur) : (total > 0 ? (base + ' · ' + formatBytes(downloaded) + ' / ' + formatBytes(total)) : base);
    }
  } else if (e.type === 'done') {
    task.indeterminate = false; task.pct = 100; task.error = '';
    const v = String(e.version || '').trim();
    if (task.kind === 'update') {
      if (e.delta) {
        task.statusText = 'Listo' + (v ? ' · v' + v : '') + (e.filesDownloaded ? ' · ' + e.filesDownloaded + ' archivos actualizados' : ' · sin cambios');
      } else {
        task.statusText = 'Listo' + (v ? ' · v' + v : '');
      }
    } else {
      task.statusText = 'Listo';
    }
  } else if (e.type === 'cancelled' || e.cancelled) {
    task.cancelledFlag = true;
    task.statusText = 'Cancelado';
  } else if (e.type === 'error') {
    const msg = String(e.error || 'Error');
    if (task.cancelling || /cancel/i.test(msg)) {
      task.cancelledFlag = true;
      task.statusText = 'Cancelado';
    } else {
      task.error = msg;
      task.indeterminate = false;
    }
  }
  scheduleTaskRender();
}

function taskCardHtml(t) {
  const pct = Math.max(0, Math.min(100, Number(t.pct) || 0));
  const error = !!t.error;
  const note = error ? t.error : (t.statusText || 'Procesando…');
  let sideBtns = '';
  if (error) {
    sideBtns = '<button class="btn btn-ghost btn-xs" type="button" data-action="dismiss-task" data-task-id="' + escapeHtml(t.id) + '">Quitar</button>';
  } else if (t.cancellable) {
    sideBtns = '<button class="btn btn-ghost btn-xs" type="button" data-action="cancel-task" data-task-id="' + escapeHtml(t.id) + '"' + (t.cancelling ? ' disabled' : '') + '>' + (t.cancelling ? 'Cancelando…' : 'Cancelar') + '</button>';
  }
  const pctLabel = error ? 'Error' : (t.cancelling ? '…' : (t.indeterminate ? '…' : Math.round(pct) + '%'));
  const bar = t.indeterminate
    ? '<div class="progress-track"><div class="progress-bar is-indeterminate"></div></div>'
    : '<div class="progress-track"><div class="progress-bar" style="width:' + pct + '%"></div></div>';
  return '<div class="task-card' + (error ? ' is-error' : '') + '" data-task="' + escapeHtml(t.id) + '">' +
    '<div class="task-main">' +
      '<div class="task-top">' +
        '<span class="task-name">' + escapeHtml(t.name || t.slug || 'Tarea') + '</span>' +
        '<span class="task-kind">' + escapeHtml(taskKindLabel(t.kind)) + '</span>' +
      '</div>' +
      '<p class="task-note">' + escapeHtml(note) + '</p>' +
      bar +
    '</div>' +
    '<div class="task-side">' +
      '<span class="task-pct">' + escapeHtml(pctLabel) + '</span>' +
      sideBtns +
    '</div>' +
  '</div>';
}

function renderTaskList(targetId, tasks) {
  const el = document.getElementById(targetId);
  if (!el) return;
  if (!tasks.length) {
    el.classList.add('hidden');
    el.innerHTML = '';
    return;
  }
  el.classList.remove('hidden');
  el.innerHTML = tasks.map(taskCardHtml).join('');
}

function renderTasks() {
  const all = Array.from(activeTasks.values()).sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
  renderTaskList('home-tasks', all);
  renderTaskList('updates-tasks', all.filter((t) => t.kind === 'update'));
}

async function cancelTask(taskId) {
  const task = activeTasks.get(taskId);
  if (!task || !task.cancellable || task.cancelling) return;
  task.cancelling = true;
  task.statusText = 'Cancelando…';
  scheduleTaskRender();
  try {
    if (task.slug && window.OWSHubLibrary && typeof window.OWSHubLibrary.cancel === 'function') {
      await window.OWSHubLibrary.cancel(task.slug);
    }
  } catch (_) {}
}

// ── Acciones sobre juegos ────────────────────────────────────────────────────
async function doLaunch(slug) {
  if (!slug) return;
  if (taskForSlug(slug)) return;
  const project = findReleaseProject(slug);
  const name = project && project.name ? String(project.name) : prettySlug(slug);
  if (isAndroidApp()) {
    showToast('Abrí ' + name + ' desde el menú de tu teléfono.');
    return;
  }
  if (!window.OWSHubLibrary) { showToast('Biblioteca no disponible.', 'error'); return; }
  try {
    await window.OWSHubLibrary.launch(slug);
    showToast('Abriendo ' + name + '…');
  } catch (err) {
    showToast('No se pudo abrir ' + name + ': ' + friendlyError(err), 'error');
  }
}

async function startGameInstall(slug, version, name) {
  if (!slug) return;
  if (!window.OWSHubLibrary) { showToast('Biblioteca no disponible.', 'error'); return; }
  if (taskForSlug(slug)) {
    showToast('Ya hay una operación en curso para ' + (name || prettySlug(slug)) + '.');
    return;
  }
  const project = findReleaseProject(slug) || {};
  const displayName = name || (project.name ? String(project.name) : prettySlug(slug));
  const ver = String(version || remoteVersionFor(project, slug) || '').trim();
  if (isAndroidApp()) {
    try {
      await startAndroidApkInstall(slug, displayName, null, { kind: 'install' });
    } catch (err) {
      const base = 'No se pudo descargar el APK de ' + displayName;
      showToast(err && err.fallbackOpened
        ? base + ' desde la app. Se abrió la descarga en el navegador.'
        : base + ': ' + friendlyError(err), 'error');
    }
    return;
  }
  const task = makeTask('op:' + slug, {
    kind: 'install',
    slug: slug,
    name: displayName,
    statusText: 'Preparando descarga…',
    indeterminate: true,
    cancellable: true,
  });
  addTask(task);
  try {
    await window.OWSHubLibrary.downloadAndInstall(slug, (e) => applyTaskEvent(task, e), { version: ver });
    if (task.cancelledFlag || task.cancelling) {
      showToast('Instalación cancelada.');
      removeTask(task.id);
      return;
    }
    if (task.error) {
      task.indeterminate = false;
      renderTasks();
      return;
    }
    removeTask(task.id);
    if (isDesktopApp()) showToast('¡' + displayName + ' instalado!', 'success');
    else showToast('Descarga de ' + displayName + ' iniciada.', 'success');
    renderInstalled();
    renderHighlights();
    loadUpdates({ background: true });
  } catch (err) {
    const msg = String((err && err.message) || err || '');
    if (task.cancelledFlag || task.cancelling || /cancel/i.test(msg)) {
      showToast('Instalación cancelada.');
      removeTask(task.id);
      return;
    }
    const finalMsg = task.error || friendlyError(err);
    task.error = finalMsg;
    task.indeterminate = false;
    renderTasks();
    showToast('No se pudo instalar ' + displayName + ': ' + finalMsg, 'error');
  }
}

async function startGameUpdate(slug, version, name) {
  if (!slug) return;
  if (taskForSlug(slug)) {
    showToast('Ya hay una operación en curso para ' + (name || prettySlug(slug)) + '.');
    return;
  }
  const project = findReleaseProject(slug) || {};
  const displayName = name || (project.name ? String(project.name) : prettySlug(slug));
  if (isAndroidApp()) {
    try {
      await startAndroidApkInstall(slug, displayName, null, { kind: 'update' });
    } catch (err) {
      const base = 'No se pudo descargar el APK de ' + displayName;
      showToast(err && err.fallbackOpened
        ? base + ' desde la app. Se abrió la descarga en el navegador.'
        : base + ': ' + friendlyError(err), 'error');
    }
    return;
  }
  if (!window.OWSHubLibrary) { showToast('Biblioteca no disponible.', 'error'); return; }
  const ver = String(version || remoteVersionFor(project, slug) || '').trim();
  const task = makeTask('op:' + slug, {
    kind: 'update',
    slug: slug,
    name: displayName,
    statusText: 'Buscando archivos nuevos…',
    indeterminate: true,
    cancellable: true,
  });
  addTask(task);
  try {
    const res = await window.OWSHubLibrary.updateGame(slug, (e) => applyTaskEvent(task, e), { version: ver });
    if ((res && res.cancelled) || task.cancelledFlag || task.cancelling) {
      showToast('Actualización cancelada.');
      removeTask(task.id);
      return;
    }
    if (task.error) {
      task.indeterminate = false;
      renderTasks();
      return;
    }
    removeTask(task.id);
    const doneVer = String((res && res.version) || ver || '').trim();
    showToast('¡' + displayName + ' actualizado' + (doneVer ? ' a v' + doneVer : '') + '!', 'success');
    renderInstalled();
    renderHighlights();
    loadUpdates({ force: true });
  } catch (err) {
    const msg = String((err && err.message) || err || '');
    if (task.cancelledFlag || task.cancelling || /cancel/i.test(msg)) {
      showToast('Actualización cancelada.');
      removeTask(task.id);
      return;
    }
    const finalMsg = task.error || friendlyError(err);
    task.error = finalMsg;
    task.indeterminate = false;
    renderTasks();
    showToast('No se pudo actualizar ' + displayName + ': ' + finalMsg, 'error');
  }
}

async function doUninstall(slug, name) {
  if (!slug) return;
  if (!window.OWSHubLibrary) { showToast('Biblioteca no disponible.', 'error'); return; }
  if (taskForSlug(slug)) return;
  const project = findReleaseProject(slug);
  const displayName = name || (project && project.name ? String(project.name) : prettySlug(slug));
  const task = makeTask('op:' + slug, {
    kind: 'uninstall',
    slug: slug,
    name: displayName,
    statusText: 'Eliminando archivos del juego…',
    indeterminate: true,
    cancellable: false,
  });
  addTask(task);
  try {
    await window.OWSHubLibrary.uninstall(slug, (e) => {
      if (e && e.type === 'error') task.error = String(e.error || 'Error');
    });
    removeTask(task.id);
    showToast(displayName + ' desinstalado.', 'success');
    renderInstalled();
    renderHighlights();
    if (updatesState.loaded) loadUpdates({ force: true });
  } catch (err) {
    task.error = task.error || friendlyError(err);
    task.indeterminate = false;
    renderTasks();
    showToast('No se pudo desinstalar ' + displayName + ': ' + task.error, 'error');
  }
}

// ── Lanzamientos ─────────────────────────────────────────────────────────────
function releaseStatusInfo(p) {
  const status = String((p && p.status) || '').toLowerCase();
  if (status === 'launched' || status === 'released' || status === 'available') return { label: 'Disponible', cls: 'is-available' };
  if (status === 'development' || status === 'in_development' || status === 'wip') return { label: 'En desarrollo', cls: 'is-dev' };
  if (status === 'soon' || status === 'upcoming' || status === 'announced' || status === 'planned') return { label: 'Próximamente', cls: 'is-soon' };
  const fb = String((p && (p.status_feedback || p.statusFeedback)) || '').trim();
  if (fb && fb !== '-') return { label: fb.length > 18 ? fb.slice(0, 17) + '…' : fb, cls: 'is-soon' };
  if (status) return { label: status.replace(/[_-]+/g, ' '), cls: status.indexOf('launch') >= 0 ? 'is-available' : 'is-soon' };
  return { label: 'Próximamente', cls: 'is-soon' };
}

function platformReleaseProject(p) {
  if (!isAndroidApp() || !p) return p;
  const row = (updatesState.projects || []).find((x) => x && String(x.slug) === String(p.slug));
  if (!row) return p;
  const latest = String(row.latest_version || '').trim();
  if (!row.has_build || !latest) {
    return Object.assign({}, p, { has_release: false, hasRelease: false, latest_release: null, latestRelease: null, itch_version: '', itchVersion: '' });
  }
  const rel = {
    version: latest,
    size_label: row.size_label || '',
    sizeLabel: row.size_label || '',
    notes: row.notes || '',
    released_at: row.released_at || null,
    releasedAt: row.released_at || null,
    is_available: true,
    isAvailable: true,
    platform: 'android',
  };
  return Object.assign({}, p, {
    has_release: true,
    hasRelease: true,
    latest_release: rel,
    latestRelease: rel,
    itch_version: '',
    itchVersion: '',
  });
}

function releaseCardHtml(p) {
  p = platformReleaseProject(p);
  const slug = String(p.slug || '');
  const name = p.name ? String(p.name) : prettySlug(slug);
  const status = releaseStatusInfo(p);
  const coverUrl = [p.banner_url, p.bannerUrl, p.icon_url, p.iconUrl].find((u) => isSafeHttpUrl(u)) || '';
  const genre = String(p.genre || '').trim();
  const desc = String(p.description || '').trim();
  const rel = p.latest_release || p.latestRelease || null;
  const up = p.upcoming_release || p.upcomingRelease || null;
  const ver = remoteVersionFor(p, slug);
  const platforms = Array.isArray(p.platforms) ? p.platforms.filter(Boolean) : [];
  let inst = null;
  try {
    if (window.OWSHubLibrary && typeof window.OWSHubLibrary.installed === 'function') inst = window.OWSHubLibrary.installed(slug);
  } catch (_) {}
  const androidVer = isAndroidApp() ? String(getAndroidInstalledMap()[slug] || '') : '';
  const installed = !!((inst && (inst.dir || inst.exePath)) || androidVer);
  let hasUpdate = false;
  if (installed && ver) {
    try { hasUpdate = !!window.OWSHubLibrary.needsUpdate(slug, ver); } catch (_) {}
  }
  if (installed && !hasUpdate && updatesState.loaded) {
    const row = (updatesState.projects || []).find((x) => x && String(x.slug) === slug);
    if (row && row.update_available) hasUpdate = true;
  }
  const busy = isSlugBusy(slug);
  const actions = [];
  if (installed) {
    if (isAndroidApp()) {
      if (hasUpdate) {
        actions.push('<button class="btn btn-primary btn-sm" type="button" data-action="update-game" data-slug="' + escapeHtml(slug) + '" data-version="' + escapeHtml(ver) + '"' + (busy ? ' disabled' : '') + '>Actualizar</button>');
      }
    } else {
      actions.push('<button class="btn ' + (hasUpdate ? 'btn-ghost' : 'btn-primary') + ' btn-sm" type="button" data-action="launch-game" data-slug="' + escapeHtml(slug) + '"' + (busy ? ' disabled' : '') + '>Jugar</button>');
      if (hasUpdate) {
        actions.push('<button class="btn btn-primary btn-sm" type="button" data-action="update-game" data-slug="' + escapeHtml(slug) + '" data-version="' + escapeHtml(ver) + '"' + (busy ? ' disabled' : '') + '>Actualizar</button>');
      }
    }
  } else if (projectHasBuild(p)) {
    if (releaseLocked(p)) {
      actions.push('<button class="btn btn-ghost btn-sm" type="button" disabled>' + escapeHtml(lockLabelFor(p)) + '</button>');
    } else {
      const label = isDesktopApp() || isAndroidApp() ? 'Instalar' : 'Descargar';
      actions.push('<button class="btn btn-primary btn-sm" type="button" data-action="install-game" data-slug="' + escapeHtml(slug) + '" data-version="' + escapeHtml(ver) + '"' + (busy ? ' disabled' : '') + '>' + label + '</button>');
    }
  } else {
    const soonDate = (up && (up.available_at || up.availableAt)) || p.expected_date || p.expectedDate;
    const soonLabel = soonDate ? 'Próximamente · ' + formatDate(soonDate) : 'Próximamente';
    actions.push('<button class="btn btn-ghost btn-sm" type="button" disabled>' + escapeHtml(soonLabel) + '</button>');
  }
  const pageUrl = [p.link_url, p.linkUrl, p.itch_url, p.itchUrl].find((u) => isSafeHttpUrl(u)) || '';
  if (pageUrl) {
    actions.push('<button class="btn btn-ghost btn-sm" type="button" data-action="open-external" data-url="' + escapeHtml(pageUrl) + '">Ver página</button>');
  }

  const meta = [];
  platforms.forEach((pl) => {
    const lbl = pl === 'windows' ? 'Windows' : pl === 'android' ? 'Android' : String(pl);
    meta.push('<span class="meta-chip">' + escapeHtml(lbl) + '</span>');
  });
  if (ver) meta.push('<span class="meta-chip">v' + escapeHtml(ver) + '</span>');
  const sizeLabel = (rel && (rel.size_label || rel.sizeLabel)) || p.itch_size || p.itchSize || '';
  if (sizeLabel) meta.push('<span class="meta-chip">' + escapeHtml(String(sizeLabel)) + '</span>');
  const dateLabel = formatDate(rel && (rel.released_at || rel.releasedAt));
  if (dateLabel) meta.push('<span class="meta-chip">' + escapeHtml(dateLabel) + '</span>');

  const notes = String((rel && rel.notes) || (up && up.notes) || p.status_feedback || p.statusFeedback || '').trim();
  const cover = coverUrl ? '<img src="' + escapeHtml(coverUrl) + '" alt="" loading="lazy" />' : '';
  return '<article class="release-card panel" data-slug="' + escapeHtml(slug) + '">' +
    '<div class="release-cover">' + cover + '<span class="status-pill ' + status.cls + '">' + escapeHtml(status.label) + '</span></div>' +
    '<div class="release-body">' +
      '<div class="release-title-row">' +
        gameIconHtml(p, name, 'is-sm') +
        '<div>' +
          '<h3>' + escapeHtml(name) + '</h3>' +
          (genre ? '<p class="release-genre">' + escapeHtml(genre) + '</p>' : '') +
        '</div>' +
      '</div>' +
      (desc ? '<p class="release-desc">' + escapeHtml(desc) + '</p>' : '') +
      (meta.length ? '<div class="release-meta">' + meta.join('') + '</div>' : '') +
      (notes && notes !== '-' ? '<p class="release-notes">' + escapeHtml(notes) + '</p>' : '') +
      '<div class="release-actions">' + actions.join('') + '</div>' +
    '</div>' +
  '</article>';
}

function renderReleases() {
  const grid = document.getElementById('releases-grid');
  const empty = document.getElementById('releases-empty');
  const sub = document.getElementById('releases-sub');
  if (!grid) return;
  const projects = Array.isArray(releasesState.projects) ? releasesState.projects : [];
  if (sub) {
    sub.textContent = releasesState.loaded
      ? (projects.length + (projects.length === 1 ? ' proyecto' : ' proyectos') + ' de Ocean & Wild Studios')
      : 'Proyectos de Ocean & Wild Studios';
  }
  if (!releasesState.loaded && releasesState.loading) {
    grid.innerHTML = '<div class="loading-state"><span class="spinner"></span> Cargando lanzamientos…</div>';
    if (empty) empty.classList.add('hidden');
    return;
  }
  if (!releasesState.loaded && releasesState.error) {
    grid.innerHTML = '';
    if (empty) {
      empty.innerHTML = '<svg class="empty-ico" aria-hidden="true"><use href="#i-x"/></svg>' +
        '<p>No se pudieron cargar los lanzamientos.</p>' +
        '<p class="empty-line">' + escapeHtml(releasesState.error) + '</p>' +
        '<button class="btn btn-ghost btn-sm" type="button" data-action="retry-releases">Reintentar</button>';
      empty.classList.remove('hidden');
    }
    return;
  }
  if (!projects.length) {
    grid.innerHTML = '';
    if (empty) {
      empty.innerHTML = '<svg class="empty-ico" aria-hidden="true"><use href="#i-rocket"/></svg><p>Todavía no hay lanzamientos publicados.</p>';
      empty.classList.remove('hidden');
    }
    return;
  }
  if (empty) empty.classList.add('hidden');
  grid.innerHTML = projects.map((p) => releaseCardHtml(p)).join('');
}

async function loadReleases(opts) {
  const background = !!(opts && (opts.background || opts.silent));
  const force = !!(opts && opts.force);
  if (releasesState.loading) return;
  if (!force && releasesState.loaded && !releasesState.error) return;
  releasesState.loading = true;
  if (!background) releasesState.error = '';
  const btn = document.getElementById('btn-releases-refresh');
  if (btn && !background) btn.disabled = true;
  if (!background) renderReleases();
  try {
    const data = await fetchJsonWithRetry(API_BASE + '/ows-launch-projects', { timeoutMs: 25000, attempts: 2 });
    if (!data || !Array.isArray(data.projects)) throw new Error('Respuesta inesperada del servidor');
    const projects = data.projects.filter((p) => p && p.slug);
    releasesState = { loaded: true, loading: false, error: '', projects: projects };
    releasesCache = projects;
    window.releasesCache = projects;
  } catch (err) {
    releasesState.loading = false;
    releasesState.error = friendlyError(err);
    if (!background) showToast('No se pudieron cargar los lanzamientos: ' + releasesState.error, 'error');
  } finally {
    releasesState.loading = false;
    if (btn) btn.disabled = false;
  }
  renderReleases();
  renderInstalled();
  renderHighlights();
  updateHomeSummary();
}

// ── Actualizaciones ──────────────────────────────────────────────────────────
const UPDATES_STALE_MS = 5 * 60 * 1000;

function installedMapParam() {
  const list = getInstalledList();
  return list
    .map((it) => {
      const slug = String(it.slug || '').trim();
      const ver = String(it.version || '').trim();
      return slug && ver ? slug + ':' + ver : '';
    })
    .filter(Boolean)
    .join(',');
}

function updatesPendingCounts() {
  const projects = updatesState.projects || [];
  const gameUpdates = projects.filter((p) => p && p.installed && p.update_available).length;
  const hubUpdate = !!(updatesState.loaded && updatesState.hub && updatesState.hub.update_available);
  return { gameUpdates: gameUpdates, hubUpdate: hubUpdate, total: gameUpdates + (hubUpdate ? 1 : 0) };
}

function syncUpdatesBadge() {
  const counts = updatesPendingCounts();
  const navBadge = document.getElementById('updates-nav-badge');
  if (navBadge) {
    navBadge.textContent = String(counts.total);
    navBadge.classList.toggle('hidden', !(updatesState.loaded && counts.total > 0));
  }
  const pill = document.getElementById('updates-pending-pill');
  if (pill) {
    pill.textContent = String(counts.gameUpdates);
    pill.classList.toggle('hidden', !(updatesState.loaded && counts.gameUpdates > 0));
  }
}

function renderHubCard() {
  const card = document.getElementById('hub-update-card');
  if (!card) return;
  const hubTask = activeTasks.get('hub:self');

  if (!updatesState.loaded && updatesState.loading) {
    card.innerHTML = '<div class="hub-update-row">' +
        '<div class="hub-update-icon"><img src="img/ows-hub-icon.png" alt="" /></div>' +
        '<div class="hub-update-copy"><h3>OWS Hub</h3><p>Buscando actualizaciones…</p></div>' +
        '<div class="hub-update-actions"><span class="spinner"></span></div>' +
      '</div>';
    return;
  }

  if (!updatesState.loaded && updatesState.error) {
    card.innerHTML = '<div class="hub-update-row">' +
        '<div class="hub-update-icon"><img src="img/ows-hub-icon.png" alt="" /></div>' +
        '<div class="hub-update-copy"><h3>OWS Hub</h3><p>No se pudo consultar el estado de actualizaciones.</p></div>' +
        '<div class="hub-update-actions"><button class="btn btn-ghost btn-sm" type="button" data-action="refresh-updates">Reintentar</button></div>' +
      '</div>' +
      '<div class="inline-alert error" role="alert">' + escapeHtml(updatesState.error) + '</div>';
    return;
  }

  const hub = updatesState.hub || {};
  const current = String(hub.current_version || updatesState.localVersion || '').trim();
  const latest = String(hub.latest_version || '').trim();
  const available = !!(updatesState.loaded && hub.update_available);
  const notes = cleanNotes(hub.notes, 200);
  const installUrl = [hub.installer_url, hub.installerUrl, hub.html_url, hub.releases_url].find((u) => isSafeHttpUrl(u)) || '';
  const desktop = isDesktopApp();
  const actions = [];
  if (available) {
    actions.push('<span class="hub-update-status is-update">Actualización' + (latest ? ' v' + escapeHtml(latest) : '') + '</span>');
    if (desktop || isAndroidApp()) {
      actions.push('<button class="btn btn-primary btn-sm" type="button" data-action="hub-update"' + (hubTask ? ' disabled' : '') + '>' + (hubTask ? 'Actualizando…' : 'Actualizar Hub') + '</button>');
    } else if (installUrl) {
      actions.push('<button class="btn btn-primary btn-sm" type="button" data-action="open-external" data-url="' + escapeHtml(installUrl) + '">Descargar instalador</button>');
    }
  } else {
    actions.push('<span class="hub-update-status"><svg class="ico ico-xs" aria-hidden="true"><use href="#i-check"/></svg>Al día</span>');
    if (isSafeHttpUrl(hub.html_url)) {
      actions.push('<button class="btn btn-ghost btn-sm" type="button" data-action="open-external" data-url="' + escapeHtml(hub.html_url) + '">Ver releases</button>');
    }
  }

  const title = '<h3>OWS Hub' + (current ? ' <span class="version-chip">v' + escapeHtml(current) + '</span>' : '') + '</h3>';
  let subLine = '';
  if (available) subLine = notes || ('Nueva versión v' + (latest || '') + ' disponible.');
  else if (hub.published_at) subLine = 'Última versión publicada el ' + formatDate(hub.published_at) + '.';

  let progressHtml = '';
  if (hubTask) {
    const pct = Math.max(0, Math.min(100, Number(hubTask.pct) || 0));
    const bar = hubTask.indeterminate
      ? '<div class="progress-bar is-indeterminate"></div>'
      : '<div class="progress-bar" style="width:' + pct + '%"></div>';
    const pctTxt = hubTask.indeterminate ? '…' : Math.round(pct) + '%';
    progressHtml = '<div class="hub-update-progress">' +
      '<div class="hub-update-progress-top"><span>' + escapeHtml(hubTask.statusText || 'Descargando actualización…') + '</span><strong>' + pctTxt + '</strong></div>' +
      '<div class="progress-track">' + bar + '</div>' +
    '</div>';
  }

  const errorHtml = hubUpdateError ? '<div class="inline-alert error" role="alert">' + escapeHtml(hubUpdateError) + '</div>' : '';
  card.innerHTML = '<div class="hub-update-row">' +
      '<div class="hub-update-icon"><img src="img/ows-hub-icon.png" alt="" /></div>' +
      '<div class="hub-update-copy">' + title + (subLine ? '<p>' + escapeHtml(subLine) + '</p>' : '') + '</div>' +
      '<div class="hub-update-actions">' + actions.join('') + '</div>' +
    '</div>' + progressHtml + errorHtml;
}

function updateRowHtml(p) {
  const slug = String(p.slug || '');
  const name = p.name ? String(p.name) : prettySlug(slug);
  const project = findReleaseProject(slug);
  const iconProject = project || p;
  const localVer = String(p.installed_version || p.local_version || '').trim();
  const latest = String(p.latest_version || '').trim();
  const hasUpdate = !!p.update_available;
  const busy = isSlugBusy(slug);
  const notes = cleanNotes(p.notes, 180);
  const versionLine = hasUpdate && localVer && latest
    ? ('v' + escapeHtml(localVer) + ' → v' + escapeHtml(latest))
    : (localVer ? ('v' + escapeHtml(localVer)) : '');
  const status = hasUpdate
    ? '<span class="update-status is-update"><svg class="ico ico-xs" aria-hidden="true"><use href="#i-arrow-up"/></svg>Nueva versión' + (latest ? ' v' + escapeHtml(latest) : '') + '</span>'
    : '<span class="update-status"><svg class="ico ico-xs" aria-hidden="true"><use href="#i-check"/></svg>Al día</span>';
  const actions = hasUpdate
    ? '<button class="btn btn-primary btn-sm" type="button" data-action="update-game" data-slug="' + escapeHtml(slug) + '" data-version="' + escapeHtml(latest) + '"' + (busy ? ' disabled' : '') + '>Actualizar</button>'
    : (isAndroidApp() ? '' : '<button class="btn btn-ghost btn-sm" type="button" data-action="launch-game" data-slug="' + escapeHtml(slug) + '"' + (busy ? ' disabled' : '') + '>Jugar</button>');
  return '<div class="update-row" data-slug="' + escapeHtml(slug) + '">' +
    gameIconHtml(iconProject, name, 'is-sm') +
    '<div class="update-info">' +
      '<div class="update-title"><strong>' + escapeHtml(name) + '</strong>' + (versionLine ? '<span class="version-chip">' + versionLine + '</span>' : '') + '</div>' +
      (notes ? '<p class="update-notes">' + escapeHtml(notes) + '</p>' : '') +
    '</div>' +
    status +
    '<div class="update-actions">' + actions + '</div>' +
  '</div>';
}

function renderUpdatesGames() {
  const list = document.getElementById('updates-games');
  const empty = document.getElementById('updates-empty');
  if (!list) return;
  if (!updatesState.loaded && updatesState.loading) {
    list.innerHTML = '<div class="loading-state"><span class="spinner"></span> Buscando actualizaciones…</div>';
    if (empty) empty.classList.add('hidden');
    return;
  }
  if (!updatesState.loaded && updatesState.error) {
    list.innerHTML = '';
    if (empty) {
      empty.innerHTML = '<svg class="empty-ico" aria-hidden="true"><use href="#i-x"/></svg>' +
        '<p>No se pudieron buscar actualizaciones.</p>' +
        '<p class="empty-line">' + escapeHtml(updatesState.error) + '</p>' +
        '<button class="btn btn-ghost btn-sm" type="button" data-action="refresh-updates">Reintentar</button>';
      empty.classList.remove('hidden');
    }
    return;
  }
  const projects = (updatesState.projects || []).filter((p) => p && p.slug && p.installed);
  const sorted = projects.slice().sort((a, b) => (b.update_available ? 1 : 0) - (a.update_available ? 1 : 0));
  if (!sorted.length) {
    list.innerHTML = '';
    if (empty) {
      empty.innerHTML = '<svg class="empty-ico" aria-hidden="true"><use href="#i-updates"/></svg>' +
        '<p>Todavía no tenés juegos instalados para actualizar.</p>' +
        '<button class="btn btn-ghost btn-sm" type="button" data-goto="lanzamientos">Ver lanzamientos</button>';
      empty.classList.remove('hidden');
    }
    return;
  }
  if (empty) empty.classList.add('hidden');
  list.innerHTML = sorted.map(updateRowHtml).join('');
}

function renderUpdates() {
  renderHubCard();
  renderUpdatesGames();
  syncUpdatesBadge();
}

async function loadUpdates(opts) {
  const background = !!(opts && (opts.background || opts.silent));
  const force = !!(opts && opts.force);
  if (updatesState.loading) return;
  if (!force && updatesState.loaded && !updatesState.error) {
    const age = updatesState.checkedAt ? (Date.now() - new Date(updatesState.checkedAt).getTime()) : Infinity;
    if (age < UPDATES_STALE_MS || !background) {
      renderUpdates();
      return;
    }
  }
  updatesState.loading = true;
  if (!background) updatesState.error = '';
  hubUpdateError = '';
  const btn = document.getElementById('btn-updates-refresh');
  if (btn && !background) btn.disabled = true;
  renderUpdates();
  try {
    const hubVer = await resolveHubVersion().catch(() => '');
    const platform = isAndroidApp() ? 'android' : 'windows';
    const params = ['platform=' + encodeURIComponent(platform)];
    if (hubVer) params.push('hub=' + encodeURIComponent(hubVer));
    const inst = installedMapParam();
    if (inst) params.push('installed=' + encodeURIComponent(inst));
    const data = await fetchJsonWithRetry(API_BASE + '/ows-updates/check?' + params.join('&'), { timeoutMs: 30000, attempts: 2 });
    if (!data || data.success !== true) throw new Error((data && data.error) || 'Respuesta inválida del servidor');
    const projects = Array.isArray(data.projects) ? data.projects : [];
    const counts = data.counts || {};
    updatesState = {
      loaded: true,
      loading: false,
      error: '',
      checkedAt: data.checked_at || new Date().toISOString(),
      platform: data.platform || platform,
      localVersion: hubVer || '',
      hub: data.hub || null,
      projects: projects,
      counts: {
        total: Number(counts.total || projects.length),
        installed: Number(counts.installed || 0),
        with_build: Number(counts.with_build || 0),
        updates: Number(counts.updates || projects.filter((p) => p.update_available).length),
        pending: Number(counts.pending || 0),
      },
    };
  } catch (err) {
    updatesState.loading = false;
    updatesState.error = friendlyError(err);
    if (!background) showToast('No se pudieron buscar actualizaciones: ' + updatesState.error, 'error');
  } finally {
    updatesState.loading = false;
    if (btn) btn.disabled = false;
  }
  renderUpdates();
  renderInstalled();
  updateHomeSummary();
  if (updatesState.loaded) {
    try { renderReleases(); } catch (_) {}
  }
}

// ── Auto-actualización de OWS Hub (plugin updater de Tauri) ──────────────────
const HUB_CHECK_TIMEOUT_MS = 45 * 1000;
const HUB_CHECK_ATTEMPTS = 3;

function hubCheckIsRetryable(err) {
  const msg = String((err && err.message) || err || '').toLowerCase();
  return /timeout|timed out|network|connect|econn|eai|dns|aborted|socket|reset|error sending request/.test(msg);
}

async function hubUpdaterCheckFresh() {
  let last = null;
  for (let i = 1; i <= HUB_CHECK_ATTEMPTS; i += 1) {
    try {
      return await tauriInvoke('plugin:updater|check', {}, HUB_CHECK_TIMEOUT_MS);
    } catch (err) {
      last = err;
      if (!hubCheckIsRetryable(err)) throw err;
      if (i < HUB_CHECK_ATTEMPTS) await sleep(800 * i);
    }
  }
  throw last || new Error('timeout');
}

function makeTauriChannel() {
  try {
    const core = tauriCore();
    if (core && typeof core.Channel === 'function') return new core.Channel();
  } catch (_) {}
  return null;
}

function hubUpdateErrorMessage(err) {
  const m = String((err && err.message) || err || '').trim();
  if (/timeout|timed out/i.test(m)) return 'GitHub respondió lento o no respondió. Tu conexión puede estar bien: probá de nuevo en un rato.';
  return m || 'Error desconocido';
}

async function runHubSelfUpdateAndroid() {
  if (activeTasks.get('hub:self')) {
    showToast('Ya hay una actualización del Hub en curso.');
    return;
  }
  hubUpdateError = '';
  const hub = updatesState.hub || {};
  let rel = isSafeHttpUrl(hub.installer_url) ? {
    apk_url: hub.installer_url,
    size_bytes: Number(hub.installer_size || 0) || 0,
    version_name: String(hub.latest_version || '').trim(),
  } : null;
  try {
    if (!rel || !isSafeHttpUrl(rel.apk_url)) rel = await fetchAndroidApkRelease(OWS_ANDROID_CHANNEL);
    await startAndroidApkInstall(OWS_ANDROID_CHANNEL, 'OWS Hub', rel, { kind: 'hub', taskId: 'hub:self' });
  } catch (err) {
    const task = activeTasks.get('hub:self');
    if (task) removeTask(task.id);
    hubUpdateError = err && err.fallbackOpened
      ? 'No se pudo instalar el APK desde la app. Se abrió la descarga en el navegador.'
      : (friendlyError(err) || 'No se pudo descargar el APK.');
    renderHubCard();
    showToast('No se pudo actualizar OWS Hub: ' + hubUpdateError, 'error');
  }
}

async function runHubSelfUpdate() {
  if (isAndroidApp()) {
    await runHubSelfUpdateAndroid();
    return;
  }
  if (!isDesktopApp()) {
    showToast('Las actualizaciones del Hub se aplican desde la app de escritorio.');
    return;
  }
  if (activeTasks.get('hub:self')) {
    showToast('Ya hay una actualización del Hub en curso.');
    return;
  }
  hubUpdateError = '';
  const task = makeTask('hub:self', {
    kind: 'hub',
    slug: '',
    name: 'OWS Hub',
    statusText: 'Consultando actualización…',
    indeterminate: true,
    cancellable: false,
  });
  addTask(task);
  try {
    const upd = await hubUpdaterCheckFresh();
    if (!upd || typeof upd !== 'object' || upd.rid === undefined || upd.rid === null) {
      throw new Error('No hay actualizaciones disponibles.');
    }
    const newVer = String(upd.version || '').replace(/^[vV]/, '');
    const curVer = String(upd.currentVersion || '').replace(/^[vV]/, '');
    if (!newVer || newVer === curVer) {
      removeTask(task.id);
      showToast('Ya tenés la última versión de OWS Hub.', 'success');
      loadUpdates({ force: true });
      return;
    }
    task.statusText = 'Preparando descarga de v' + newVer + '…';
    scheduleTaskRender();
    const ch = makeTauriChannel();
    if (!ch) throw new Error('WebView sin canal de Tauri.');
    let total = 0;
    let done = 0;
    let lastProgressAt = Date.now();
    ch.onmessage = (msg) => {
      try {
        const ev = (msg && msg.event) || '';
        const data = (msg && msg.data) || {};
        if (ev === 'Started') {
          total = Number(data.contentLength || 0) || 0;
          done = 0;
          lastProgressAt = Date.now();
          task.indeterminate = !(total > 0);
          task.pct = 0;
          task.statusText = total > 0 ? ('Descargando actualización · 0 / ' + formatBytes(total)) : 'Descargando actualización…';
          scheduleTaskRender();
        } else if (ev === 'Progress') {
          done += Number(data.chunkLength || 0) || 0;
          lastProgressAt = Date.now();
          task.indeterminate = !(total > 0);
          task.pct = total > 0 ? (done / total) * 100 : 0;
          task.statusText = total > 0
            ? ('Descargando actualización · ' + formatBytes(done) + ' / ' + formatBytes(total))
            : ('Descargando actualización · ' + formatBytes(done));
          scheduleTaskRender();
        } else if (ev === 'Finished') {
          lastProgressAt = Date.now();
          task.indeterminate = false;
          task.pct = 100;
          task.statusText = 'Descarga completa · instalando…';
          scheduleTaskRender();
        }
      } catch (_) {}
    };
    const HUB_DL_STALL_MS = 90 * 1000;
    const HUB_DL_MAX_MS = 90 * 60 * 1000;
    const started = Date.now();
    const bytesRid = await new Promise((resolve, reject) => {
      const guard = setInterval(() => {
        const now = Date.now();
        if (now - started > HUB_DL_MAX_MS) { clearInterval(guard); reject(new Error('timeout')); }
        else if (now - lastProgressAt > HUB_DL_STALL_MS) { clearInterval(guard); reject(new Error('timeout')); }
      }, 5000);
      tauriInvokeRaw('plugin:updater|download', { rid: upd.rid, onEvent: ch })
        .then((v) => { clearInterval(guard); resolve(v); })
        .catch((e) => { clearInterval(guard); reject(e); });
    });
    task.indeterminate = true;
    task.pct = 100;
    task.statusText = 'Instalando actualización…';
    scheduleTaskRender();
    try {
      await tauriInvoke('prepare_hub_update', {}, 10000);
      await tauriInvokeRaw('plugin:updater|install', { updateRid: upd.rid, bytesRid: bytesRid, restartAfterInstall: true });
    } catch (installErr) {
      const im = String((installErr && installErr.message) || installErr || '');
      if (!/timeout|closed|destroyed|not found|window/i.test(im)) throw installErr;
    }
    removeTask(task.id);
    showToast('Actualización v' + newVer + ' instalada. OWS Hub se reiniciará para aplicarla.', 'success');
  } catch (err) {
    removeTask(task.id);
    hubUpdateError = hubUpdateErrorMessage(err);
    try { renderHubCard(); } catch (_) {}
    showToast('No se pudo actualizar OWS Hub: ' + hubUpdateError, 'error');
  }
}

// ── Acciones delegadas y eventos ─────────────────────────────────────────────
function handleUninstallClick(btn) {
  const slug = btn.getAttribute('data-slug');
  if (!slug) return;
  if (btn.dataset.confirm === '1') {
    if (btn._confirmTimer) { clearTimeout(btn._confirmTimer); btn._confirmTimer = 0; }
    btn.disabled = true;
    doUninstall(slug, btn.getAttribute('data-name') || '');
    return;
  }
  const original = btn.textContent;
  btn.dataset.confirm = '1';
  btn.textContent = '¿Confirmar?';
  if (btn._confirmTimer) clearTimeout(btn._confirmTimer);
  btn._confirmTimer = setTimeout(() => {
    if (!btn.isConnected) return;
    btn.dataset.confirm = '';
    btn.textContent = original;
    btn._confirmTimer = 0;
  }, 4000);
}

function handleActionClick(e) {
  const goto = e.target.closest('[data-goto]');
  if (goto) {
    e.preventDefault();
    switchView(goto.getAttribute('data-goto'));
    return;
  }
  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const action = btn.getAttribute('data-action');
  if (action === 'launch-game') {
    e.preventDefault();
    doLaunch(btn.getAttribute('data-slug'));
  } else if (action === 'install-game') {
    e.preventDefault();
    startGameInstall(btn.getAttribute('data-slug'), btn.getAttribute('data-version'), '');
  } else if (action === 'update-game') {
    e.preventDefault();
    startGameUpdate(btn.getAttribute('data-slug'), btn.getAttribute('data-version'), '');
  } else if (action === 'uninstall-game') {
    e.preventDefault();
    handleUninstallClick(btn);
  } else if (action === 'cancel-task') {
    e.preventDefault();
    cancelTask(btn.getAttribute('data-task-id'));
  } else if (action === 'dismiss-task') {
    e.preventDefault();
    removeTask(btn.getAttribute('data-task-id'));
  } else if (action === 'open-external') {
    e.preventDefault();
    openExternal(btn.getAttribute('data-url'));
  } else if (action === 'retry-releases') {
    e.preventDefault();
    loadReleases({ force: true });
  } else if (action === 'refresh-updates') {
    e.preventDefault();
    loadUpdates({ force: true });
  } else if (action === 'hub-update') {
    e.preventDefault();
    runHubSelfUpdate();
  }
}

function refreshHome() {
  renderInstalled();
  renderHighlights();
  renderTasks();
  updateHomeSummary();
  loadReleases({ force: true });
  loadUpdates({ force: true });
}

function bindStaticEvents() {
  document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
  });

  const tabLogin = document.getElementById('tab-login');
  if (tabLogin) tabLogin.addEventListener('click', () => switchAuthTab('login'));
  const tabRegister = document.getElementById('tab-register');
  if (tabRegister) tabRegister.addEventListener('click', () => switchAuthTab('register'));

  const loginForm = document.getElementById('login-form');
  if (loginForm) loginForm.addEventListener('submit', handleLogin);
  const registerForm = document.getElementById('register-form');
  if (registerForm) registerForm.addEventListener('submit', handleRegister);

  const logoutBtn = document.getElementById('btn-logout');
  if (logoutBtn) logoutBtn.addEventListener('click', handleLogout);

  const setupContinue = document.getElementById('setup-continue');
  if (setupContinue) setupContinue.addEventListener('click', handleSetupContinue);
  const setupBrowseBtn = document.getElementById('setup-browse');
  if (setupBrowseBtn) setupBrowseBtn.addEventListener('click', setupBrowse);
  const setupReset = document.getElementById('setup-reset');
  if (setupReset) setupReset.addEventListener('click', setupResetDir);
  const setupInput = document.getElementById('setup-dir-input');
  if (setupInput) {
    setupInput.addEventListener('input', () => {
      hideAlert('setup-alert');
      syncSetupResetBtn();
      const hint = document.getElementById('setup-hint');
      if (hint && owsEnv() === 'desktop') {
        const v = String(setupInput.value || '').trim();
        const custom = !!v && (!owsDetectedLibraryDir || normDir(v) !== normDir(owsDetectedLibraryDir));
        if (custom) hint.textContent = 'Carpeta personalizada: se usará al instalar.';
        else if (v) hint.textContent = 'Biblioteca predeterminada. Podés escribir otra ruta o elegirla con el explorador.';
        else hint.textContent = 'Escribí una ruta absoluta o elegila con el explorador.';
      }
    });
    setupInput.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        handleSetupContinue();
      }
    });
  }

  const homeRefresh = document.getElementById('btn-home-refresh');
  if (homeRefresh) homeRefresh.addEventListener('click', refreshHome);
  const releasesRefresh = document.getElementById('btn-releases-refresh');
  if (releasesRefresh) releasesRefresh.addEventListener('click', () => loadReleases({ force: true }));
  const updatesRefresh = document.getElementById('btn-updates-refresh');
  if (updatesRefresh) updatesRefresh.addEventListener('click', () => loadUpdates({ force: true }));

  document.addEventListener('click', handleActionClick);
}

// Compatibilidad: library.js puede intentar cerrar un modal legado tras instalar.
function closeReleaseModal() {}
window.closeReleaseModal = closeReleaseModal;

function boot() {
  saveOwsSettings({});
  bindStaticEvents();
  resolveHubVersion().catch(() => {});
  if (isAndroidApp()) setTimeout(bootAndroidNative, 0);

  let storedUser = null;
  try { storedUser = JSON.parse(localStorage.getItem(USER_KEY) || 'null'); } catch (_) { storedUser = null; }
  const token = localStorage.getItem(TOKEN_KEY);
  if (token && storedUser && typeof storedUser === 'object') currentUser = storedUser;
  else currentUser = null;

  if (currentUser) {
    if (!isSetupDone()) showSetup('app');
    else showApp();
  } else if (!isSetupDone()) {
    showSetup('auth');
  } else {
    showAuth();
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot);
} else {
  boot();
}

