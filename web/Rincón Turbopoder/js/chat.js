/* ==========================================================================
   RINCÓN TURBOPODER — chat en tiempo real
   Mensajería visitante ↔ administrador: texto, fotos, videos, productos,
   indicador de escritura, notificaciones y llamadas WebRTC.
   ========================================================================== */

(function () {
  'use strict';

  const UI = window.TPUI;
  const Api = window.TPApi;
  const esc = UI.escapeHtml;
  const icon = UI.icon;

  const STORE = {
    token: 'turbopoder_chat_token',
    visitor: 'turbopoder_chat_visitor',
    thread: 'turbopoder_chat_thread',
    sound: 'turbopoder_chat_sound',
    notify: 'turbopoder_chat_notify',
    banner: 'turbopoder_chat_banner_hide'
  };

  const LIMITS = {
    images: 4,
    videos: 1,
    imageMb: 10,
    videoMb: 40,
    text: 2000
  };

  const EMOJIS = ['😀', '😄', '😊', '😉', '😍', '🤩', '😎', '🤔', '😅', '😂', '🥹', '😢', '😮', '😴', '🤝', '👋', '🙌', '👏', '👍', '👎', '🙏', '💪', '✨', '🔥', '💥', '⚡', '💚', '💛', '🧡', '💙', '💜', '🖤', '❤️', '🎉', '🎁', '📦', '🚚', '🛒', '💳', '📸', '🎥', '📞', '📱', '💬', '✅', '❌', '⏳', '👀'];

  const state = {
    base: '',
    baseResolved: false,
    booted: false,
    mode: 'visitor',
    open: false,
    view: 'home',
    visitor: null,
    admin: null,
    threads: [],
    activeThreadId: null,
    messages: [],
    hasMore: false,
    oldest: '',
    unread: 0,
    stream: null,
    streamOpen: false,
    streamRetry: 0,
    reconnectTimer: null,
    loading: false,
    error: '',
    search: '',
    filter: 'all',
    draft: '',
    replyTo: null,
    pendingProduct: null,
    pendingFiles: [],
    sending: false,
    uploadProgress: 0,
    typing: {},
    typingTimers: {},
    adminOnline: false,
    notifications: false,
    sound: true,
    emojiOpen: false,
    lightbox: null,
    call: null,
    incomingCall: null,
    callSync: false,
    closedCalls: {},
    iceServers: [{ urls: 'stun:stun.l.google.com:19302' }],
    callTimer: null,
    ringTimer: null,
    ringbackTimer: null,
    audioCtx: null,
    focusBeforeOpen: null,
    notified: {},
    titleBase: '',
    faviconBase: '',
    lastReadAt: 0,
    productPickerOpen: false,
    swRegistration: null,
    pushKey: '',
    pushActive: false,
    pushToken: 0
  };

  /* ------------------------------- utilidades ------------------------------ */

  function storeGet(key, fallback) {
    try {
      const value = localStorage.getItem(key);
      return value == null ? fallback : value;
    } catch (error) { return fallback; }
  }

  function storeSet(key, value) {
    try { localStorage.setItem(key, value); } catch (error) {}
  }

  function storeRemove(key) {
    try { localStorage.removeItem(key); } catch (error) {}
  }

  function readJson(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (error) { return fallback; }
  }

  function writeJson(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch (error) {}
  }

  function visitorToken() { return storeGet(STORE.token, ''); }

  function authToken() {
    return state.mode === 'admin' ? (Api.getToken ? Api.getToken() : '') : visitorToken();
  }

  function role() { return state.mode === 'admin' ? 'admin' : 'visitor'; }

  function activeThread() {
    return state.threads.find(function (thread) { return thread.id === state.activeThreadId; }) || null;
  }

  function threadById(id) {
    return state.threads.find(function (thread) { return thread.id === id; }) || null;
  }

  function initials(name) {
    const parts = String(name || '?').trim().split(/\s+/).filter(Boolean);
    if (!parts.length) return '?';
    return (parts[0].charAt(0) + (parts.length > 1 ? parts[parts.length - 1].charAt(0) : '')).toUpperCase();
  }

  const AVATAR_COLORS = ['#d9ff3c', '#ff3d8b', '#35e0ff', '#ffb340', '#a78bfa', '#3ddc97', '#ff6b4a', '#7ec8f2'];

  function avatarColor(name) {
    const text = String(name || '?');
    let hash = 0;
    for (let i = 0; i < text.length; i += 1) hash = ((hash << 5) - hash) + text.charCodeAt(i);
    return AVATAR_COLORS[Math.abs(hash) % AVATAR_COLORS.length];
  }

  function avatarHtml(name, online, extraClass) {
    const color = avatarColor(name);
    return '<span class="chat-avatar ' + (extraClass || '') + '" style="--avatar:' + color + '" aria-hidden="true">' +
      esc(initials(name)) +
      (online == null ? '' : '<span class="chat-online" style="background:' + (online ? 'var(--ok)' : 'var(--muted-2)') + '"></span>') +
    '</span>';
  }

  function safeUrl(value) {
    const text = String(value || '').trim();
    if (!text) return '';
    if (/^https?:\/\//i.test(text)) return text;
    if (/^\/chat\/uploads\//i.test(text)) return text;
    if (/^blob:/i.test(text)) return text;
    if (/^data:image\//i.test(text)) return text;
    return '';
  }

  function truncate(value, max) {
    const text = String(value || '');
    return text.length > max ? text.slice(0, max - 1).trimEnd() + '…' : text;
  }

  function timeShort(value) {
    if (!value) return '';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '';
    return date.toLocaleTimeString('es-UY', { hour: '2-digit', minute: '2-digit', hour12: false });
  }

  function dayLabel(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '';
    const today = new Date();
    const yesterday = new Date();
    yesterday.setDate(today.getDate() - 1);
    function sameDay(a, b) { return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate(); }
    if (sameDay(date, today)) return 'Hoy';
    if (sameDay(date, yesterday)) return 'Ayer';
    return date.toLocaleDateString('es-UY', { day: '2-digit', month: 'long', year: date.getFullYear() === today.getFullYear() ? undefined : 'numeric' });
  }

  function sameDay(a, b) {
    const da = new Date(a); const db = new Date(b);
    return da.getFullYear() === db.getFullYear() && da.getMonth() === db.getMonth() && da.getDate() === db.getDate();
  }

  function relativeTime(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '';
    const diff = Date.now() - date.getTime();
    if (diff < 60000) return 'Ahora';
    if (diff < 3600000) return Math.floor(diff / 60000) + ' min';
    if (diff < 86400000) return timeShort(value);
    if (diff < 604800000) return date.toLocaleDateString('es-UY', { weekday: 'short' });
    return date.toLocaleDateString('es-UY', { day: '2-digit', month: '2-digit' });
  }

  function linkify(text) {
    const escaped = esc(text);
    return escaped.replace(/(https?:\/\/[^\s<]+)/gi, function (url) {
      const clean = url.replace(/[),.;!?]+$/, '');
      const tail = url.slice(clean.length);
      return '<a href="' + clean + '" target="_blank" rel="noopener noreferrer">' + clean + '</a>' + tail;
    });
  }

  function messagePreview(message) {
    if (!message) return '';
    if (message.kind === 'product' && message.product) return 'Producto: ' + message.product.name;
    if (message.kind === 'call' && message.call) {
      const status = message.call.status;
      const suffix = status === 'ended'
        ? ' · ' + durationLabel(message.call.duration)
        : (status === 'declined' ? ' · rechazada' : (status === 'missed' ? ' · perdida' : (status === 'cancelled' ? ' · cancelada' : '')));
      return (message.call.kind === 'video' ? 'Videollamada' : 'Llamada de voz') + suffix;
    }
    const media = Array.isArray(message.media) ? message.media : [];
    if (media.length) {
      const images = media.filter(function (item) { return item.type === 'image'; }).length;
      const videos = media.filter(function (item) { return item.type === 'video'; }).length;
      const bits = [];
      if (images) bits.push(images + (images === 1 ? ' foto' : ' fotos'));
      if (videos) bits.push(videos + (videos === 1 ? ' video' : ' videos'));
      return message.body ? bits.join(' · ') + ' — ' + message.body : bits.join(' · ');
    }
    return message.body || '';
  }

  function durationLabel(seconds) {
    const total = Math.max(0, Number(seconds) || 0);
    const mins = Math.floor(total / 60);
    const secs = total % 60;
    return mins + ':' + String(secs).padStart(2, '0');
  }

  function toast(message, variant) {
    UI.toast(message, variant || 'info');
  }

  function isMobile() { return window.matchMedia && window.matchMedia('(max-width: 720px)').matches; }

  /* --------------------------------- audio --------------------------------- */

  function ensureAudio() {
    if (!state.sound) return null;
    try {
      if (!state.audioCtx) {
        const Ctx = window.AudioContext || window.webkitAudioContext;
        if (!Ctx) return null;
        state.audioCtx = new Ctx();
      }
      if (state.audioCtx.state === 'suspended') state.audioCtx.resume().catch(function () {});
      return state.audioCtx;
    } catch (error) { return null; }
  }

  function tone(freq, duration, delay, volume) {
    const ctx = ensureAudio();
    if (!ctx) return;
    const start = ctx.currentTime + (delay || 0);
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.value = freq;
    gain.gain.setValueAtTime(0.0001, start);
    gain.gain.exponentialRampToValueAtTime(volume || 0.05, start + 0.015);
    gain.gain.exponentialRampToValueAtTime(0.0001, start + duration);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(start);
    osc.stop(start + duration + 0.02);
  }

  function playPop() {
    tone(880, 0.1, 0, 0.045);
    tone(1320, 0.12, 0.09, 0.035);
  }

  function playSent() {
    tone(660, 0.06, 0, 0.025);
  }

  function startRingtone() {
    stopRingtone();
    const ring = function () {
      tone(760, 0.22, 0, 0.08);
      tone(620, 0.22, 0.28, 0.08);
      tone(760, 0.22, 0.56, 0.08);
    };
    ring();
    state.ringTimer = setInterval(ring, 2400);
  }

  function stopRingtone() {
    if (state.ringTimer) clearInterval(state.ringTimer);
    state.ringTimer = null;
  }

  function startRingback() {
    stopRingback();
    const ring = function () { tone(480, 0.35, 0, 0.03); };
    ring();
    state.ringbackTimer = setInterval(ring, 3000);
  }

  function stopRingback() {
    if (state.ringbackTimer) clearInterval(state.ringbackTimer);
    state.ringbackTimer = null;
  }

  /* --------------------------------- API ---------------------------------- */

  function apiUrl(path) {
    return (state.base || '') + path;
  }

  function apiFetch(path, options) {
    const opts = options || {};
    const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
    const token = authToken();
    if (token) headers.Authorization = 'Bearer ' + token;
    let body = opts.body;
    if (body && !(typeof FormData !== 'undefined' && body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(body);
    }
    const controller = new AbortController();
    const timeout = setTimeout(function () { controller.abort(); }, opts.timeout || 20000);
    return fetch(apiUrl(path), {
      method: opts.method || 'GET',
      headers: headers,
      body: body,
      signal: controller.signal,
      cache: 'no-store'
    }).then(function (response) {
      clearTimeout(timeout);
      return response.text().then(function (raw) {
        let data = null;
        if (raw) { try { data = JSON.parse(raw); } catch (error) { data = null; } }
        if (!response.ok) {
          const error = new Error((data && (data.error || data.message)) || 'El servidor respondió ' + response.status + '.');
          error.status = response.status;
          error.data = data;
          throw error;
        }
        return data;
      });
    }).catch(function (error) {
      clearTimeout(timeout);
      if (error.name === 'AbortError') {
        const timeoutError = new Error('El servidor tardó demasiado en responder.');
        timeoutError.offline = true;
        throw timeoutError;
      }
      if (error instanceof TypeError) {
        const offline = new Error('No pudimos conectar con el chat. Revisá la conexión.');
        offline.offline = true;
        throw offline;
      }
      throw error;
    });
  }

  function apiJson(method, path, payload) {
    return apiFetch(path, { method: method, body: payload });
  }

  /* ------------------------------- web push -------------------------------- */

  function pushSupported() {
    return 'Notification' in window && 'serviceWorker' in navigator && 'PushManager' in window;
  }

  function iosNeedsInstall() {
    const ua = String(navigator.userAgent || '');
    const ios = /iPad|iPhone|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
    if (!ios) return false;
    const standalone = navigator.standalone === true ||
      (typeof window.matchMedia === 'function' && window.matchMedia('(display-mode: standalone)').matches);
    return !standalone;
  }

  function pushKeyBytes(base64) {
    const padding = '='.repeat((4 - (base64.length % 4)) % 4);
    const raw = atob((base64 + padding).replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i);
    return bytes;
  }

  function registerChatWorker() {
    if (!('serviceWorker' in navigator)) return Promise.resolve(null);
    if (state.swRegistration) return Promise.resolve(state.swRegistration);
    return navigator.serviceWorker.register('sw.js', { scope: './' }).then(function (registration) {
      state.swRegistration = registration;
      if (registration.active) return registration;
      // El registro existe antes de que el worker quede activo; esperamos para
      // poder suscribirnos al push sin el error "no active Service Worker".
      return navigator.serviceWorker.ready.then(function () { return registration; });
    }).catch(function () { return null; });
  }

  function pushPublicKey() {
    if (state.pushKey) return Promise.resolve(state.pushKey);
    return apiFetch('/push/key', { timeout: 10000 }).then(function (data) {
      state.pushKey = data && data.publicKey ? data.publicKey : '';
      return state.pushKey;
    });
  }

  function subscribePush() {
    if (!pushSupported() || !state.notifications) return Promise.resolve(false);
    const token = (state.pushToken || 0) + 1;
    state.pushToken = token;
    const stale = function () { return token !== state.pushToken || !state.notifications; };
    return registerChatWorker().then(function (registration) {
      if (!registration || stale()) return false;
      return pushPublicKey().then(function (key) {
        if (!key || stale()) return false;
        return registration.pushManager.getSubscription().then(function (existing) {
          if (existing) return existing;
          return registration.pushManager.subscribe({
            userVisibleOnly: true,
            applicationServerKey: pushKeyBytes(key)
          });
        }).then(function (subscription) {
          if (!subscription) return false;
          const staleCleanup = function () {
            // Si sigue activo, otro intento más nuevo se va a encargar de la
            // suscripción: no la damos de baja desde acá.
            if (state.notifications) return Promise.resolve(false);
            return subscription.unsubscribe().catch(function () {}).then(function () { return false; });
          };
          if (stale()) return staleCleanup();
          return apiJson('POST', '/push/subscribe', { subscription: subscription.toJSON() }).then(function () {
            if (stale()) return staleCleanup();
            state.pushActive = true;
            return true;
          });
        });
      });
    }).catch(function (error) {
      console.warn('[chat] push subscribe:', error && error.message ? error.message : error);
      state.pushActive = false;
      return false;
    });
  }

  function unsubscribePush() {
    const token = (state.pushToken || 0) + 1;
    state.pushToken = token;
    state.pushActive = false;
    if (!pushSupported()) return Promise.resolve();
    return registerChatWorker().then(function (registration) {
      if (!registration) return null;
      return registration.pushManager.getSubscription();
    }).then(function (subscription) {
      if (!subscription || token !== state.pushToken) return null;
      return apiJson('POST', '/push/unsubscribe', { endpoint: subscription.endpoint })
        .catch(function () {})
        .then(function () {
          if (token !== state.pushToken) return null;
          return subscription.unsubscribe().catch(function () {});
        })
        .then(function () { if (token === state.pushToken) state.pushActive = false; });
    }).catch(function () { if (token === state.pushToken) state.pushActive = false; });
  }

  function pushActorReady() {
    if (state.mode === 'admin') return Boolean(Api.getToken && Api.getToken());
    return Boolean(visitorToken());
  }

  function syncPushSubscription() {
    if (!state.notifications) { state.pushActive = false; return Promise.resolve(false); }
    // La suscripción del navegador es única por endpoint. Si el visitante
    // todavía no tiene sesión, esperamos a que /session le asigne su UUID
    // para no dejarla atada a un visitante anterior (o sin visitante).
    if (!pushActorReady()) { state.pushActive = false; return Promise.resolve(false); }
    return subscribePush();
  }

  function detectBase() {
    if (Object.prototype.hasOwnProperty.call(window, 'TP_CHAT_BASE')) {
      return Promise.resolve(String(window.TP_CHAT_BASE || '').replace(/\/+$/, ''));
    }
    if (window.location.protocol === 'file:') {
      return Promise.resolve((Api.base || '') + '/turbopoder/chat');
    }
    const fallback = (Api.base || '') + '/turbopoder/chat';
    const host = String(location.hostname || '').toLowerCase();
    const localHost = host === 'localhost' || host === '127.0.0.1' || host === '::1' ||
      host === '[::1]' || /\.local$/.test(host) ||
      /^10\./.test(host) || /^192\.168\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host);
    // En producción el chat vive en /turbopoder/chat. Solo en local probamos
    // /chat para no generar un 404 innecesario en cada visita al sitio real.
    if (!localHost) return Promise.resolve(fallback);
    return new Promise(function (resolve) {
      const controller = new AbortController();
      const timer = setTimeout(function () { controller.abort(); }, 1400);
      fetch('/chat/health', { cache: 'no-store', signal: controller.signal })
        .then(function (response) { return response.ok ? response.json() : null; })
        .then(function (data) {
          clearTimeout(timer);
          resolve(data && data.ok ? '/chat' : fallback);
        })
        .catch(function () {
          clearTimeout(timer);
          resolve(fallback);
        });
    });
  }

  /* ------------------------------- sesión --------------------------------- */

  function saveVisitor(token, visitor) {
    if (token) storeSet(STORE.token, token);
    if (visitor) { writeJson(STORE.visitor, visitor); state.visitor = visitor; }
  }

  function clearVisitor() {
    storeRemove(STORE.token);
    storeRemove(STORE.visitor);
    storeRemove(STORE.thread);
    state.visitor = null;
    state.pushActive = false;
  }

  function applyAccount(user) {
    const nextMode = user && user.isAdmin ? 'admin' : 'visitor';
    if (nextMode === state.mode && state.booted) return;
    switchMode(nextMode, user);
  }

  function switchMode(mode, user) {
    const changed = state.mode !== mode;
    state.mode = mode;
    state.admin = mode === 'admin' ? (user || Api.getUser()) : null;
    if (!changed) return;
    state.pushActive = false;
    state.threads = [];
    state.messages = [];
    state.activeThreadId = null;
    state.unread = 0;
    state.view = mode === 'admin' ? 'inbox' : 'home';
    state.error = '';
    state.typing = {};
    disconnectStream();
    if (!state.baseResolved) return;
    bootMode();
  }

  function bootMode() {
    if (state.mode === 'admin') {
      if (!Api.getToken()) { state.error = 'Entrá al panel para responder los mensajes.'; render(); return; }
      connectStream();
      loadThreads().catch(function (error) { state.error = error.message; render(); });
      if (state.notifications) syncPushSubscription();
    } else {
      if (!visitorToken()) { state.view = 'home'; render(); return; }
      apiFetch('/session').then(function (data) {
        state.visitor = data.visitor;
        writeJson(STORE.visitor, data.visitor);
        state.adminOnline = Boolean(data.adminOnline);
        if (data.thread) {
          state.activeThreadId = data.thread.id;
          storeSet(STORE.thread, data.thread.id);
        }
        if (state.notifications) syncPushSubscription();
        connectStream();
        return loadThreads();
      }).then(function () {
        if (state.activeThreadId) return loadMessages(state.activeThreadId, true);
      }).catch(function (error) {
        if (error.status === 401) {
          clearVisitor();
          state.view = 'home';
        } else {
          state.error = error.message;
        }
        render();
      });
    }
  }

  /* -------------------------------- SSE ----------------------------------- */

  function disconnectStream() {
    if (state.reconnectTimer) clearTimeout(state.reconnectTimer);
    state.reconnectTimer = null;
    if (state.stream) {
      try { state.stream.close(); } catch (error) {}
      state.stream = null;
    }
    state.streamOpen = false;
  }

  function scheduleReconnect() {
    if (state.reconnectTimer) return;
    const delay = Math.min(30000, 1500 * Math.pow(1.6, Math.min(6, state.streamRetry)));
    state.streamRetry += 1;
    state.reconnectTimer = setTimeout(function () {
      state.reconnectTimer = null;
      connectStream();
    }, delay);
  }

  function connectStream() {
    const token = authToken();
    if (!token || !state.baseResolved) return;
    disconnectStream();
    if (typeof EventSource === 'undefined') {
      state.error = 'Este navegador no soporta el chat en tiempo real.';
      render();
      return;
    }
    const url = apiUrl('/stream?token=' + encodeURIComponent(token) + '&_=' + Date.now());
    let source;
    try { source = new EventSource(url); } catch (error) { scheduleReconnect(); return; }
    state.stream = source;
    source.onopen = function () {
      state.streamOpen = true;
      state.streamRetry = 0;
      updateConnectionUi();
      if (state.booted) loadThreads().catch(function () {});
    };
    source.onerror = function () {
      state.streamOpen = false;
      updateConnectionUi();
      try { source.close(); } catch (error) {}
      if (state.stream === source) state.stream = null;
      scheduleReconnect();
    };
    ['ready', 'message', 'thread', 'typing', 'read', 'presence', 'call', 'ping'].forEach(function (eventName) {
      source.addEventListener(eventName, function (event) {
        let data = null;
        try { data = JSON.parse(event.data || '{}'); } catch (error) { data = null; }
        if (!data) return;
        handleStreamEvent(eventName, data);
      });
    });
  }

  function handleStreamEvent(type, data) {
    if (type === 'ping') { state.streamOpen = true; return; }
    if (type === 'ready') {
      state.streamOpen = true;
      if (typeof data.adminOnline === 'boolean') state.adminOnline = data.adminOnline;
      if (typeof data.unread === 'number') state.unread = data.unread;
      if (Array.isArray(data.threads)) {
        data.threads.forEach(function (thread) { upsertThread(thread, true); });
      }
      updateConnectionUi();
      updateBadges();
      syncActiveCall();
      return;
    }
    if (type === 'message') { onIncomingMessage(data); return; }
    if (type === 'thread') { onThreadEvent(data); return; }
    if (type === 'typing') { onTypingEvent(data); return; }
    if (type === 'read') { onReadEvent(data); return; }
    if (type === 'presence') { onPresenceEvent(data); return; }
    if (type === 'call') { onCallEvent(data); return; }
  }

  function updateConnectionUi() {
    const node = document.getElementById('chatConnection');
    if (node) {
      node.classList.toggle('is-on', state.streamOpen);
      node.classList.toggle('is-off', !state.streamOpen && Boolean(authToken()));
      node.innerHTML = '<i></i>' + (state.streamOpen ? 'En vivo' : (authToken() ? 'Reconectando' : 'Sin sesión'));
    }
  }

  /* ----------------------------- notificaciones ---------------------------- */

  function showBrowserNotification(title, options, threadId) {
    const opts = Object.assign({ silent: true }, options || {});
    opts.icon = new URL('icon-192.png', window.location.href).href;
    const target = threadId ? String(threadId) : '';
    const fallback = function () {
      try {
        const notification = new Notification(title, opts);
        notification.onclick = function () {
          window.focus();
          if (target) open({ view: 'thread', threadId: target });
          notification.close();
        };
      } catch (error) {}
    };
    if (state.pushActive && state.swRegistration && typeof state.swRegistration.showNotification === 'function') {
      opts.data = { threadId: target, url: window.location.pathname + (target ? '?chat=' + encodeURIComponent(target) : '') };
      state.swRegistration.showNotification(title, opts).catch(fallback);
      return;
    }
    fallback();
  }

  function notifyMessage(thread, message) {
    if (!thread || !message) return;
    if (message.senderRole === role()) return;
    if (state.notified[message.id]) return;
    // Si recién avisamos del chat nuevo, no repetimos el aviso con el primer
    // mensaje: al admin le alcanza con una sola notificación.
    const threadNoticeAt = Number(state.notified['thread-' + thread.id]) || 0;
    if (threadNoticeAt && Date.now() - threadNoticeAt < 15000) return;
    state.notified[message.id] = Date.now();
    const keys = Object.keys(state.notified);
    if (keys.length > 200) keys.slice(0, 100).forEach(function (key) { delete state.notified[key]; });

    const title = state.mode === 'admin' ? (thread.visitorName || 'Visitante') : 'Rincón Turbopoder';
    const preview = truncate(messagePreview(message), 120) || 'Nuevo mensaje';
    playPop();
    const shouldBrowser = state.notifications && (document.hidden || !state.open || state.activeThreadId !== thread.id);
    // Si la página está en segundo plano y el push está activo, el aviso lo
    // muestra el service worker aunque el SSE siga conectado: así no se
    // pierde en móviles que suspenden la pestaña.
    const pushWillNotify = document.hidden && state.pushActive;
    if (shouldBrowser && !pushWillNotify && 'Notification' in window && Notification.permission === 'granted') {
      showBrowserNotification(title, {
        body: preview,
        tag: 'tp-chat-' + thread.id
      }, thread.id);
    }
    if (!document.hidden && (!state.open || state.activeThreadId !== thread.id)) {
      UI.toast(title + ': ' + preview, 'info');
    }
  }

  function notifyNewThread(thread) {
    if (state.mode !== 'admin' || !thread) return;
    if (state.notified['thread-' + thread.id]) return;
    state.notified['thread-' + thread.id] = Date.now();
    playPop();
    const title = 'Nuevo chat de ' + (thread.visitorName || 'un visitante');
    const body = thread.product && thread.product.name
      ? 'Consulta por ' + thread.product.name
      : (thread.lastMessagePreview || 'Quiere hablar con el administrador.');
    if (state.notifications && !(document.hidden && state.pushActive) && 'Notification' in window && Notification.permission === 'granted') {
      showBrowserNotification(title, { body: body, tag: 'tp-thread-' + thread.id }, thread.id);
    }
    if (!document.hidden) UI.toast(title + '. ' + body, 'info');
  }

  function announcePushState(ok) {
    if (!state.notifications) return;
    if (ok) {
      toast('Listo: te avisamos aunque cierres la página.', 'success');
      return;
    }
    if (!pushActorReady()) {
      toast('Avisos activados. Empezá el chat para recibirlos aunque cierres la página.', 'success');
      return;
    }
    toast('Avisos activados en esta pestaña.', 'success');
  }

  function requestNotifications() {
    if (!('Notification' in window)) {
      toast(iosNeedsInstall()
        ? 'En iPhone, agregá el sitio a la pantalla de inicio para recibir avisos.'
        : 'Este navegador no soporta notificaciones.', 'error');
      return;
    }
    if (Notification.permission === 'granted') {
      state.notifications = !state.notifications;
      storeSet(STORE.notify, state.notifications ? '1' : '0');
      renderHeader();
      if (state.notifications) {
        hideNotifyBanner();
        syncPushSubscription().then(announcePushState);
      } else {
        unsubscribePush();
        toast('Notificaciones silenciadas.', 'success');
      }
      return;
    }
    if (Notification.permission === 'denied') {
      toast('El navegador bloqueó las notificaciones. Habilitalas desde el candado del sitio.', 'error');
      return;
    }
    Notification.requestPermission().then(function (permission) {
      state.notifications = permission === 'granted';
      storeSet(STORE.notify, state.notifications ? '1' : '0');
      renderHeader();
      if (state.notifications) hideNotifyBanner();
      if (state.notifications) {
        syncPushSubscription().then(announcePushState);
        playPop();
      } else {
        toast('No se activaron las notificaciones.', 'info');
      }
    }).catch(function () {});
  }

  function toggleSound() {
    state.sound = !state.sound;
    storeSet(STORE.sound, state.sound ? '1' : '0');
    if (state.sound) playPop();
    renderHeader();
  }

  function updateBadges() {
    let unread = 0;
    if (state.mode === 'admin') {
      unread = state.threads.reduce(function (sum, thread) { return sum + (Number(thread.adminUnread) || 0); }, 0);
    } else {
      unread = state.threads.reduce(function (sum, thread) { return sum + (Number(thread.visitorUnread) || 0); }, 0);
    }
    state.unread = unread;

    const badge = document.getElementById('chatFabBadge');
    if (badge) {
      badge.textContent = unread > 99 ? '99+' : String(unread);
      badge.hidden = unread === 0;
    }
    const fab = document.getElementById('chatFab');
    if (fab) fab.classList.toggle('has-unread', unread > 0 && !state.open);

    const count = document.getElementById('chatCount');
    if (count) {
      count.textContent = unread > 99 ? '99+' : String(unread);
      count.hidden = unread === 0;
    }
    const adminCount = document.getElementById('adminChatUnread');
    if (adminCount) {
      adminCount.textContent = unread ? String(unread) : '';
      adminCount.hidden = unread === 0;
    }
    const dot = document.getElementById('chatFabDot');
    if (dot) dot.hidden = !(unread > 0 && !state.open);

    updateTitle(unread);
    window.dispatchEvent(new CustomEvent('tp:chat-unread', { detail: { count: unread } }));
  }

  function updateTitle(unread) {
    if (!state.titleBase) state.titleBase = document.title;
    document.title = unread > 0 ? '(' + unread + ') ' + state.titleBase : state.titleBase;
    updateFavicon(unread);
  }

  function updateFavicon(unread) {
    try {
      const link = document.querySelector('link[rel="icon"]');
      if (!link) return;
      if (!state.faviconBase) state.faviconBase = link.getAttribute('href') || '';
      if (unread <= 0) {
        if (state.faviconBase) link.setAttribute('href', state.faviconBase);
        return;
      }
      const canvas = document.createElement('canvas');
      canvas.width = 64; canvas.height = 64;
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = '#d9ff3c';
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(2, 2, 60, 60, 16); else ctx.rect(2, 2, 60, 60);
      ctx.fill();
      ctx.fillStyle = '#0a0a0f';
      ctx.font = 'bold 34px system-ui, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('⚡', 32, 34);
      ctx.fillStyle = '#ff3d8b';
      ctx.beginPath();
      ctx.arc(49, 15, 13, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = '#fff';
      ctx.font = 'bold 15px system-ui, sans-serif';
      ctx.fillText(unread > 9 ? '9+' : String(unread), 49, 16);
      link.setAttribute('href', canvas.toDataURL('image/png'));
    } catch (error) {}
  }

  /* ------------------------------ inicialización --------------------------- */

  function init() {
    state.sound = storeGet(STORE.sound, '1') !== '0';
    state.notifications = storeGet(STORE.notify, '0') === '1' && 'Notification' in window && Notification.permission === 'granted';
    state.titleBase = document.title;
    const favicon = document.querySelector('link[rel="icon"]');
    if (favicon) state.faviconBase = favicon.getAttribute('href') || '';
    bindGlobal();
    resolveAccount().then(function (user) {
      state.mode = user && user.isAdmin ? 'admin' : 'visitor';
      state.admin = state.mode === 'admin' ? user : null;
      state.view = state.mode === 'admin' ? 'inbox' : 'home';
      return detectBase();
    }).then(function (base) {
      state.base = base;
      state.baseResolved = true;
      state.booted = true;
      loadMeta();
      render();
      bootMode();
      consumeChatLink();
    }).catch(function () {
      state.base = (Api.base || '') + '/turbopoder/chat';
      state.baseResolved = true;
      state.booted = true;
      render();
      bootMode();
    });
  }

  function consumeChatLink() {
    let target = '';
    try {
      const params = new URLSearchParams(window.location.search);
      target = params.get('chat') || '';
      if (!target) return;
      params.delete('chat');
      const query = params.toString();
      window.history.replaceState(null, '', window.location.pathname + (query ? '?' + query : '') + window.location.hash);
    } catch (error) { return; }
    if (target === 'inbox') open({ view: 'inbox' });
    else open({ view: 'thread', threadId: target });
  }

  function loadMeta() {
    apiFetch('/meta', { timeout: 8000 }).then(function (data) {
      if (data && Array.isArray(data.iceServers) && data.iceServers.length) {
        state.iceServers = data.iceServers;
      }
    }).catch(function () {});
  }

  function resolveAccount() {
    const cached = Api.getUser ? Api.getUser() : null;
    if (cached && cached.isAdmin) return Promise.resolve(cached);
    if (!Api.getToken || !Api.getToken()) return Promise.resolve(null);
    return Api.me().then(function (data) {
      if (!data || !data.isAdmin) return null;
      const user = Object.assign({}, data.user, { isAdmin: true, isOwner: Boolean(data.isOwner) });
      Api.setSession(Api.getToken(), user);
      return user;
    }).catch(function () { return null; });
  }

  function bindGlobal() {
    document.addEventListener('click', function (event) {
      const openTrigger = event.target.closest('[data-chat-open]');
      if (openTrigger) {
        event.preventDefault();
        const view = openTrigger.getAttribute('data-chat-open') || 'auto';
        open({ view: view });
        return;
      }
      if (event.target.closest('#chatFab') || event.target.closest('#chatBtn')) {
        event.preventDefault();
        toggle();
      }
    });
    window.addEventListener('tp:account', function (event) {
      const user = event.detail && event.detail.user;
      applyAccount(user);
    });
    window.addEventListener('storage', function (event) {
      if (event.key === STORE.token) {
        if (state.mode === 'visitor') bootMode();
      }
    });
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.addEventListener('message', function (event) {
        const data = event.data || {};
        if (data.type !== 'tp-chat-open') return;
        open(data.threadId ? { view: 'thread', threadId: String(data.threadId) } : { view: 'inbox' });
      });
    }
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden && state.open && state.activeThreadId) markRead();
      if (!document.hidden && !state.call && !state.incomingCall) syncActiveCall();
    });
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') {
        if (state.lightbox) { closeLightbox(); return; }
        if (state.productPickerOpen || document.getElementById('chatPickerList')) { closeProductPicker(); return; }
        if (state.open) { close(); }
      }
      if (event.key === 'Tab' && state.open) trapFocus(event);
    });
  }

  function trapFocus(event) {
    const panel = document.querySelector('.chat-panel');
    if (!panel) return;
    const focusables = Array.prototype.slice.call(panel.querySelectorAll('button:not([disabled]), a[href], input:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')).filter(function (node) {
      return node.offsetParent !== null;
    });
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
  }

  /* ------------------------------ datos y estado --------------------------- */

  function sortThreads() {
    state.threads.sort(function (a, b) {
      const ta = new Date(a.lastMessageAt || a.createdAt || 0).getTime();
      const tb = new Date(b.lastMessageAt || b.createdAt || 0).getTime();
      return tb - ta;
    });
  }

  function upsertThread(thread, silent) {
    if (!thread || !thread.id) return;
    const index = state.threads.findIndex(function (item) { return item.id === thread.id; });
    const wasKnown = index !== -1;
    if (wasKnown) state.threads[index] = Object.assign({}, state.threads[index], thread);
    else state.threads.unshift(thread);
    sortThreads();
    if (!wasKnown && state.mode === 'admin' && state.booted && !silent) notifyNewThread(thread);
    updateBadges();
    if (state.open) {
      renderInboxList();
      if (state.mode === 'admin' && state.activeThreadId === thread.id && state.view === 'thread') {
        renderHeader();
      }
    }
  }

  function loadThreads() {
    if (!authToken()) {
      state.threads = [];
      updateBadges();
      return Promise.resolve();
    }
    return apiFetch('/threads?status=all').then(function (data) {
      const list = (data && Array.isArray(data.threads)) ? data.threads : [];
      state.threads = list;
      sortThreads();
      if (state.mode === 'visitor') {
        const saved = storeGet(STORE.thread, '');
        let thread = state.activeThreadId ? threadById(state.activeThreadId) : null;
        if (!thread) thread = list.find(function (item) { return item.id === saved; }) || list.find(function (item) { return item.status === 'open'; }) || list[0] || null;
        state.activeThreadId = thread ? thread.id : null;
        if (thread) storeSet(STORE.thread, thread.id);
      }
      updateBadges();
      if (state.open) {
        renderInbox();
        renderMain();
      }
    });
  }

  function loadMessages(threadId, replace) {
    if (!threadId) return Promise.resolve();
    const params = new URLSearchParams();
    params.set('limit', '40');
    if (!replace && state.oldest) params.set('before', state.oldest);
    state.loading = true;
    if (state.open && replace) renderMain();
    return apiFetch('/threads/' + encodeURIComponent(threadId) + '/messages?' + params.toString()).then(function (data) {
      const list = (data && Array.isArray(data.messages)) ? data.messages : [];
      if (replace) {
        state.messages = list;
        state.oldest = list.length ? list[0].createdAt : '';
      } else {
        const seen = {};
        state.messages.forEach(function (message) { seen[message.id] = true; });
        state.messages = list.filter(function (message) { return !seen[message.id]; }).concat(state.messages);
        state.oldest = state.messages.length ? state.messages[0].createdAt : '';
      }
      state.hasMore = Boolean(data && data.hasMore);
      state.loading = false;
      state.error = '';
      sortMessages();
      if (replace) {
        setTimeout(function () { scrollMessages(true); }, 30);
      }
      if (state.open) { renderMain(); }
      markRead();
    }).catch(function (error) {
      state.loading = false;
      state.error = error.message;
      if (state.open) renderMain();
      throw error;
    });
  }

  function sortMessages() {
    state.messages.sort(function (a, b) {
      const ta = new Date(a.createdAt || 0).getTime();
      const tb = new Date(b.createdAt || 0).getTime();
      if (ta !== tb) return ta - tb;
      return String(a.id).localeCompare(String(b.id));
    });
  }

  function markRead() {
    if (!state.open || document.hidden) return;
    const thread = activeThread();
    if (!thread || !state.activeThreadId) return;
    if (Date.now() - state.lastReadAt < 900) return;
    state.lastReadAt = Date.now();
    thread.visitorUnread = state.mode === 'visitor' ? 0 : thread.visitorUnread;
    thread.adminUnread = state.mode === 'admin' ? 0 : thread.adminUnread;
    updateBadges();
    apiJson('POST', '/threads/' + encodeURIComponent(state.activeThreadId) + '/read', {}).catch(function () {});
  }

  function onIncomingMessage(data) {
    const thread = data && data.thread;
    const message = data && data.message;
    if (!thread || !message) return;
    const wasKnown = Boolean(threadById(thread.id));
    upsertThread(thread, true);
    if (!wasKnown && state.mode === 'admin') notifyNewThread(thread);

    if (message.clientId) {
      state.messages = state.messages.filter(function (item) { return !(item.pending && item.clientId === message.clientId); });
    }
    if (state.activeThreadId === thread.id) {
      const exists = state.messages.some(function (item) { return item.id === message.id; });
      if (!exists) state.messages.push(message);
      sortMessages();
      if (state.open) {
        renderMessages();
        if (message.senderRole !== role()) {
          scrollMessages(true);
          markRead();
        } else {
          scrollMessages(true);
        }
      } else if (message.senderRole !== role()) {
        // El panel puede estar cerrado con el hilo activo: igual hay que
        // avisar (sonido, notificación y badge) de que llegó un mensaje.
        notifyMessage(thread, message);
      }
    } else if (message.senderRole !== role() && (wasKnown || state.mode !== 'admin')) {
      notifyMessage(thread, message);
    }
    updateBadges();
  }

  function onThreadEvent(data) {
    const thread = data.thread || data;
    if (!thread || !thread.id) return;
    upsertThread(thread);
    if (state.activeThreadId === thread.id && state.open) {
      // El estado del hilo cambia el banner del compositor (archivado /
      // reabierto), así que hay que volver a pintar el panel completo.
      renderMain();
      renderInboxList();
    }
  }

  function onTypingEvent(data) {
    if (!data || !data.threadId) return;
    if (data.role === role()) return;
    if (state.typingTimers[data.threadId]) clearTimeout(state.typingTimers[data.threadId]);
    if (data.typing === false) {
      delete state.typing[data.threadId];
    } else {
      state.typing[data.threadId] = { role: data.role, name: data.name || '', at: Date.now() };
      state.typingTimers[data.threadId] = setTimeout(function () {
        delete state.typing[data.threadId];
        if (state.activeThreadId === data.threadId) renderTyping();
        renderInboxList();
      }, 4200);
    }
    if (state.activeThreadId === data.threadId) {
      renderHeader();
      renderTyping();
    }
    renderInboxList();
  }

  function onReadEvent(data) {
    if (!data || !data.threadId) return;
    if (data.role === role()) return;
    if (state.activeThreadId === data.threadId) {
      state.messages.forEach(function (message) {
        if (message.senderRole === role() && !message.readAt) message.readAt = data.at || new Date().toISOString();
      });
      renderMessages();
    }
    const thread = threadById(data.threadId);
    if (thread && state.mode === 'admin') thread.adminUnread = 0;
    if (thread && state.mode === 'visitor') thread.visitorUnread = 0;
    updateBadges();
    renderInboxList();
  }

  function onPresenceEvent(data) {
    if (!data) return;
    if (data.role === 'admin') {
      state.adminOnline = Boolean(data.online);
      renderHeader();
      return;
    }
    if (data.role === 'visitor' && data.visitorId) {
      state.threads.forEach(function (thread) {
        if (thread.visitorId === data.visitorId) thread.online = Boolean(data.online);
      });
      if (state.activeThreadId && activeThread() && activeThread().visitorId === data.visitorId) renderHeader();
      renderInboxList();
    }
  }

  function typingInActive() {
    if (!state.activeThreadId) return null;
    return state.typing[state.activeThreadId] || null;
  }

  /* --------------------------------- render -------------------------------- */

  function render() {
    renderShell();
    if (!state.open) {
      updateBadges();
      return;
    }
    renderInbox();
    renderMain();
    updateBadges();
    updateConnectionUi();
    updateNotifyButtons();
  }

  function renderShell() {
    const root = document.getElementById('chatRoot');
    if (!root) return;
    if (!document.getElementById('chatShell')) {
      root.innerHTML =
        '<div class="chat-shell" id="chatShell" aria-hidden="true">' +
          '<div class="chat-scrim" data-chat-close></div>' +
          '<section class="chat-panel" id="chatPanel" role="dialog" aria-modal="true" aria-label="Mensajes">' +
            '<div class="chat-layout">' +
              '<aside class="chat-inbox" id="chatInbox" hidden></aside>' +
              '<section class="chat-main" id="chatMain"></section>' +
            '</div>' +
          '</section>' +
        '</div>' +
        '<div id="chatCallRoot"></div>' +
        '<div id="chatLightboxRoot"></div>';
      bindPanelEvents();
    }
    const shell = document.getElementById('chatShell');
    const panel = document.getElementById('chatPanel');
    if (!shell || !panel) return;
    shell.classList.toggle('is-open', state.open);
    shell.setAttribute('aria-hidden', state.open ? 'false' : 'true');
    panel.classList.toggle('is-admin', state.mode === 'admin');
    panel.classList.toggle('is-solo', state.mode !== 'admin');
    panel.classList.toggle('is-thread', state.view === 'thread' && state.mode === 'admin');
    document.body.classList.toggle('chat-open', state.open);
  }

  function open(options) {
    const opts = options || {};
    if (!state.baseResolved) {
      detectBase().then(function (base) {
        state.base = base; state.baseResolved = true; state.booted = true;
        open(opts);
      });
      return;
    }
    if (opts.product) setPendingProduct(opts.product);
    if (state.mode === 'admin') {
      if (!Api.getToken()) {
        state.error = 'Entrá al panel de administración para ver los mensajes.';
        state.open = true;
        render();
        return;
      }
      if (opts.threadId) {
        state.view = 'thread';
        state.activeThreadId = opts.threadId;
      } else if (opts.view === 'inbox') {
        state.view = 'inbox';
      } else if (state.view === 'home') {
        state.view = state.activeThreadId ? 'thread' : 'inbox';
      }
      loadThreads().catch(function () {});
      if (state.activeThreadId) loadMessages(state.activeThreadId, true).catch(function () {});
    } else {
      if (opts.threadId) {
        state.view = 'thread';
        state.activeThreadId = opts.threadId;
        loadMessages(opts.threadId, true).catch(function () {});
      } else if (state.activeThreadId) {
        state.view = 'thread';
        loadMessages(state.activeThreadId, true).catch(function () {});
      } else {
        state.view = 'home';
      }
    }
    if (!state.open) state.focusBeforeOpen = document.activeElement;
    state.open = true;
    state.error = '';
    render();
    syncActiveCall();
    setTimeout(function () {
      const panel = document.getElementById('chatPanel');
      if (panel) {
        const focusable = panel.querySelector('#chatTextarea, #chatNameInput, button:not([disabled])');
        if (focusable) focusable.focus({ preventScroll: true });
      }
      scrollMessages(true);
    }, 80);
  }

  function close() {
    if (!state.open) return;
    state.open = false;
    state.emojiOpen = false;
    state.replyTo = null;
    render();
    const target = state.focusBeforeOpen;
    state.focusBeforeOpen = null;
    if (target && document.contains(target)) {
      try { target.focus({ preventScroll: true }); } catch (error) {}
    }
  }

  function toggle() {
    if (state.open) close(); else open({ view: state.mode === 'admin' ? 'inbox' : 'auto' });
  }

  function scrollMessages(forceBottom) {
    const box = document.getElementById('chatMessages');
    if (!box) return;
    if (forceBottom) box.scrollTop = box.scrollHeight;
    else {
      const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 90;
      if (nearBottom) box.scrollTop = box.scrollHeight;
    }
  }

  /* --------------------------------- bandeja ------------------------------- */

  function renderInbox() {
    const inbox = document.getElementById('chatInbox');
    if (!inbox) return;
    if (state.mode !== 'admin') {
      inbox.hidden = true;
      inbox.innerHTML = '';
      return;
    }
    inbox.hidden = false;
    if (!document.getElementById('chatInboxList')) {
      inbox.innerHTML =
        '<header class="chat-inbox-head">' +
          '<div class="chat-brand"><span class="chat-avatar is-brand">⚡</span><div><b>Mensajes</b><small>Rincón Turbopoder</small></div></div>' +
          '<div class="chat-head-actions">' +
            '<button class="chat-icon-btn" type="button" data-chat-notify title="Notificaciones">' + icon('bell', 18) + '</button>' +
            '<button class="chat-icon-btn" type="button" data-chat-close aria-label="Cerrar mensajes">' + icon('close', 18) + '</button>' +
          '</div>' +
        '</header>' +
        '<div class="chat-inbox-tools">' +
          '<label class="chat-search">' + icon('search', 15) +
            '<input id="chatSearchInput" type="search" placeholder="Buscar conversación…" autocomplete="off" value="' + esc(state.search) + '" />' +
          '</label>' +
          '<div class="chat-filters">' +
            filterButton('all', 'Todos') +
            filterButton('unread', 'Sin leer') +
            filterButton('open', 'Abiertos') +
            filterButton('archived', 'Archivados') +
          '</div>' +
          '<span class="chat-connection" id="chatConnection"><i></i>Conectando</span>' +
        '</div>' +
        '<div class="chat-inbox-list" id="chatInboxList"></div>';
    }
    renderInboxList();
    updateNotifyButtons();
  }

  function filterButton(value, label) {
    return '<button class="chat-filter' + (state.filter === value ? ' is-active' : '') + '" type="button" data-chat-filter="' + value + '">' + label + '</button>';
  }

  function filteredThreads() {
    const query = String(state.search || '').trim().toLowerCase();
    return state.threads.filter(function (thread) {
      if (state.filter === 'unread' && !(Number(thread.adminUnread) > 0)) return false;
      if (state.filter === 'open' && thread.status === 'archived') return false;
      if (state.filter === 'archived' && thread.status !== 'archived') return false;
      if (!query) return true;
      const haystack = [thread.visitorName, thread.visitorEmail, thread.lastMessagePreview, thread.product && thread.product.name].filter(Boolean).join(' ').toLowerCase();
      return haystack.indexOf(query) !== -1;
    });
  }

  function renderInboxList() {
    const list = document.getElementById('chatInboxList');
    if (!list) return;
    const threads = filteredThreads();
    if (!threads.length) {
      list.innerHTML = '<div class="chat-inbox-empty"><span>💬</span>' +
        (state.threads.length ? 'No hay conversaciones con ese filtro.' : 'Todavía no hay mensajes. Cuando un cliente escriba, aparece acá.') +
      '</div>';
      return;
    }
    list.innerHTML = threads.map(function (thread) {
      const typing = state.typing[thread.id];
      const preview = typing ? 'Escribiendo…' : (thread.lastMessagePreview || 'Nueva conversación');
      const active = thread.id === state.activeThreadId ? ' is-active' : '';
      const online = Boolean(thread.online);
      const unread = Number(thread.adminUnread) || 0;
      const tags = [];
      if (thread.product && thread.product.name) tags.push('<span class="chat-tag is-product">' + icon('tag', 10) + esc(truncate(thread.product.name, 22)) + '</span>');
      if (thread.status === 'archived') tags.push('<span class="chat-tag">Archivado</span>');
      return '<button class="chat-thread-item' + active + '" type="button" data-chat-thread="' + esc(thread.id) + '">' +
        '<span class="chat-avatar" style="--avatar:' + avatarColor(thread.visitorName) + '">' + esc(initials(thread.visitorName)) +
          '<span class="chat-online" style="background:' + (online ? 'var(--ok)' : 'var(--muted-2)') + '"></span>' +
        '</span>' +
        '<span class="chat-thread-copy">' +
          '<span class="chat-thread-top"><b>' + esc(thread.visitorName || 'Visitante') + '</b><time>' + esc(relativeTime(thread.lastMessageAt || thread.createdAt)) + '</time></span>' +
          '<span class="chat-thread-preview' + (typing ? ' is-typing' : '') + '">' + esc(preview) + '</span>' +
          '<span class="chat-thread-tags">' + tags.join('') + (unread ? '<span class="chat-unread">' + (unread > 99 ? '99+' : unread) + '</span>' : '') + '</span>' +
        '</span>' +
      '</button>';
    }).join('');
  }

  /* ---------------------------------- main --------------------------------- */

  function renderMain() {
    const main = document.getElementById('chatMain');
    if (!main) return;
    if (!state.baseResolved) {
      main.innerHTML = '<div class="chat-empty-thread"><span>⚡</span><b>Conectando el chat…</b><p>Estamos abriendo el canal con el rincón.</p></div>';
      return;
    }
    const active = document.activeElement;
    const wasComposer = active && active.id === 'chatTextarea';
    const selectionStart = wasComposer ? active.selectionStart : 0;
    const selectionEnd = wasComposer ? active.selectionEnd : 0;
    const box = document.getElementById('chatMessages');
    const scrollTop = box ? box.scrollTop : 0;
    const wasNearBottom = box ? (box.scrollHeight - box.scrollTop - box.clientHeight < 90) : true;

    if (state.mode === 'admin') {
      if (!Api.getToken()) {
        main.innerHTML = adminLoginHtml();
        return;
      }
      if (state.view === 'thread' && activeThread()) {
        const thread = activeThread();
        main.innerHTML =
          headerHtml(thread) +
          bannerHtml() +
          '<div class="chat-messages" id="chatMessages">' + messagesHtml() + '</div>' +
          composerHtml(thread);
      } else {
        main.innerHTML = adminPlaceholderHtml();
      }
    } else {
      const thread = activeThread();
      const hasSession = Boolean(state.visitor && visitorToken());
      let body;
      if (!hasSession) body = welcomeHtml();
      else if (!thread) body = welcomeHtml();
      else body = '<div class="chat-messages" id="chatMessages">' + messagesHtml() + '</div>';
      main.innerHTML =
        headerHtml(thread) +
        bannerHtml() +
        notifyBannerHtml() +
        body +
        (hasSession ? composerHtml(thread) : '');
    }

    restoreComposer(wasComposer, selectionStart, selectionEnd);
    updateNotifyButtons();
    const nextBox = document.getElementById('chatMessages');
    if (nextBox) {
      if (wasNearBottom) nextBox.scrollTop = nextBox.scrollHeight;
      else nextBox.scrollTop = scrollTop;
    }
  }

  function restoreComposer(wasFocused, start, end) {
    const textarea = document.getElementById('chatTextarea');
    if (!textarea) return;
    textarea.value = state.draft || '';
    autoGrow(textarea);
    if (wasFocused) {
      textarea.focus({ preventScroll: true });
      try { textarea.setSelectionRange(start, end); } catch (error) {}
    }
  }

  function autoGrow(textarea) {
    if (!textarea) return;
    textarea.style.height = 'auto';
    textarea.style.height = Math.min(132, textarea.scrollHeight) + 'px';
  }

  function headerHtml(thread) {
    if (state.mode === 'admin') {
      if (state.view === 'thread' && thread) {
        const typing = state.typing[thread.id];
        const status = typing ? 'Escribiendo…' : (thread.online ? 'En línea' : 'Sin conexión');
        const statusClass = typing ? ' is-typing' : (thread.online ? ' is-online' : '');
        return '<header class="chat-main-head" id="chatMainHeader">' +
          '<button class="chat-icon-btn chat-back" type="button" data-chat-back aria-label="Volver a la bandeja">' + icon('arrowLeft', 18) + '</button>' +
          avatarHtml(thread.visitorName, thread.online, '') +
          '<div class="chat-peer"><b>' + esc(thread.visitorName || 'Visitante') + '</b><small id="chatPeerStatus" class="' + statusClass.trim() + '">' + esc(status) + '</small></div>' +
          '<div class="chat-head-actions">' +
            (thread.product && thread.product.id ? '<a class="chat-icon-btn" href="#/producto/' + Number(thread.product.id) + '" title="Ver producto" aria-label="Ver producto">' + icon('tag', 18) + '</a>' : '') +
            '<button class="chat-icon-btn" type="button" data-chat-call="audio" title="Llamada de voz" aria-label="Llamada de voz">' + icon('phone', 18) + '</button>' +
            '<button class="chat-icon-btn" type="button" data-chat-call="video" title="Videollamada" aria-label="Videollamada">' + icon('video', 18) + '</button>' +
            '<button class="chat-icon-btn" type="button" data-chat-archive="' + (thread.status === 'archived' ? 'open' : 'archive') + '" title="' + (thread.status === 'archived' ? 'Reabrir' : 'Archivar') + '" aria-label="' + (thread.status === 'archived' ? 'Reabrir conversación' : 'Archivar conversación') + '">' + icon('archive', 18) + '</button>' +
            '<button class="chat-icon-btn" type="button" data-chat-close aria-label="Cerrar mensajes">' + icon('close', 18) + '</button>' +
          '</div>' +
        '</header>';
      }
      return '<header class="chat-main-head" id="chatMainHeader">' +
        '<div class="chat-peer"><b>Mensajes</b><small>Bandeja del administrador</small></div>' +
        '<div class="chat-head-actions">' +
          '<button class="chat-icon-btn" type="button" data-chat-notify title="Notificaciones" aria-label="Notificaciones">' + icon('bell', 18) + '</button>' +
          '<button class="chat-icon-btn" type="button" data-chat-close aria-label="Cerrar mensajes">' + icon('close', 18) + '</button>' +
        '</div>' +
      '</header>';
    }

    const typing = typingInActive();
    const status = typing ? 'Escribiendo…' : (state.adminOnline ? 'En línea' : 'Te respondemos pronto');
    const statusClass = typing ? ' is-typing' : (state.adminOnline ? ' is-online' : '');
    const canCall = Boolean(state.visitor && visitorToken());
    return '<header class="chat-main-head" id="chatMainHeader">' +
      '<span class="chat-avatar is-brand">⚡</span>' +
      '<div class="chat-peer"><b>Rincón Turbopoder</b><small id="chatPeerStatus" class="' + statusClass.trim() + '">' + esc(status) + '</small></div>' +
      '<div class="chat-head-actions">' +
        (canCall ? '<button class="chat-icon-btn" type="button" data-chat-call="audio" title="Llamada de voz" aria-label="Llamada de voz">' + icon('phone', 18) + '</button>' +
        '<button class="chat-icon-btn" type="button" data-chat-call="video" title="Videollamada" aria-label="Videollamada">' + icon('video', 18) + '</button>' : '') +
        '<button class="chat-icon-btn" type="button" data-chat-notify title="Notificaciones" aria-label="Notificaciones">' + icon('bell', 18) + '</button>' +
        '<button class="chat-icon-btn" type="button" data-chat-close aria-label="Cerrar mensajes">' + icon('close', 18) + '</button>' +
      '</div>' +
    '</header>';
  }

  function renderHeader() {
    const header = document.getElementById('chatMainHeader');
    if (!header) return;
    const thread = activeThread();
    const wrapper = document.createElement('div');
    wrapper.innerHTML = headerHtml(thread);
    const next = wrapper.firstElementChild;
    if (next) header.replaceWith(next);
    updateNotifyButtons();
  }

  function bannerHtml() {
    if (!state.error) return '';
    return '<div class="chat-banner is-error">' + icon('spark', 15) +
      '<div><b>No pudimos completar eso.</b> ' + esc(state.error) + '</div>' +
      '<button type="button" data-chat-retry>Reintentar</button>' +
    '</div>';
  }

  function hideNotifyBanner() {
    document.querySelectorAll('.chat-banner').forEach(function (banner) {
      if (banner.querySelector('[data-chat-notify]')) banner.remove();
    });
  }

  function notifyBannerHtml() {
    if (state.notifications || !('Notification' in window) || Notification.permission === 'denied') return '';
    if (state.mode === 'admin' && !Api.getToken()) return '';
    const hiddenAt = Number(storeGet(STORE.banner, 0)) || 0;
    if (hiddenAt && Date.now() - hiddenAt < 3 * 24 * 60 * 60 * 1000) return '';
    return '<div class="chat-banner">' + icon('bell', 15) +
      '<div><b>No te pierdas la respuesta.</b> Activá los avisos y enterate aunque cierres la página.</div>' +
      '<button type="button" data-chat-notify>Activar</button>' +
      '<button type="button" class="chat-banner-x" data-chat-notify-dismiss aria-label="Ahora no" title="Ahora no">×</button>' +
    '</div>';
  }

  function adminLoginHtml() {
    return '<div class="chat-empty-thread">' +
      '<span>🔐</span><b>Entrá al panel</b>' +
      '<p>Para responder los mensajes necesitás una sesión de administración activa.</p>' +
      '<a class="btn btn-turbo btn-sm" href="#/admin" data-chat-close>Ir al panel</a>' +
    '</div>';
  }

  function adminPlaceholderHtml() {
    const unread = state.threads.reduce(function (sum, thread) { return sum + (Number(thread.adminUnread) || 0); }, 0);
    return '<div class="chat-empty-thread">' +
      '<span>💬</span><b>' + (unread ? unread + (unread === 1 ? ' mensaje sin leer' : ' mensajes sin leer') : 'Elegí una conversación') + '</b>' +
      '<p>' + (state.threads.length ? 'Abrí un chat de la lista para responder, mandar fotos o llamar al cliente.' : 'Cuando un cliente escriba, la conversación aparece en la bandeja.') + '</p>' +
      '<span class="chat-connection" id="chatConnection"><i></i>Conectando</span>' +
    '</div>';
  }

  /* ------------------------------- bienvenida ------------------------------- */

  function welcomeHtml() {
    const hasSession = Boolean(state.visitor && visitorToken());
    const quick = ['¿Hacen envíos?', '¿Tienen stock?', 'Quiero ver fotos', 'Tengo una duda general'];
    const product = state.pendingProduct;
    const asking = Boolean(product && !hasSession);
    return '<div class="chat-welcome">' +
      '<span class="chat-welcome-bolt">⚡</span>' +
      '<h2>' + (asking ? 'Preguntá por este producto' : hasSession ? 'Hola, ' + esc(state.visitor.name || 'vecino') + ' 👋' : 'Hablemos del rincón') + '</h2>' +
      '<p>' + (asking ? 'Dejanos tu nombre y te respondemos por acá.' : hasSession ? 'Contanos qué necesitás. Podés mandar fotos, videos o consultar por un producto.' : 'Preguntanos por un producto, stock, envíos o lo que se te ocurra. Te responde el administrador, sin vueltas.') + '</p>' +
      (product ? productContextHtml(product, true) : '') +
      (!product ? '<div class="chat-quick">' + quick.map(function (text) {
        return '<button type="button" data-chat-quick="' + esc(text) + '">' + esc(text) + '</button>';
      }).join('') + '</div>' : '') +
      (!hasSession ?
        '<form class="chat-name-form" id="chatNameForm">' +
          '<label>Tu nombre<input id="chatNameInput" name="name" maxlength="60" required placeholder="¿Cómo te llamás?" autocomplete="name" /></label>' +
          '<label>Email (opcional)<input id="chatEmailInput" name="email" type="email" maxlength="120" placeholder="Para responderte si no estás" autocomplete="email" /></label>' +
          '<button class="btn btn-turbo btn-block" type="submit">' + (asking ? 'Enviar consulta' : 'Empezar el chat') + ' ' + icon('arrowRight', 15) + '</button>' +
        '</form>' +
        '<p class="chat-note">No hace falta crear una cuenta. Usamos tu nombre solo para que el administrador sepa con quién habla.</p>'
        : '') +
    '</div>';
  }

  function productContextHtml(product, removable) {
    if (!product) return '';
    const image = safeUrl(product.imageUrl);
    return '<div class="chat-product-context">' +
      (image ? '<img src="' + esc(image) + '" alt="" />' : '<span class="chat-product-emoji">' + esc(product.emoji || '📦') + '</span>') +
      '<div><b>' + esc(product.name || 'Producto') + '</b><small>' + esc(product.storeName || 'Rincón Turbopoder') + ' · ' + UI.money(product.price) + '</small></div>' +
      (removable ? '<button class="chat-icon-btn" type="button" data-chat-clear-product aria-label="Quitar producto">' + icon('close', 14) + '</button>' : '') +
    '</div>';
  }

  /* --------------------------------- mensajes ------------------------------- */

  function messagesHtml() {
    if (state.loading && !state.messages.length) {
      return '<div class="chat-empty-thread"><span>⏳</span><b>Cargando mensajes…</b></div>';
    }
    if (!state.messages.length) {
      return '<div class="chat-empty-thread">' +
        '<span>👋</span><b>Escribí el primer mensaje</b>' +
        '<p>' + (state.mode === 'admin' ? 'Contestale al cliente con texto, fotos o un producto.' : 'El administrador del rincón te va a responder por acá.') + '</p>' +
      '</div>';
    }
    let html = '';
    if (state.hasMore) {
      html += '<div class="chat-load-more"><button type="button" data-chat-load-more>Ver mensajes anteriores</button></div>';
    }
    let previous = null;
    state.messages.forEach(function (message) {
      if (!previous || !sameDay(previous.createdAt, message.createdAt)) {
        html += '<div class="chat-day"><span>' + esc(dayLabel(message.createdAt)) + '</span></div>';
      }
      html += messageHtml(message, previous);
      previous = message;
    });
    if (typingInActive()) html += typingRowHtml();
    return html;
  }

  function messageHtml(message, previous) {
    if (message.kind === 'system') {
      return '<div class="chat-system"><span>' + icon('spark', 12) + esc(message.body || '') + '</span></div>';
    }
    if (message.kind === 'call') {
      return callLogHtml(message);
    }
    const own = message.senderRole === role();
    const diff = previous ? Math.abs(new Date(message.createdAt).getTime() - new Date(previous.createdAt).getTime()) : Infinity;
    const isCont = previous && previous.senderRole === message.senderRole && diff < 5 * 60 * 1000 && previous.kind !== 'call' && previous.kind !== 'system';
    const media = Array.isArray(message.media) ? message.media : [];
    const hasMedia = media.length > 0;
    const hasProduct = message.kind === 'product' && message.product;
    const classes = ['chat-msg'];
    if (own) classes.push('is-own');
    if (isCont) classes.push('is-cont');
    if (message.pending) classes.push('is-pending');
    if (message.failed) classes.push('is-failed');

    let bubble = '';
    if (message.replyTo) {
      bubble += '<div class="chat-reply"><b>' + esc(message.replyTo.senderName || 'Mensaje') + '</b>' + esc(truncate(message.replyTo.body || message.replyTo.preview || 'Archivo adjunto', 120)) + '</div>';
    }
    if (hasProduct) bubble += productCardHtml(message.product, own);
    if (hasMedia) bubble += mediaHtml(media, own);
    if (message.body) bubble += '<p class="chat-text">' + linkify(message.body) + '</p>';

    return '<div class="' + classes.join(' ') + '" data-message-id="' + esc(message.id) + '">' +
      (!own ? avatarHtml(message.senderName || (state.mode === 'admin' ? 'Visitante' : 'Rincón Turbopoder'), null, '') : '') +
      '<div class="chat-bubble-wrap">' +
        '<div class="chat-bubble' + (hasMedia ? ' has-media' : '') + '">' + bubble + '</div>' +
        '<div class="chat-meta">' +
          '<time>' + esc(timeShort(message.createdAt)) + '</time>' +
          (own ? ticksHtml(message) : '') +
        '</div>' +
      '</div>' +
    '</div>';
  }

  function ticksHtml(message) {
    if (message.failed) return '<span class="chat-ticks is-failed">' + icon('clock', 12) + ' No enviado</span>';
    if (message.pending) return '<span class="chat-ticks is-pending">' + icon('clock', 12) + '</span>';
    if (message.readAt) return '<span class="chat-ticks is-read" title="Leído">' + icon('checkCheck', 14) + '</span>';
    return '<span class="chat-ticks" title="Enviado">' + icon('check', 13) + '</span>';
  }

  function mediaHtml(media, own) {
    const items = media.filter(function (item) { return item && safeUrl(item.url); });
    if (!items.length) return '';
    const count = items.length;
    const gridClass = count === 1 ? 'is-one' : (count === 2 ? 'is-two' : (count === 3 ? 'is-three' : 'is-four'));
    return '<div class="chat-media ' + gridClass + '">' + items.map(function (item) {
      const url = safeUrl(item.url);
      if (item.type === 'video') {
        return '<video controls playsinline preload="metadata" src="' + esc(url) + '"></video>';
      }
      return '<img src="' + esc(url) + '" alt="' + esc(item.name || 'Foto') + '" loading="lazy" data-chat-lightbox="' + esc(url) + '" />';
    }).join('') + '</div>';
  }

  function productCardHtml(product, own) {
    if (!product) return '';
    const image = safeUrl(product.imageUrl);
    const href = product.id ? '#/producto/' + Number(product.id) : '';
    const tag = href ? 'a' : 'div';
    return '<' + tag + ' class="chat-product-card"' + (href ? ' href="' + href + '"' : '') + '>' +
      (image ? '<img src="' + esc(image) + '" alt="" />' : '<span class="chat-product-emoji">' + esc(product.emoji || '📦') + '</span>') +
      '<div><b>' + esc(product.name || 'Producto') + '</b><small>' + esc(product.storeName || 'Rincón Turbopoder') + '</small><strong>' + UI.money(product.price) + '</strong></div>' +
    '</' + tag + '>';
  }

  function callLogHtml(message) {
    const call = message.call || {};
    const kind = call.kind === 'video' ? 'Videollamada' : 'Llamada de voz';
    const status = call.status === 'declined'
      ? 'rechazada'
      : (call.status === 'missed'
        ? 'perdida'
        : (call.status === 'cancelled' ? 'cancelada' : (call.status === 'failed' ? 'sin conexión' : (call.status === 'ended' ? durationLabel(call.duration) : ''))));
    return '<div class="chat-system"><span>' + icon(call.kind === 'video' ? 'video' : 'phone', 13) +
      esc(kind + (status ? ' · ' + status : '')) +
    '</span></div>';
  }

  function typingRowHtml() {
    return '<div class="chat-typing-row" id="chatTypingRow">' +
      avatarHtml(state.mode === 'admin' ? (activeThread() ? activeThread().visitorName : 'Visitante') : 'Rincón Turbopoder', null, '') +
      '<div class="chat-bubble"><span class="chat-dots"><i></i><i></i><i></i></span></div>' +
    '</div>';
  }

  function renderTyping() {
    const box = document.getElementById('chatMessages');
    if (!box) return;
    const existing = document.getElementById('chatTypingRow');
    if (existing) existing.remove();
    if (!typingInActive()) return;
    const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
    box.insertAdjacentHTML('beforeend', typingRowHtml());
    if (nearBottom) box.scrollTop = box.scrollHeight;
  }

  function renderMessages() {
    const box = document.getElementById('chatMessages');
    if (!box) return;
    box.innerHTML = messagesHtml();
  }

  function renderInboxListOnly() { renderInboxList(); }

  function updateNotifyButtons() {
    document.querySelectorAll('[data-chat-notify]').forEach(function (button) {
      if (button.closest('.chat-banner')) return;
      button.innerHTML = icon(state.notifications ? 'bell' : 'bellOff', 18);
      button.classList.toggle('is-on', state.notifications);
      button.setAttribute('title', state.notifications ? 'Notificaciones activadas' : 'Activar notificaciones');
      button.setAttribute('aria-label', state.notifications ? 'Notificaciones activadas' : 'Activar notificaciones');
    });
  }

  /* -------------------------------- compositor ------------------------------ */

  function composerHtml(thread) {
    if (state.mode === 'visitor' && (!state.visitor || !visitorToken())) return '';
    if (state.mode === 'admin' && !thread) return '';

    const reply = state.replyTo;
    const product = state.pendingProduct;
    const files = state.pendingFiles;
    const canSend = !state.sending && (String(state.draft || '').trim() || files.length || product);
    const archived = thread && thread.status === 'archived';

    return '<form class="chat-composer" id="chatComposerForm" novalidate>' +
      '<div class="chat-compose-wrap">' +
        (archived ? '<div class="chat-banner">' + icon('archive', 15) + '<div><b>Conversación archivada.</b> Si respondés, se reabre.</div>' + (state.mode === 'admin' ? '<button type="button" data-chat-reopen>Reabrir</button>' : '') + '</div>' : '') +
        '<div class="chat-bars">' +
          (reply ? '<div class="chat-bar"><b>Respondiendo</b><div>' + esc(truncate(reply.body || reply.preview || 'Mensaje', 90)) + '</div><button type="button" data-chat-cancel-reply aria-label="Cancelar respuesta">×</button></div>' : '') +
          (product ? '<div class="chat-bar is-product"><b>Producto</b><div>' + esc(product.name || 'Producto') + ' · ' + UI.money(product.price) + '</div><button type="button" data-chat-clear-product aria-label="Quitar producto">×</button></div>' : '') +
        '</div>' +
        (files.length ? '<div class="chat-files">' + files.map(function (file, index) {
          return '<div class="chat-file">' +
            (file.type === 'video' ? '<video src="' + esc(file.url) + '" muted playsinline></video>' : '<img src="' + esc(file.url) + '" alt="" />') +
            '<span>' + (file.type === 'video' ? 'Video' : 'Foto') + '</span>' +
            '<button type="button" data-chat-remove-file="' + index + '" aria-label="Quitar archivo">×</button>' +
          '</div>';
        }).join('') + '</div>' : '') +
        '<div class="chat-progress" id="chatProgress" hidden><span></span></div>' +
        (state.mode === 'admin' ? '<div class="chat-quick">' +
          ['Hola 👋 ¿En qué te ayudo?', 'Sí, hay stock.', 'Te paso fotos.', 'Coordinamos el envío.'].map(function (text) {
            return '<button type="button" data-chat-quick-reply="' + esc(text) + '">' + esc(text) + '</button>';
          }).join('') + '</div>' : '') +
        '<div class="chat-compose-row">' +
          '<button class="chat-icon-btn" type="button" data-chat-attach title="Adjuntar foto o video" aria-label="Adjuntar foto o video">' + icon('paperclip', 18) + '</button>' +
          (state.mode === 'admin' ? '<button class="chat-icon-btn" type="button" data-chat-product-picker title="Adjuntar un producto" aria-label="Adjuntar un producto">' + icon('tag', 18) + '</button>' : '') +
          '<textarea id="chatTextarea" rows="1" maxlength="' + LIMITS.text + '" placeholder="' + (state.mode === 'admin' ? 'Respondé al cliente…' : 'Escribí tu mensaje…') + '"></textarea>' +
          '<button class="chat-icon-btn" type="button" data-chat-emoji-toggle title="Emojis" aria-label="Emojis">' + icon('smile', 18) + '</button>' +
          '<button class="chat-send" type="submit" data-chat-send aria-label="Enviar mensaje"' + (canSend ? '' : ' disabled') + '>' + icon('send', 17) + '</button>' +
        '</div>' +
        '<div class="chat-emoji-panel" id="chatEmojiPanel"' + (state.emojiOpen ? '' : ' hidden') + '>' +
          EMOJIS.map(function (emoji) { return '<button type="button" data-chat-emoji="' + emoji + '">' + emoji + '</button>'; }).join('') +
        '</div>' +
        '<div class="chat-compose-note">Enter envía · Shift + Enter hace un salto de línea · Fotos hasta ' + LIMITS.images + ' · Videos hasta ' + LIMITS.videoMb + ' MB</div>' +
        '<input type="file" id="chatFileInput" hidden accept="image/*,video/*" multiple />' +
      '</div>' +
    '</form>';
  }

  /* ------------------------------ eventos del panel ------------------------- */

  function bindPanelEvents() {
    const root = document.getElementById('chatRoot');
    if (!root) return;

    // El selector de productos vive en el modal global (fuera de #chatRoot),
    // por eso el click se escucha en todo el documento.
    document.addEventListener('click', function (event) {
      const closeLightboxBtn = event.target.closest('[data-chat-close-lightbox]');
      if (closeLightboxBtn) {
        if (event.target.closest('img, video, a')) return;
        closeLightbox();
        return;
      }
      const lightboxTrigger = event.target.closest('[data-chat-lightbox]');
      if (lightboxTrigger) {
        event.preventDefault();
        openLightbox(lightboxTrigger.getAttribute('data-chat-lightbox'));
        return;
      }

      const target = event.target.closest('[data-chat-close], [data-chat-back], [data-chat-notify], [data-chat-notify-dismiss], [data-chat-thread], [data-chat-filter], [data-chat-quick], [data-chat-quick-reply], [data-chat-emoji-toggle], [data-chat-emoji], [data-chat-attach], [data-chat-product-picker], [data-chat-product-pick], [data-chat-clear-product], [data-chat-cancel-reply], [data-chat-reply], [data-chat-remove-file], [data-chat-load-more], [data-chat-new], [data-chat-archive], [data-chat-reopen], [data-chat-retry], [data-chat-call], [data-chat-answer], [data-chat-decline], [data-chat-hangup], [data-chat-mute], [data-chat-camera]');
      if (!target) return;

      if (target.hasAttribute('data-chat-close')) { close(); return; }
      if (target.hasAttribute('data-chat-back')) {
        state.view = 'inbox';
        state.emojiOpen = false;
        render();
        return;
      }
      if (target.hasAttribute('data-chat-notify')) { requestNotifications(); return; }
      if (target.hasAttribute('data-chat-notify-dismiss')) {
        storeSet(STORE.banner, String(Date.now()));
        renderMain();
        return;
      }
      if (target.hasAttribute('data-chat-thread')) { openThread(target.getAttribute('data-chat-thread')); return; }
      if (target.hasAttribute('data-chat-filter')) {
        state.filter = target.getAttribute('data-chat-filter') || 'all';
        renderInbox();
        return;
      }
      if (target.hasAttribute('data-chat-quick')) {
        state.draft = target.getAttribute('data-chat-quick');
        sendCurrent();
        return;
      }
      if (target.hasAttribute('data-chat-quick-reply')) {
        state.draft = target.getAttribute('data-chat-quick-reply');
        const textarea = document.getElementById('chatTextarea');
        if (textarea) { textarea.value = state.draft; autoGrow(textarea); textarea.focus(); }
        updateSendButton();
        return;
      }
      if (target.hasAttribute('data-chat-emoji-toggle')) {
        state.emojiOpen = !state.emojiOpen;
        const panel = document.getElementById('chatEmojiPanel');
        if (panel) panel.hidden = !state.emojiOpen;
        return;
      }
      if (target.hasAttribute('data-chat-emoji')) {
        insertEmoji(target.getAttribute('data-chat-emoji'));
        return;
      }
      if (target.hasAttribute('data-chat-attach')) {
        const input = document.getElementById('chatFileInput');
        if (input) input.click();
        return;
      }
      if (target.hasAttribute('data-chat-product-picker')) { openProductPicker(); return; }
      if (target.hasAttribute('data-chat-product-pick')) { pickProduct(target.getAttribute('data-chat-product-pick')); return; }
      if (target.hasAttribute('data-chat-clear-product')) {
        const draft = String(state.draft || '');
        if (draft.indexOf('Hola, me interesa ') === 0 && draft.indexOf('¿Me pasás más info?') !== -1) state.draft = '';
        state.pendingProduct = null;
        renderMain();
        return;
      }
      if (target.hasAttribute('data-chat-cancel-reply')) { state.replyTo = null; renderMain(); return; }
      if (target.hasAttribute('data-chat-reply')) { setReply(target.getAttribute('data-chat-reply')); return; }
      if (target.hasAttribute('data-chat-remove-file')) { removeFile(Number(target.getAttribute('data-chat-remove-file'))); return; }
      if (target.hasAttribute('data-chat-load-more')) { loadMoreMessages(); return; }
      if (target.hasAttribute('data-chat-new')) { startNewConversation(); return; }
      if (target.hasAttribute('data-chat-archive')) { archiveThread(target.getAttribute('data-chat-archive')); return; }
      if (target.hasAttribute('data-chat-reopen')) { archiveThread('open'); return; }
      if (target.hasAttribute('data-chat-retry')) { retryChat(); return; }
      if (target.hasAttribute('data-chat-call')) { startCall(target.getAttribute('data-chat-call')); return; }
      if (target.hasAttribute('data-chat-answer')) { acceptCall(); return; }
      if (target.hasAttribute('data-chat-decline')) { declineCall(); return; }
      if (target.hasAttribute('data-chat-hangup')) { endCall('ended'); return; }
      if (target.hasAttribute('data-chat-mute')) { toggleMute(); return; }
      if (target.hasAttribute('data-chat-camera')) { toggleCamera(); return; }
    });

    root.addEventListener('input', function (event) {
      if (event.target.id === 'chatSearchInput') {
        state.search = event.target.value;
        renderInboxListOnly();
        return;
      }
      if (event.target.id === 'chatTextarea') {
        state.draft = event.target.value;
        autoGrow(event.target);
        updateSendButton();
        sendTyping(Boolean(state.draft.trim()));
      }
    });

    root.addEventListener('submit', function (event) {
      if (event.target.id === 'chatComposerForm') {
        event.preventDefault();
        sendCurrent();
        return;
      }
      if (event.target.id === 'chatNameForm') {
        event.preventDefault();
        const name = (document.getElementById('chatNameInput') || {}).value || '';
        const email = (document.getElementById('chatEmailInput') || {}).value || '';
        startVisitorSession(name.trim(), email.trim());
      }
    });

    root.addEventListener('change', function (event) {
      if (event.target.id === 'chatFileInput') {
        handleFiles(event.target.files);
        event.target.value = '';
      }
    });

    root.addEventListener('keydown', function (event) {
      if (event.target.id === 'chatTextarea' && event.key === 'Enter' && !event.shiftKey) {
        event.preventDefault();
        sendCurrent();
      }
    });

    root.addEventListener('paste', function (event) {
      if (event.target.id !== 'chatTextarea') return;
      const files = event.clipboardData && event.clipboardData.files;
      if (files && files.length) { event.preventDefault(); handleFiles(files); }
    });

    root.addEventListener('dragover', function (event) {
      if (event.target.closest('#chatComposerForm')) { event.preventDefault(); }
    });
    root.addEventListener('drop', function (event) {
      if (!event.target.closest('#chatComposerForm')) return;
      event.preventDefault();
      const files = event.dataTransfer && event.dataTransfer.files;
      if (files && files.length) handleFiles(files);
    });
  }

  function updateSendButton() {
    const button = document.querySelector('[data-chat-send]');
    if (!button) return;
    const canSend = !state.sending && (String(state.draft || '').trim() || state.pendingFiles.length || state.pendingProduct);
    button.disabled = !canSend;
  }

  function insertEmoji(emoji) {
    const textarea = document.getElementById('chatTextarea');
    if (!textarea) return;
    const start = textarea.selectionStart == null ? textarea.value.length : textarea.selectionStart;
    const end = textarea.selectionEnd == null ? start : textarea.selectionEnd;
    const next = textarea.value.slice(0, start) + emoji + textarea.value.slice(end);
    textarea.value = next;
    state.draft = next;
    const caret = start + emoji.length;
    textarea.focus();
    try { textarea.setSelectionRange(caret, caret); } catch (error) {}
    autoGrow(textarea);
    updateSendButton();
  }

  function setReply(messageId) {
    const message = state.messages.find(function (item) { return item.id === messageId; });
    if (!message) return;
    state.replyTo = {
      id: message.id,
      senderName: message.senderName || (message.senderRole === 'admin' ? 'Administrador' : 'Visitante'),
      body: truncate(messagePreview(message), 180)
    };
    renderMain();
    const textarea = document.getElementById('chatTextarea');
    if (textarea) textarea.focus();
  }

  function openThread(threadId) {
    if (!threadId) return;
    state.activeThreadId = threadId;
    storeSet(STORE.thread, threadId);
    state.view = 'thread';
    state.replyTo = null;
    state.pendingProduct = null;
    state.messages = [];
    state.oldest = '';
    state.hasMore = false;
    if (state.mode === 'admin') {
      const thread = threadById(threadId);
      if (thread) thread.adminUnread = 0;
    } else {
      const thread = threadById(threadId);
      if (thread) thread.visitorUnread = 0;
    }
    updateBadges();
    render();
    loadMessages(threadId, true).catch(function (error) {
      state.error = error.message;
      renderMain();
    });
  }

  function loadMoreMessages() {
    if (!state.activeThreadId || state.loading) return;
    const box = document.getElementById('chatMessages');
    const previousHeight = box ? box.scrollHeight : 0;
    loadMessages(state.activeThreadId, false).then(function () {
      const next = document.getElementById('chatMessages');
      if (next) next.scrollTop = next.scrollHeight - previousHeight;
    }).catch(function () {});
  }

  function startNewConversation() {
    state.activeThreadId = null;
    state.messages = [];
    state.oldest = '';
    state.hasMore = false;
    state.replyTo = null;
    state.pendingProduct = null;
    state.draft = '';
    state.view = 'home';
    storeRemove(STORE.thread);
    render();
  }

  function retryChat() {
    state.error = '';
    if (state.mode === 'admin') {
      loadThreads().then(function () { if (state.activeThreadId) return loadMessages(state.activeThreadId, true); }).catch(function (error) { state.error = error.message; render(); });
    } else {
      bootMode();
      render();
    }
  }

  function archiveThread(action) {
    const thread = activeThread();
    if (!thread) return;
    const status = action === 'open' ? 'open' : 'archived';
    apiJson('PATCH', '/threads/' + encodeURIComponent(thread.id), { status: status }).then(function (data) {
      if (data && data.thread) upsertThread(data.thread);
      else thread.status = status;
      toast(status === 'archived' ? 'Conversación archivada.' : 'Conversación reabierta.', 'success');
      state.view = 'inbox';
      state.activeThreadId = null;
      state.messages = [];
      render();
      loadThreads().catch(function () {});
    }).catch(function (error) { toast(error.message, 'error'); });
  }

  /* ------------------------------ archivos --------------------------------- */

  function handleFiles(fileList) {
    const files = Array.prototype.slice.call(fileList || []);
    if (!files.length) return;
    const images = state.pendingFiles.filter(function (file) { return file.type === 'image'; });
    const videos = state.pendingFiles.filter(function (file) { return file.type === 'video'; });
    let imageCount = images.length;
    let videoCount = videos.length;
    let rejected = '';
    files.forEach(function (file) {
      const isVideo = /^video\//i.test(file.type);
      const isImage = /^image\//i.test(file.type);
      if (!isVideo && !isImage) { rejected = 'Solo se pueden enviar fotos o videos.'; return; }
      if (isVideo) {
        if (videoCount >= LIMITS.videos) { rejected = 'Solo se puede enviar un video por mensaje.'; return; }
        if (file.size > LIMITS.videoMb * 1024 * 1024) { rejected = 'El video supera los ' + LIMITS.videoMb + ' MB.'; return; }
        videoCount += 1;
      } else {
        if (imageCount >= LIMITS.images) { rejected = 'Hasta ' + LIMITS.images + ' fotos por mensaje.'; return; }
        if (file.size > LIMITS.imageMb * 1024 * 1024) { rejected = 'Cada foto puede pesar hasta ' + LIMITS.imageMb + ' MB.'; return; }
        imageCount += 1;
      }
      state.pendingFiles.push({
        file: file,
        type: isVideo ? 'video' : 'image',
        url: URL.createObjectURL(file),
        name: file.name,
        size: file.size
      });
    });
    if (rejected) toast(rejected, 'error');
    renderMain();
    const textarea = document.getElementById('chatTextarea');
    if (textarea) textarea.focus();
  }

  function removeFile(index) {
    const file = state.pendingFiles[index];
    if (!file) return;
    try { URL.revokeObjectURL(file.url); } catch (error) {}
    state.pendingFiles.splice(index, 1);
    renderMain();
  }

  function setPendingProduct(product) {
    if (!product) return;
    state.pendingProduct = {
      id: product.id ? Number(product.id) : null,
      name: product.name || 'Producto',
      price: Number(product.price) || 0,
      imageUrl: product.imageUrl || (product.images && product.images[0]) || '',
      emoji: product.emoji || '📦',
      storeName: product.storeName || 'Rincón Turbopoder'
    };
  }

  /* -------------------------------- sesión --------------------------------- */

  function startVisitorSession(name, email) {
    if (!name || name.length < 2) {
      toast('Escribí tu nombre para empezar.', 'info');
      const input = document.getElementById('chatNameInput');
      if (input) input.focus();
      return Promise.resolve();
    }
    const button = document.querySelector('#chatNameForm button[type="submit"]');
    if (button) { button.disabled = true; button.textContent = 'Abriendo el chat…'; }
    return apiJson('POST', '/session', { name: name, email: email }).then(function (data) {
      saveVisitor(data.token, data.visitor);
      state.visitor = data.visitor;
      state.adminOnline = Boolean(data.adminOnline);
      state.error = '';
      if (state.notifications) syncPushSubscription();
      connectStream();
      return loadThreads();
    }).then(function () {
      if (state.activeThreadId) {
        state.view = 'thread';
        return loadMessages(state.activeThreadId, true);
      }
      state.view = 'home';
      render();
      if (state.draft) return sendCurrent();
      return null;
    }).catch(function (error) {
      state.error = error.message;
      toast(error.message, 'error');
      if (button) { button.disabled = false; button.textContent = 'Empezar el chat'; }
      renderMain();
    });
  }

  let lastTypingSent = 0;
  let typingStopTimer = null;

  function sendTyping(active) {
    if (!state.open || !state.activeThreadId) return;
    if (state.mode === 'visitor' && !visitorToken()) return;
    const thread = activeThread();
    if (!thread || thread.status === 'archived') return;
    const now = Date.now();
    if (active && now - lastTypingSent < 1600) {
      if (typingStopTimer) clearTimeout(typingStopTimer);
      typingStopTimer = setTimeout(function () { sendTyping(false); }, 2600);
      return;
    }
    lastTypingSent = active ? now : 0;
    apiJson('POST', '/threads/' + encodeURIComponent(state.activeThreadId) + '/typing', { typing: Boolean(active) }).catch(function () {});
    if (typingStopTimer) clearTimeout(typingStopTimer);
    if (active) typingStopTimer = setTimeout(function () { sendTyping(false); }, 2600);
  }

  /* --------------------------------- enviar -------------------------------- */

  function ensureThread() {
    if (state.mode === 'admin') {
      return Promise.resolve(activeThread());
    }
    const current = activeThread();
    if (current && current.status !== 'archived') return Promise.resolve(current);
    const payload = {};
    if (state.pendingProduct) {
      payload.product = state.pendingProduct;
      if (state.pendingProduct.id) payload.productId = state.pendingProduct.id;
    }
    return apiJson('POST', '/threads', payload).then(function (data) {
      const thread = data && data.thread;
      if (!thread) throw new Error('No pudimos abrir la conversación.');
      upsertThread(thread);
      state.activeThreadId = thread.id;
      state.view = 'thread';
      storeSet(STORE.thread, thread.id);
      if (!state.messages.length && thread.lastMessageAt) {
        return loadMessages(thread.id, true).then(function () { return thread; });
      }
      return thread;
    });
  }

  function sendCurrent() {
    if (state.sending) return;
    const textarea = document.getElementById('chatTextarea');
    if (textarea) state.draft = textarea.value;
    const text = String(state.draft || '').trim();
    const files = state.pendingFiles.slice();
    const product = state.pendingProduct;
    const reply = state.replyTo;
    if (!text && !files.length && !product) return;

    if (state.mode === 'visitor' && (!state.visitor || !visitorToken())) {
      toast('Decinos tu nombre para empezar el chat.', 'info');
      const nameInput = document.getElementById('chatNameInput');
      if (nameInput) nameInput.focus();
      return;
    }
    if (state.mode === 'admin' && !Api.getToken()) {
      toast('Entrá al panel para responder.', 'error');
      return;
    }

    state.sending = true;
    ensureThread().then(function (thread) {
      if (!thread) throw new Error('Elegí una conversación para responder.');
      const clientId = 'c-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
      const temp = {
        id: 'temp-' + clientId,
        clientId: clientId,
        threadId: thread.id,
        senderRole: role(),
        senderName: state.mode === 'admin' ? ((state.admin && state.admin.username) || 'Administrador') : ((state.visitor && state.visitor.name) || 'Visitante'),
        body: text,
        kind: product ? 'product' : 'text',
        media: files.map(function (file) { return { type: file.type, url: file.url, name: file.name }; }),
        product: product || null,
        replyTo: reply || null,
        createdAt: new Date().toISOString(),
        pending: true
      };

      state.messages.push(temp);
      state.draft = '';
      state.pendingFiles = [];
      state.pendingProduct = null;
      state.replyTo = null;
      state.emojiOpen = false;
      state.error = '';
      renderMain();
      scrollMessages(true);
      sendTyping(false);
      playSent();

      const done = function (data) {
        state.sending = false;
        state.messages = state.messages.filter(function (message) { return message.id !== temp.id; });
        if (data && data.message && !state.messages.some(function (message) { return message.id === data.message.id; })) {
          state.messages.push(data.message);
        }
        sortMessages();
        if (data && data.thread) upsertThread(data.thread);
        files.forEach(function (file) { try { URL.revokeObjectURL(file.url); } catch (error) {} });
        state.error = '';
        renderMain();
        scrollMessages(true);
        updateBadges();
        playSent();
      };

      const fail = function (error) {
        state.sending = false;
        temp.pending = false;
        temp.failed = true;
        state.draft = text;
        state.pendingFiles = files;
        state.pendingProduct = product;
        state.replyTo = reply;
        state.error = error.message;
        renderMain();
        toast(error.message, 'error');
      };

      if (files.length) {
        const form = new FormData();
        form.append('body', text);
        form.append('clientId', clientId);
        if (reply) form.append('replyTo', JSON.stringify(reply));
        if (product) form.append('product', JSON.stringify(product));
        files.forEach(function (file) {
          form.append(file.type === 'video' ? 'videos' : 'images', file.file, file.name);
        });
        uploadMessage(thread.id, form, function (percent) {
          const progress = document.getElementById('chatProgress');
          if (progress) {
            progress.hidden = false;
            const bar = progress.querySelector('span');
            if (bar) bar.style.width = percent + '%';
          }
        }).then(done).catch(fail);
      } else {
        apiJson('POST', '/threads/' + encodeURIComponent(thread.id) + '/messages', {
          body: text,
          clientId: clientId,
          replyTo: reply,
          product: product
        }).then(done).catch(fail);
      }
    }).catch(function (error) {
      state.sending = false;
      state.error = error.message;
      renderMain();
      toast(error.message, 'error');
    });
  }

  function uploadMessage(threadId, formData, onProgress) {
    return new Promise(function (resolve, reject) {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', apiUrl('/threads/' + encodeURIComponent(threadId) + '/messages'));
      xhr.timeout = 120000;
      const token = authToken();
      if (token) xhr.setRequestHeader('Authorization', 'Bearer ' + token);
      xhr.upload.onprogress = function (event) {
        if (event.lengthComputable && typeof onProgress === 'function') {
          onProgress(Math.max(1, Math.round((event.loaded / event.total) * 100)));
        }
      };
      xhr.onload = function () {
        let data = null;
        try { data = xhr.responseText ? JSON.parse(xhr.responseText) : null; } catch (error) { data = null; }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data);
        } else {
          const message = (data && (data.error || data.message)) || ('No pudimos enviar los archivos (error ' + xhr.status + ').');
          const error = new Error(message);
          error.status = xhr.status;
          reject(error);
        }
      };
      xhr.onerror = function () { reject(new Error('Se cortó la subida. Revisá la conexión y probá de nuevo.')); };
      xhr.ontimeout = function () { reject(new Error('La subida tardó demasiado. Probá con archivos más chicos.')); };
      xhr.send(formData);
    });
  }

  /* ---------------------------- selector producto --------------------------- */

  function openProductPicker() {
    if (state.mode !== 'admin') return;
    state.productPickerOpen = true;
    UI.modal(
      '<div class="chat-picker">' +
        '<form class="head-search admin-search" id="chatPickerSearch" role="search" style="width:100%;margin:0">' + icon('search', 16) +
          '<input type="search" name="q" placeholder="Buscar un producto…" autocomplete="off" />' +
          '<button class="btn btn-turbo btn-sm" type="submit">Buscar</button>' +
        '</form>' +
        '<div class="chat-picker-list" id="chatPickerList"><div class="chat-picker-empty">Cargando productos…</div></div>' +
      '</div>',
      { title: 'Enviar un producto', subtitle: 'El cliente recibe la ficha con foto, precio y link.', size: 'wide', label: 'Productos' }
    );
    const form = document.getElementById('chatPickerSearch');
    if (form) {
      form.addEventListener('submit', function (event) {
        event.preventDefault();
        loadPickerProducts(form.querySelector('input').value.trim());
      });
    }
    loadPickerProducts('');
  }

  function loadPickerProducts(query) {
    const list = document.getElementById('chatPickerList');
    if (list) list.innerHTML = '<div class="chat-picker-empty">Buscando…</div>';
    Api.products({ q: query || undefined, limit: 24 }).then(function (data) {
      const products = (data && data.products) || [];
      state.pickerProducts = products;
      const target = document.getElementById('chatPickerList');
      if (!target) return;
      if (!products.length) {
        target.innerHTML = '<div class="chat-picker-empty">No encontramos productos con esa búsqueda.</div>';
        return;
      }
      target.innerHTML = products.map(function (product) {
        const image = safeUrl(product.imageUrl);
        return '<button class="chat-picker-item" type="button" data-chat-product-pick="' + product.id + '">' +
          (image ? '<img src="' + esc(image) + '" alt="" />' : '<span class="chat-product-emoji">' + esc(product.emoji || '📦') + '</span>') +
          '<div><b>' + esc(product.name) + '</b><small>' + esc(product.storeName || '') + '</small></div>' +
          '<strong>' + UI.money(product.price) + '</strong>' +
        '</button>';
      }).join('');
    }).catch(function (error) {
      const target = document.getElementById('chatPickerList');
      if (target) target.innerHTML = '<div class="chat-picker-empty">' + esc(error.message) + '</div>';
    });
  }

  function pickProduct(id) {
    const product = (state.pickerProducts || []).find(function (item) { return String(item.id) === String(id); });
    if (!product) return;
    setPendingProduct(product);
    state.productPickerOpen = false;
    UI.closeModal();
    renderMain();
    const textarea = document.getElementById('chatTextarea');
    if (textarea) textarea.focus();
  }

  function closeProductPicker() {
    state.productPickerOpen = false;
    UI.closeModal();
  }

  /* -------------------------------- lightbox -------------------------------- */

  function openLightbox(url) {
    const safe = safeUrl(url);
    if (!safe) return;
    state.lightbox = safe;
    const root = document.getElementById('chatLightboxRoot');
    if (!root) return;
    root.innerHTML =
      '<div class="chat-lightbox" data-chat-close-lightbox>' +
        '<button class="chat-lightbox-close" type="button" data-chat-close-lightbox aria-label="Cerrar foto">×</button>' +
        '<img src="' + esc(safe) + '" alt="Foto del chat" />' +
        '<a class="chat-lightbox-open" href="' + esc(safe) + '" target="_blank" rel="noopener noreferrer">Abrir original ' + icon('external', 14) + '</a>' +
      '</div>';
  }

  function closeLightbox() {
    state.lightbox = null;
    const root = document.getElementById('chatLightboxRoot');
    if (root) root.innerHTML = '';
  }

  /* --------------------------------- llamadas ------------------------------- */

  function callPeerName() {
    if (state.mode === 'admin') {
      const thread = activeThread();
      return (state.call && state.call.peerName) || (thread && thread.visitorName) || 'Cliente';
    }
    return 'Rincón Turbopoder';
  }

  function syncActiveCall() {
    if (state.call || state.incomingCall || state.callSync || !authToken()) return Promise.resolve();
    const token = authToken();
    state.callSync = true;
    return apiFetch('/calls/active', { timeout: 8000 }).then(function (data) {
      state.callSync = false;
      if (!authToken() || token !== authToken() || state.call || state.incomingCall) return;
      const calls = data && Array.isArray(data.calls) ? data.calls : [];
      const call = calls[0];
      if (!call || call.status !== 'ringing' || state.closedCalls[String(call.id)]) return;
      const age = Date.now() - new Date(call.createdAt || 0).getTime();
      if (!isFinite(age) || age < 0 || age >= 40000) return;
      if (call.callerRole === role()) {
        // El que llamó recargó o abrió el aviso en otra pestaña: retomamos
        // el tono de llamada y esperamos la aceptación por SSE.
        state.call = Object.assign({}, call, {
          role: 'caller',
          status: 'ringing',
          peerName: call.peerName || callPeerName(),
          localStream: null,
          remoteStream: null,
          pc: null,
          pendingIce: [],
          startedAt: null
        });
        renderCall();
        startRingback();
        state.call.timeout = setTimeout(function () {
          if (state.call && state.call.id === call.id && state.call.status === 'ringing') endCall('missed');
        }, Math.max(1000, 35000 - age));
      } else {
        // El aviso se abrió después de que llegó el evento SSE (o la página
        // estaba cerrada): reconstruimos la llamada entrante para poder
        // contestarla.
        state.incomingCall = call;
        renderCall();
        startRingtone();
      }
    }).catch(function () {
      state.callSync = false;
    });
  }

  function startCall(kind) {
    if (state.call || state.incomingCall) { toast('Ya hay una llamada en curso.', 'info'); return; }
    if (!state.activeThreadId && state.mode === 'admin') { toast('Elegí una conversación primero.', 'info'); return; }
    if (!window.isSecureContext) {
      toast('Las llamadas necesitan HTTPS (o localhost). En el celular por red local no van a funcionar.', 'error');
      return;
    }
    const thread = activeThread();
    if (state.mode === 'admin' && thread && !thread.online) {
      toast('El cliente no está en línea ahora. Podés dejarle un mensaje.', 'info');
      return;
    }
    if (state.mode === 'visitor' && !state.adminOnline) {
      toast('El administrador no está en línea ahora. Dejale un mensaje y te responde.', 'info');
      return;
    }
    state.sending = true;
    ensureThread().then(function (target) {
      state.sending = false;
      if (!target) throw new Error('No pudimos abrir la conversación.');
      return apiJson('POST', '/threads/' + encodeURIComponent(target.id) + '/calls', { kind: kind }).then(function (data) {
        const call = data.call || data;
        state.call = Object.assign({}, call, {
          role: 'caller',
          status: 'ringing',
          peerName: callPeerName(),
          localStream: null,
          remoteStream: null,
          pc: null,
          pendingIce: [],
          startedAt: null
        });
        renderCall();
        startRingback();
        state.call.timeout = setTimeout(function () {
          if (state.call && state.call.id === call.id && state.call.status === 'ringing') endCall('missed');
        }, 35000);
      });
    }).catch(function (error) {
      state.sending = false;
      toast(error.message, 'error');
    });
  }

  function onCallEvent(data) {
    if (!data || !data.call) return;
    const call = data.call;
    const action = data.action;

    if (action === 'incoming') {
      if (state.closedCalls[String(call.id)]) return;
      if (state.incomingCall && String(state.incomingCall.id) === String(call.id)) return;
      if (state.call && String(state.call.id) === String(call.id)) return;
      if (state.call || state.incomingCall) {
        apiJson('POST', '/calls/' + encodeURIComponent(call.id) + '/decline', { reason: 'busy' }).catch(function () {});
        return;
      }
      state.incomingCall = call;
      renderCall();
      startRingtone();
      if (state.notifications && document.hidden && !state.pushActive && 'Notification' in window && Notification.permission === 'granted') {
        showBrowserNotification('Llamada entrante', {
          body: (call.kind === 'video' ? 'Videollamada' : 'Llamada de voz') + ' de ' + (call.peerName || 'Rincón Turbopoder'),
          tag: 'tp-call-' + call.id
        }, call.threadId || state.activeThreadId);
      }
      return;
    }

    if (action === 'accepted') {
      if (state.call && state.call.id === call.id && state.call.role === 'caller') {
        if (state.call.timeout) clearTimeout(state.call.timeout);
        state.call.status = 'active';
        state.call.startedAt = Date.now();
        stopRingback();
        renderCall();
        setupCallMedia(state.call.kind).then(function () {
          createPeer();
          createOffer();
        }).catch(function (error) {
          toast(error.message, 'error');
          endCall('failed');
        });
      }
      return;
    }

    if (action === 'declined') {
      if (state.call && state.call.id === call.id) {
        cleanupCall();
        toast('La llamada fue rechazada.', 'info');
      }
      if (state.incomingCall && state.incomingCall.id === call.id) {
        markCallClosed(call.id);
        state.incomingCall = null;
        stopRingtone();
        renderCall();
      }
      return;
    }

    if (action === 'ended') {
      const mine = (state.call && state.call.id === call.id) || (state.incomingCall && state.incomingCall.id === call.id);
      if (mine) {
        cleanupCall();
        if (call.status === 'missed') toast('No contestaron la llamada.', 'info');
        else if (call.status === 'declined') toast('La llamada fue rechazada.', 'info');
        else if (call.status === 'failed') toast('La llamada se cortó.', 'error');
      }
      return;
    }

    if (action === 'signal') {
      if (state.call && state.call.id === call.id) handleSignal(data.signal);
    }
  }

  function acceptCall() {
    const incoming = state.incomingCall;
    if (!incoming) return;
    if (!window.isSecureContext) {
      toast('Las llamadas necesitan HTTPS (o localhost).', 'error');
      declineCall();
      return;
    }
    state.call = Object.assign({}, incoming, {
      role: 'callee',
      status: 'connecting',
      peerName: incoming.peerName || callPeerName(),
      localStream: null,
      remoteStream: null,
      pc: null,
      pendingIce: [],
      startedAt: null
    });
    state.incomingCall = null;
    stopRingtone();
    renderCall();

    // Primero pedimos micrófono/cámara y recién después avisamos que
    // atendimos: así el que llama no manda la oferta antes de que estemos
    // listos para recibirla.
    setupCallMedia(incoming.kind).then(function () {
      if (!state.call || state.call.id !== incoming.id) throw new Error('La llamada se cortó.');
      return apiJson('POST', '/calls/' + encodeURIComponent(incoming.id) + '/answer', {});
    }).then(function () {
      if (!state.call || state.call.id !== incoming.id) return;
      state.call.status = 'active';
      state.call.startedAt = Date.now();
      renderCall();
      createPeer();
      state.call.offerTimeout = setTimeout(function () {
        if (state.call && state.call.status === 'active' && !state.call.remoteStream) endCall('failed');
      }, 20000);
    }).catch(function (error) {
      toast(error.message || 'No pudimos contestar la llamada.', 'error');
      apiJson('POST', '/calls/' + encodeURIComponent(incoming.id) + '/decline', { reason: 'failed' }).catch(function () {});
      cleanupCall();
    });
  }

  function declineCall() {
    const call = state.incomingCall;
    if (!call) return;
    markCallClosed(call.id);
    apiJson('POST', '/calls/' + encodeURIComponent(call.id) + '/decline', { reason: 'declined' }).catch(function () {});
    state.incomingCall = null;
    stopRingtone();
    renderCall();
  }

  function endCall(reason) {
    const call = state.call || state.incomingCall;
    if (!call) { cleanupCall(); return; }
    if (state.call) {
      apiJson('POST', '/calls/' + encodeURIComponent(call.id) + '/end', { reason: reason || 'ended' }).catch(function () {});
    } else {
      apiJson('POST', '/calls/' + encodeURIComponent(call.id) + '/decline', { reason: reason || 'declined' }).catch(function () {});
    }
    cleanupCall();
  }

  function markCallClosed(id) {
    if (!id) return;
    const now = Date.now();
    state.closedCalls[String(id)] = now;
    Object.keys(state.closedCalls).forEach(function (key) {
      if (now - state.closedCalls[key] > 60000) delete state.closedCalls[key];
    });
  }

  function cleanupCall() {
    if (state.call) markCallClosed(state.call.id);
    if (state.incomingCall) markCallClosed(state.incomingCall.id);
    if (state.call) {
      if (state.call.timeout) clearTimeout(state.call.timeout);
      if (state.call.offerTimeout) clearTimeout(state.call.offerTimeout);
      if (state.call.pc) { try { state.call.pc.close(); } catch (error) {} }
      if (state.call.localStream) {
        state.call.localStream.getTracks().forEach(function (track) { try { track.stop(); } catch (error) {} });
      }
    }
    if (state.callTimer) clearInterval(state.callTimer);
    state.callTimer = null;
    stopRingtone();
    stopRingback();
    state.call = null;
    state.incomingCall = null;
    renderCall();
  }

  function setupCallMedia(kind) {
    return new Promise(function (resolve, reject) {
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        reject(new Error('Este navegador no puede hacer llamadas.'));
        return;
      }
      const constraints = {
        audio: true,
        video: kind === 'video' ? { width: { ideal: 1280 }, height: { ideal: 720 }, facingMode: 'user' } : false
      };
      navigator.mediaDevices.getUserMedia(constraints).then(function (stream) {
        if (!state.call) { stream.getTracks().forEach(function (track) { track.stop(); }); resolve(null); return; }
        state.call.localStream = stream;
        renderCall();
        resolve(stream);
      }).catch(function (error) {
        let message = 'No pudimos acceder al micrófono o la cámara.';
        if (error && error.name === 'NotAllowedError') message = 'Diste permiso denegado al micrófono o la cámara.';
        else if (error && error.name === 'NotFoundError') message = 'No encontramos micrófono o cámara en este dispositivo.';
        else if (error && error.name === 'NotReadableError') message = 'Otro programa está usando el micrófono o la cámara.';
        reject(new Error(message));
      });
    });
  }

  function createPeer() {
    if (!state.call || state.call.pc) return state.call && state.call.pc;
    const call = state.call;
    const pc = new RTCPeerConnection({ iceServers: state.iceServers });
    call.pc = pc;
    if (call.localStream) {
      call.localStream.getTracks().forEach(function (track) { pc.addTrack(track, call.localStream); });
    }
    pc.onicecandidate = function (event) {
      if (event.candidate) sendSignal('ice', event.candidate.toJSON ? event.candidate.toJSON() : event.candidate);
    };
    pc.ontrack = function (event) {
      if (!state.call || state.call.id !== call.id) return;
      state.call.remoteStream = event.streams[0] || state.call.remoteStream;
      attachCallStreams();
    };
    pc.onconnectionstatechange = function () {
      if (!state.call || state.call.id !== call.id) return;
      if (pc.connectionState === 'failed') endCall('failed');
      else if (pc.connectionState === 'connected') {
        if (state.call.offerTimeout) clearTimeout(state.call.offerTimeout);
        if (!state.call.startedAt) state.call.startedAt = Date.now();
        renderCall();
      }
    };
    attachCallStreams();
    return pc;
  }

  function createOffer() {
    if (!state.call || !state.call.pc) return;
    const pc = state.call.pc;
    pc.createOffer().then(function (offer) {
      return pc.setLocalDescription(offer);
    }).then(function () {
      sendSignal('offer', { type: pc.localDescription.type, sdp: pc.localDescription.sdp });
    }).catch(function (error) {
      toast('No pudimos iniciar la llamada: ' + error.message, 'error');
      endCall('failed');
    });
  }

  function sendSignal(type, payload) {
    if (!state.call) return;
    apiJson('POST', '/calls/' + encodeURIComponent(state.call.id) + '/signal', { type: type, payload: payload }).catch(function () {});
  }

  function handleSignal(signal) {
    if (!signal || !signal.type) return;
    if (!state.call) return;
    const pc = state.call.pc || createPeer();
    if (!pc) return;
    if (signal.type === 'offer') {
      pc.setRemoteDescription(new RTCSessionDescription(signal.payload)).then(function () {
        flushIce();
        return pc.createAnswer();
      }).then(function (answer) {
        return pc.setLocalDescription(answer);
      }).then(function () {
        sendSignal('answer', { type: pc.localDescription.type, sdp: pc.localDescription.sdp });
        if (state.call.offerTimeout) clearTimeout(state.call.offerTimeout);
      }).catch(function () {
        toast('No pudimos conectar la llamada.', 'error');
        endCall('failed');
      });
      return;
    }
    if (signal.type === 'answer') {
      pc.setRemoteDescription(new RTCSessionDescription(signal.payload)).then(function () { flushIce(); }).catch(function () {});
      return;
    }
    if (signal.type === 'ice' && signal.payload) {
      if (pc.remoteDescription) {
        pc.addIceCandidate(new RTCIceCandidate(signal.payload)).catch(function () {});
      } else {
        state.call.pendingIce.push(signal.payload);
      }
    }
  }

  function flushIce() {
    if (!state.call || !state.call.pc) return;
    const queue = state.call.pendingIce || [];
    state.call.pendingIce = [];
    queue.forEach(function (candidate) {
      state.call.pc.addIceCandidate(new RTCIceCandidate(candidate)).catch(function () {});
    });
  }

  function renderCall() {
    const root = document.getElementById('chatCallRoot');
    if (!root) return;
    if (state.incomingCall) {
      const call = state.incomingCall;
      root.innerHTML = '<div class="chat-call-layer">' +
        '<div class="chat-call-card">' +
          avatarHtml(call.peerName || 'Rincón Turbopoder', null, 'is-lg') +
          '<h3>' + esc(call.peerName || 'Rincón Turbopoder') + '</h3>' +
          '<p>Llamada entrante</p>' +
          '<span class="chat-call-kind">' + icon(call.kind === 'video' ? 'video' : 'phone', 16) + (call.kind === 'video' ? ' Videollamada' : ' Llamada de voz') + '</span>' +
          '<div class="chat-call-actions">' +
            '<button class="chat-call-btn is-decline" type="button" data-chat-decline aria-label="Rechazar llamada">' + icon('phone', 22) + '</button>' +
            '<button class="chat-call-btn is-accept" type="button" data-chat-answer aria-label="Aceptar llamada">' + icon(call.kind === 'video' ? 'video' : 'phone', 22) + '</button>' +
          '</div>' +
        '</div>' +
      '</div>';
      return;
    }
    if (!state.call) { root.innerHTML = ''; return; }
    const call = state.call;
    if (call.status === 'ringing') {
      root.innerHTML = '<div class="chat-call-layer">' +
        '<div class="chat-call-card">' +
          avatarHtml(call.peerName || callPeerName(), null, 'is-lg') +
          '<h3>' + esc(call.peerName || callPeerName()) + '</h3>' +
          '<p>Llamando…</p>' +
          '<span class="chat-call-kind">' + icon(call.kind === 'video' ? 'video' : 'phone', 16) + (call.kind === 'video' ? ' Videollamada' : ' Llamada de voz') + '</span>' +
          '<div class="chat-call-actions">' +
            '<button class="chat-call-btn is-decline" type="button" data-chat-hangup aria-label="Cancelar llamada">' + icon('phone', 22) + '</button>' +
          '</div>' +
        '</div>' +
      '</div>';
      return;
    }
    const seconds = call.startedAt ? Math.floor((Date.now() - call.startedAt) / 1000) : 0;
    const video = call.kind === 'video';
    const connecting = call.status === 'connecting';
    root.innerHTML = '<div class="chat-call-layer" style="padding:0">' +
      '<div class="chat-call-active">' +
        '<video class="chat-call-remote" id="chatCallRemote" autoplay playsinline' + (video ? '' : ' hidden') + '></video>' +
        '<div class="chat-call-audio-visual" id="chatCallAudioVisual"' + (video ? ' hidden' : '') + '>' +
          avatarHtml(call.peerName || callPeerName(), null, 'is-lg') +
          '<b>' + esc(call.peerName || callPeerName()) + '</b>' +
          '<small>Llamada de voz</small>' +
        '</div>' +
        '<div class="chat-call-top">' +
          avatarHtml(call.peerName || callPeerName(), null, 'is-sm') +
          '<div><b>' + esc(call.peerName || callPeerName()) + '</b><small>' + (video ? 'Videollamada' : 'Llamada de voz') + ' · ' + (connecting ? 'Conectando…' : durationLabel(seconds)) + '</small></div>' +
        '</div>' +
        '<video class="chat-call-local" id="chatCallLocal" autoplay playsinline muted' + (video ? '' : ' hidden') + '></video>' +
        '<div class="chat-call-timer" id="chatCallTimer">' + (connecting ? 'Conectando…' : durationLabel(seconds)) + '</div>' +
        '<div class="chat-call-controls">' +
          '<button class="chat-call-btn is-neutral" type="button" data-chat-mute aria-label="Silenciar micrófono">' + icon('mic', 22) + '</button>' +
          (video ? '<button class="chat-call-btn is-neutral" type="button" data-chat-camera aria-label="Apagar cámara">' + icon('video', 22) + '</button>' : '') +
          '<button class="chat-call-btn is-decline" type="button" data-chat-hangup aria-label="Colgar">' + icon('phone', 22) + '</button>' +
        '</div>' +
      '</div>' +
    '</div>';
    attachCallStreams();
    updateCallControls();
    if (state.callTimer) clearInterval(state.callTimer);
    state.callTimer = setInterval(function () {
      const node = document.getElementById('chatCallTimer');
      if (!node || !state.call || !state.call.startedAt) return;
      node.textContent = durationLabel(Math.floor((Date.now() - state.call.startedAt) / 1000));
      const top = document.querySelector('.chat-call-top small');
      if (top) top.textContent = (state.call.kind === 'video' ? 'Videollamada' : 'Llamada de voz') + ' · ' + node.textContent;
    }, 1000);
  }

  function attachCallStreams() {
    if (!state.call) return;
    const remote = document.getElementById('chatCallRemote');
    if (remote && state.call.remoteStream && remote.srcObject !== state.call.remoteStream) {
      remote.srcObject = state.call.remoteStream;
      remote.play().catch(function () {});
    }
    const local = document.getElementById('chatCallLocal');
    if (local && state.call.localStream && local.srcObject !== state.call.localStream) {
      local.srcObject = state.call.localStream;
      local.play().catch(function () {});
    }
    if (state.call.kind === 'video' && state.call.remoteStream) {
      const visual = document.getElementById('chatCallAudioVisual');
      if (visual) visual.hidden = true;
    }
  }

  function updateCallControls() {
    if (!state.call || !state.call.localStream) return;
    const audio = state.call.localStream.getAudioTracks()[0];
    const video = state.call.localStream.getVideoTracks()[0];
    const mute = document.querySelector('[data-chat-mute]');
    if (mute && audio) {
      mute.classList.toggle('is-muted', !audio.enabled);
      mute.innerHTML = icon(audio.enabled ? 'mic' : 'micOff', 22);
      mute.setAttribute('aria-label', audio.enabled ? 'Silenciar micrófono' : 'Activar micrófono');
    }
    const camera = document.querySelector('[data-chat-camera]');
    if (camera && video) {
      camera.classList.toggle('is-muted', !video.enabled);
      camera.innerHTML = icon(video.enabled ? 'video' : 'videoOff', 22);
      camera.setAttribute('aria-label', video.enabled ? 'Apagar cámara' : 'Prender cámara');
    }
  }

  function toggleMute() {
    if (!state.call || !state.call.localStream) return;
    const track = state.call.localStream.getAudioTracks()[0];
    if (!track) return;
    track.enabled = !track.enabled;
    updateCallControls();
  }

  function toggleCamera() {
    if (!state.call || !state.call.localStream) return;
    const track = state.call.localStream.getVideoTracks()[0];
    if (!track) return;
    track.enabled = !track.enabled;
    updateCallControls();
    const local = document.getElementById('chatCallLocal');
    if (local) local.classList.toggle('is-off', !track.enabled);
  }

  /* ------------------------------- API pública ------------------------------ */

  window.TPChat = {
    open: open,
    close: close,
    toggle: toggle,
    askAboutProduct: function (product) {
      const account = Api.getUser ? Api.getUser() : null;
      if (state.mode === 'admin' || (account && account.isAdmin)) {
        toast('Estás en modo administrador. Para consultar como visitante, abrí una ventana privada o cerrá sesión.');
        return;
      }
      if (product) setPendingProduct(product);
      const draft = String(state.draft || '');
      const isAskDraft = !draft || (draft.indexOf('Hola, me interesa ') === 0 && draft.indexOf('¿Me pasás más info?') !== -1);
      if (product && isAskDraft) {
        state.draft = 'Hola, me interesa ' + (product.name || 'este producto') + '. ¿Me pasás más info?';
      }
      open({ view: 'thread' });
      const textarea = document.getElementById('chatTextarea');
      if (textarea && product) {
        textarea.value = state.draft;
        autoGrow(textarea);
        updateSendButton();
        setTimeout(function () { textarea.focus(); }, 120);
      } else if (product) {
        const nameInput = document.getElementById('chatNameInput');
        if (nameInput) setTimeout(function () { nameInput.focus(); }, 120);
      }
    },
    refresh: function () { applyAccount(Api.getUser()); },
    unread: function () { return state.unread; },
    isOpen: function () { return state.open; }
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();





