/* ==========================================================================
   RINCÓN TURBOPODER — chat de producción
   Se monta dentro de /turbopoder (turbopoder-api.js) y usa Postgres +
   Cloudinary. Visitantes con JWT propio, administradores con la sesión
   Surface, SSE para tiempo real y WebRTC para llamadas.
   ========================================================================== */

import crypto from 'node:crypto';

const CHAT_PREFIX = '/chat';
const MAX_IMAGES = 4;
const MAX_VIDEOS = 1;
const IMAGE_MB = 10;
const VIDEO_MB = 40;
const TEXT_MAX = 2000;
const PAGE_SIZE = 40;
const TOKEN_DAYS = 30;

export function registerTurboPoderChat(router, deps) {
  const options = deps || {};
  const pool = options.pool;
  const upload = options.upload;
  const jwt = options.jwt;
  const getStudioSecret = options.getStudioSecret;
  const actorFor = options.actorFor;
  const fail = options.fail;
  const wrap = options.wrap;

  if (!pool || !upload || !jwt || typeof getStudioSecret !== 'function' ||
      typeof actorFor !== 'function' || typeof fail !== 'function' || typeof wrap !== 'function') {
    console.warn('[TURBOPODER CHAT] Faltan dependencias; el chat no se monta.');
    return;
  }

  /* ------------------------------ utilidades ------------------------------ */

  function text(value, max) {
    return String(value == null ? '' : value).replace(/\u0000/g, '').trim().slice(0, max);
  }

  function bool(value) {
    return value === true || value === 'true' || value === 1 || value === '1';
  }

  function parseJson(value, fallback) {
    if (value == null || value === '') return fallback;
    if (typeof value === 'object') return value;
    try { return JSON.parse(String(value)); } catch (error) { return fallback; }
  }

  function iso(value) {
    if (!value) return null;
    const date = value instanceof Date ? value : new Date(value);
    return Number.isNaN(date.getTime()) ? null : date.toISOString();
  }

  function safeHttpUrl(value) {
    const url = String(value || '').trim();
    return /^https?:\/\//i.test(url) ? url : '';
  }

  function durationLabel(seconds) {
    const total = Math.max(0, Math.floor(Number(seconds) || 0));
    return Math.floor(total / 60) + ':' + String(total % 60).padStart(2, '0');
  }

  function messagePreview(message) {
    if (!message) return '';
    if (message.kind === 'product' && message.product) return 'Producto: ' + message.product.name;
    if (message.kind === 'call' && message.call) {
      const kind = message.call.kind === 'video' ? 'Videollamada' : 'Llamada de voz';
      if (message.call.status === 'ended') return kind + ' · ' + durationLabel(message.call.duration);
      if (message.call.status === 'declined') return kind + ' · rechazada';
      if (message.call.status === 'missed') return kind + ' · perdida';
      if (message.call.status === 'cancelled') return kind + ' · cancelada';
      if (message.call.status === 'failed') return kind + ' · sin conexión';
      return kind;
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

  function sanitizeProduct(input) {
    const raw = parseJson(input, null);
    if (!raw || typeof raw !== 'object') return null;
    const name = text(raw.name, 120);
    if (!name) return null;
    const id = Number(raw.id);
    return {
      id: Number.isFinite(id) && id > 0 ? id : null,
      name: name,
      price: Number.isFinite(Number(raw.price)) ? Number(raw.price) : 0,
      imageUrl: safeHttpUrl(raw.imageUrl),
      emoji: text(raw.emoji, 8) || '📦',
      storeName: text(raw.storeName, 80) || 'Rincón Turbopoder'
    };
  }

  function sanitizeReply(input) {
    const raw = parseJson(input, null);
    if (!raw || typeof raw !== 'object') return null;
    const body = text(raw.body, 180);
    if (!body) return null;
    return {
      id: text(raw.id, 80),
      senderName: text(raw.senderName, 80) || 'Mensaje',
      body: body
    };
  }

  async function loadProduct(productId) {
    const id = Number(productId);
    if (!Number.isFinite(id) || id <= 0) return null;
    const result = await pool.query(
      `SELECT p.id, p.name, p.price, p.image_url, p.image_urls, p.emoji, s.name AS store_name
         FROM turbopoder_products p
         JOIN turbopoder_stores s ON s.id = p.store_id
        WHERE p.id = $1 LIMIT 1`,
      [id]
    );
    const row = result.rows[0];
    if (!row) return null;
    let imageUrl = safeHttpUrl(row.image_url);
    const images = Array.isArray(row.image_urls) ? row.image_urls : parseJson(row.image_urls, []);
    if (images.length) {
      const first = safeHttpUrl(images[0]);
      if (first) imageUrl = first;
    }
    return {
      id: Number(row.id),
      name: row.name,
      price: Number(row.price) || 0,
      imageUrl: imageUrl,
      emoji: row.emoji || '📦',
      storeName: row.store_name || 'Rincón Turbopoder'
    };
  }

  async function authoritativeProduct(input) {
    const raw = parseJson(input, null);
    if (!raw || typeof raw !== 'object') return null;
    if (raw.id) {
      const loaded = await loadProduct(raw.id);
      if (loaded) return loaded;
    }
    return sanitizeProduct(raw);
  }

  /* --------------------------------- tablas -------------------------------- */

  let tablesReady = null;

  function ensureChatTables() {
    if (!tablesReady) {
      tablesReady = (async function () {
        await pool.query(`
          CREATE TABLE IF NOT EXISTS turbopoder_chat_threads (
            id BIGSERIAL PRIMARY KEY,
            visitor_id UUID NOT NULL,
            visitor_name VARCHAR(80) NOT NULL,
            visitor_email VARCHAR(160) NOT NULL DEFAULT '',
            status VARCHAR(20) NOT NULL DEFAULT 'open',
            product JSONB,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_message_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_message_preview VARCHAR(180) NOT NULL DEFAULT '',
            visitor_last_read_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            admin_last_read_at TIMESTAMPTZ,
            archived_at TIMESTAMPTZ
          )
        `);
        await pool.query(`
          CREATE TABLE IF NOT EXISTS turbopoder_chat_messages (
            id BIGSERIAL PRIMARY KEY,
            thread_id BIGINT NOT NULL REFERENCES turbopoder_chat_threads(id) ON DELETE CASCADE,
            client_id VARCHAR(64) NOT NULL DEFAULT '',
            sender_role VARCHAR(10) NOT NULL,
            sender_name VARCHAR(80) NOT NULL,
            body TEXT NOT NULL DEFAULT '',
            kind VARCHAR(20) NOT NULL DEFAULT 'text',
            media JSONB NOT NULL DEFAULT '[]'::jsonb,
            product JSONB,
            reply_to JSONB,
            call_data JSONB,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            read_at TIMESTAMPTZ
          )
        `);
        await pool.query(`
          CREATE TABLE IF NOT EXISTS turbopoder_chat_calls (
            id BIGSERIAL PRIMARY KEY,
            thread_id BIGINT NOT NULL REFERENCES turbopoder_chat_threads(id) ON DELETE CASCADE,
            caller_role VARCHAR(10) NOT NULL,
            kind VARCHAR(10) NOT NULL,
            status VARCHAR(20) NOT NULL DEFAULT 'ringing',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            answered_at TIMESTAMPTZ,
            ended_at TIMESTAMPTZ,
            duration INTEGER NOT NULL DEFAULT 0,
            logged BOOLEAN NOT NULL DEFAULT FALSE
          )
        `);
        await pool.query(`
          CREATE TABLE IF NOT EXISTS turbopoder_chat_push_keys (
            id INTEGER PRIMARY KEY,
            public_key TEXT NOT NULL,
            private_key TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
          )
        `);
        await pool.query(`
          CREATE TABLE IF NOT EXISTS turbopoder_chat_push_subscriptions (
            id BIGSERIAL PRIMARY KEY,
            endpoint TEXT UNIQUE NOT NULL,
            role VARCHAR(10) NOT NULL,
            visitor_id UUID,
            admin_name VARCHAR(120),
            subscription JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
          )
        `);
        await pool.query('CREATE INDEX IF NOT EXISTS idx_tp_chat_threads_visitor ON turbopoder_chat_threads(visitor_id, last_message_at DESC)').catch(function () {});
        await pool.query('CREATE INDEX IF NOT EXISTS idx_tp_chat_threads_status ON turbopoder_chat_threads(status, last_message_at DESC)').catch(function () {});
        await pool.query('CREATE INDEX IF NOT EXISTS idx_tp_chat_messages_thread ON turbopoder_chat_messages(thread_id, created_at)').catch(function () {});
        await pool.query('CREATE INDEX IF NOT EXISTS idx_tp_chat_calls_thread ON turbopoder_chat_calls(thread_id, status)').catch(function () {});
        await pool.query('CREATE INDEX IF NOT EXISTS idx_tp_chat_push_role ON turbopoder_chat_push_subscriptions(role, visitor_id)').catch(function () {});
      })().catch(function (error) {
        tablesReady = null;
        throw error;
      });
    }
    return tablesReady;
  }

  /* -------------------------------- web push -------------------------------- */

  let webpushLib = null;
  let vapidCache = null;

  async function loadWebPush() {
    if (webpushLib) return webpushLib;
    try {
      const mod = await import('web-push');
      webpushLib = mod.default || mod;
      return webpushLib;
    } catch (error) {
      throw fail(503, 'Las notificaciones push no están configuradas en el servidor.');
    }
  }

  async function ensureVapid() {
    if (vapidCache) return vapidCache;
    const webpush = await loadWebPush();
    await ensureChatTables();
    let result = await pool.query('SELECT public_key, private_key FROM turbopoder_chat_push_keys WHERE id = 1 LIMIT 1');
    if (!result.rows.length) {
      const keys = webpush.generateVAPIDKeys();
      await pool.query(
        'INSERT INTO turbopoder_chat_push_keys (id, public_key, private_key) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING',
        [keys.publicKey, keys.privateKey]
      );
      result = await pool.query('SELECT public_key, private_key FROM turbopoder_chat_push_keys WHERE id = 1 LIMIT 1');
    }
    const row = result.rows[0];
    if (!row) throw fail(503, 'No pudimos preparar las notificaciones push.');
    webpush.setVapidDetails(
      String(process.env.TP_CHAT_VAPID_SUBJECT || 'mailto:noreply@owsdatabase.com'),
      row.public_key,
      row.private_key
    );
    vapidCache = { publicKey: row.public_key, privateKey: row.private_key, webpush: webpush };
    return vapidCache;
  }

  async function sendPushToRows(rows, payload) {
    if (!rows || !rows.length) return;
    let ctx;
    try {
      ctx = await ensureVapid();
    } catch (error) {
      return;
    }
    const data = JSON.stringify(payload);
    await Promise.all(rows.map(async function (row) {
      try {
        await ctx.webpush.sendNotification(row.subscription, data, { TTL: 3600, urgency: 'high' });
      } catch (error) {
        const status = Number(error && error.statusCode);
        if (status === 404 || status === 410) {
          await pool.query('DELETE FROM turbopoder_chat_push_subscriptions WHERE endpoint = $1', [row.endpoint]).catch(function () {});
        }
      }
    }));
  }

  async function pushToAdmins(payload) {
    const rows = await pool.query('SELECT endpoint, subscription FROM turbopoder_chat_push_subscriptions WHERE role = $1', ['admin']);
    await sendPushToRows(rows.rows, payload);
  }

  async function pushToVisitor(visitorId, payload) {
    const rows = await pool.query(
      'SELECT endpoint, subscription FROM turbopoder_chat_push_subscriptions WHERE role = $1 AND visitor_id = $2::uuid',
      ['visitor', visitorId]
    );
    await sendPushToRows(rows.rows, payload);
  }

  async function hasPushSubscription(roleName, visitorId) {
    const result = roleName === 'admin'
      ? await pool.query('SELECT 1 FROM turbopoder_chat_push_subscriptions WHERE role = $1 LIMIT 1', ['admin'])
      : await pool.query(
        'SELECT 1 FROM turbopoder_chat_push_subscriptions WHERE role = $1 AND visitor_id = $2::uuid LIMIT 1',
        ['visitor', visitorId]
      );
    return result.rows.length > 0;
  }

  function messagePushPayload(thread, message, senderRole) {
    const toAdmin = senderRole === 'visitor';
    const title = toAdmin ? (thread.visitor_name || 'Visitante') : 'Rincón Turbopoder';
    const body = text(messagePreview(message), 140) || 'Nuevo mensaje';
    const threadId = String(thread.id);
    return {
      title: title,
      body: body,
      tag: 'tp-chat-' + threadId,
      threadId: threadId,
      url: '/rincon-turbopoder/?chat=' + encodeURIComponent(threadId)
    };
  }

  function callPushPayload(thread, call, callerRole) {
    const title = callerRole === 'admin'
      ? 'Rincón Turbopoder'
      : (thread.visitor_name || 'Un cliente');
    const body = (call.kind === 'video' ? 'Videollamada' : 'Llamada de voz') + ' entrante';
    const threadId = String(thread.id);
    return {
      title: title,
      body: body,
      tag: 'tp-call-' + call.id,
      threadId: threadId,
      url: '/rincon-turbopoder/?chat=' + encodeURIComponent(threadId)
    };
  }

  function queueMessagePush(thread, message, senderRole) {
    const payload = messagePushPayload(thread, message, senderRole);
    const task = senderRole === 'visitor'
      ? pushToAdmins(payload)
      : pushToVisitor(thread.visitor_id, payload);
    task.catch(function () {});
  }

  /* ---------------------------------- auth --------------------------------- */

  function chatSecret() {
    const base = getStudioSecret();
    if (!base) throw fail(500, 'El chat no está configurado en el servidor.');
    return crypto.createHash('sha256').update(String(base) + ':turbopoder-chat:v1').digest('hex');
  }

  function signVisitorToken(visitor) {
    return jwt.sign({
      chat: 'turbopoder-chat',
      vid: visitor.vid,
      name: visitor.name,
      email: visitor.email
    }, chatSecret(), { expiresIn: TOKEN_DAYS + 'd' });
  }

  function verifyVisitorToken(token) {
    try {
      const payload = jwt.verify(token, chatSecret());
      if (!payload || payload.chat !== 'turbopoder-chat' || !payload.vid) return null;
      return {
        role: 'visitor',
        vid: String(payload.vid),
        name: text(payload.name, 60) || 'Visitante',
        email: text(payload.email, 160)
      };
    } catch (error) { return null; }
  }

  function bearerToken(req) {
    const header = String(req.headers.authorization || '');
    if (header.toLowerCase().indexOf('bearer ') !== 0) return '';
    return header.slice(7).trim();
  }

  async function adminFromToken(token) {
    if (!token) return null;
    try {
      const admin = await actorFor({ headers: { authorization: 'Bearer ' + token } });
      if (!admin || !admin.isAdmin) return null;
      return { role: 'admin', id: admin.id, name: admin.username || 'Administrador' };
    } catch (error) { return null; }
  }

  async function chatActor(req, tokenOverride) {
    const token = tokenOverride || bearerToken(req);
    if (!token) return null;
    const visitor = verifyVisitorToken(token);
    if (visitor) return visitor;
    return adminFromToken(token);
  }

  async function requireChatActor(req, tokenOverride) {
    const actor = await chatActor(req, tokenOverride);
    if (!actor) throw fail(401, 'Tu sesión del chat no es válida. Volvé a entrar.');
    return actor;
  }

  /* ------------------------------- presencia -------------------------------- */

  const streams = new Set();
  const visitorCounts = new Map();
  let adminCount = 0;

  function isAdminOnline() { return adminCount > 0; }

  function isVisitorOnline(vid) {
    return (visitorCounts.get(String(vid)) || 0) > 0;
  }

  function writeEvent(client, event, data) {
    try {
      client.res.write('event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n');
      if (typeof client.res.flush === 'function') client.res.flush();
    } catch (error) {
      removeClient(client);
    }
  }

  function broadcast(event, data, filter) {
    for (const client of Array.from(streams)) {
      if (filter && !filter(client)) continue;
      writeEvent(client, event, data);
    }
  }

  function sendToRole(role, event, data) {
    broadcast(event, data, function (client) { return client.role === role; });
  }

  function sendToAdmins(event, data) { sendToRole('admin', event, data); }
  function sendToVisitors(event, data) { sendToRole('visitor', event, data); }

  function sendToThread(visitorId, event, data) {
    broadcast(event, data, function (client) {
      return client.role === 'admin' || (client.role === 'visitor' && client.vid === visitorId);
    });
  }

  function sendToOther(visitorId, role, event, data) {
    broadcast(event, data, function (client) {
      if (client.role === role) return false;
      if (client.role === 'admin') return true;
      return client.vid === visitorId;
    });
  }

  function removeClient(client) {
    if (!client || client.closed) return;
    client.closed = true;
    streams.delete(client);
    if (client.role === 'admin') {
      adminCount = Math.max(0, adminCount - 1);
      if (adminCount === 0) sendToVisitors('presence', { role: 'admin', online: false });
    } else if (client.role === 'visitor') {
      const current = visitorCounts.get(client.vid) || 0;
      if (current <= 1) {
        visitorCounts.delete(client.vid);
        sendToAdmins('presence', { role: 'visitor', visitorId: client.vid, online: false });
      } else {
        visitorCounts.set(client.vid, current - 1);
      }
    }
    try { client.res.end(); } catch (error) {}
  }

  let heartbeat = null;
  if (!heartbeat) {
    heartbeat = setInterval(function () {
      for (const client of Array.from(streams)) {
        try {
          client.res.write('event: ping\ndata: {}\n\n');
          if (typeof client.res.flush === 'function') client.res.flush();
        } catch (error) {
          removeClient(client);
        }
      }
    }, 25000);
    if (heartbeat.unref) heartbeat.unref();
  }

  /* ------------------------------ filas y vistas ---------------------------- */

  const THREAD_COLUMNS = `
    t.*,
    (SELECT COUNT(*) FROM turbopoder_chat_messages m
      WHERE m.thread_id = t.id AND m.sender_role = 'admin'
        AND m.created_at > COALESCE(t.visitor_last_read_at, t.created_at))::int AS visitor_unread,
    (SELECT COUNT(*) FROM turbopoder_chat_messages m
      WHERE m.thread_id = t.id AND m.sender_role = 'visitor'
        AND (t.admin_last_read_at IS NULL OR m.created_at > t.admin_last_read_at))::int AS admin_unread
  `;

  function mapThreadRow(row) {
    if (!row) return null;
    return {
      id: String(row.id),
      visitorId: row.visitor_id,
      visitorName: row.visitor_name,
      visitorEmail: row.visitor_email || '',
      status: row.status,
      online: isVisitorOnline(row.visitor_id),
      product: row.product || null,
      createdAt: iso(row.created_at),
      lastMessageAt: iso(row.last_message_at || row.created_at),
      lastMessagePreview: row.last_message_preview || '',
      visitorUnread: Number(row.visitor_unread) || 0,
      adminUnread: Number(row.admin_unread) || 0
    };
  }

  function mapMessageRow(row) {
    if (!row) return null;
    return {
      id: String(row.id),
      threadId: String(row.thread_id),
      clientId: row.client_id || '',
      senderRole: row.sender_role,
      senderName: row.sender_name,
      body: row.body || '',
      kind: row.kind || 'text',
      media: Array.isArray(row.media) ? row.media : parseJson(row.media, []),
      product: row.product || null,
      replyTo: row.reply_to || null,
      call: row.call_data || null,
      createdAt: iso(row.created_at),
      readAt: iso(row.read_at)
    };
  }

  function mapCallRow(row, viewerRole, thread) {
    if (!row) return null;
    return {
      id: String(row.id),
      threadId: String(row.thread_id),
      kind: row.kind,
      status: row.status,
      callerRole: row.caller_role,
      createdAt: iso(row.created_at),
      answeredAt: iso(row.answered_at),
      endedAt: iso(row.ended_at),
      duration: Number(row.duration) || 0,
      peerName: viewerRole === 'admin'
        ? (thread ? thread.visitor_name : 'Cliente')
        : 'Rincón Turbopoder'
    };
  }

  async function fetchThreads(actor, status) {
    const params = [];
    const where = [];
    if (actor.role === 'visitor') {
      params.push(actor.vid);
      where.push('t.visitor_id = $' + params.length + '::uuid');
    }
    if (status && status !== 'all') {
      params.push(status);
      where.push('t.status = $' + params.length);
    }
    const sql = 'SELECT ' + THREAD_COLUMNS + ' FROM turbopoder_chat_threads t' +
      (where.length ? ' WHERE ' + where.join(' AND ') : '') +
      ' ORDER BY t.last_message_at DESC LIMIT 200';
    const result = await pool.query(sql, params);
    return result.rows.map(mapThreadRow);
  }

  async function fetchThread(threadId) {
    const result = await pool.query(
      'SELECT ' + THREAD_COLUMNS + ' FROM turbopoder_chat_threads t WHERE t.id = $1 LIMIT 1',
      [numericId(threadId)]
    );
    return result.rows[0] || null;
  }

  async function latestOpenThread(vid) {
    const result = await pool.query(
      `SELECT ${THREAD_COLUMNS} FROM turbopoder_chat_threads t
        WHERE t.visitor_id = $1::uuid AND t.status <> 'archived'
        ORDER BY t.last_message_at DESC LIMIT 1`,
      [vid]
    );
    return result.rows[0] || null;
  }

  function canAccess(actor, thread) {
    if (!actor || !thread) return false;
    return actor.role === 'admin' || String(thread.visitor_id) === actor.vid;
  }

  async function readyPayload(actor) {
    const threads = await fetchThreads(actor, 'all');
    const unread = threads.reduce(function (sum, thread) {
      return sum + (actor.role === 'admin' ? thread.adminUnread : thread.visitorUnread);
    }, 0);
    return {
      role: actor.role,
      adminOnline: isAdminOnline(),
      unread: unread,
      threads: threads
    };
  }

  /* -------------------------------- sesión ---------------------------------- */

  router.post(CHAT_PREFIX + '/session', wrap(async function (req, res) {
    await ensureChatTables();
    const body = req.body || {};
    const name = text(body.name, 60);
    const email = text(body.email, 160);
    if (name.length < 2) throw fail(400, 'Escribí tu nombre para empezar el chat.');
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw fail(400, 'Revisá el email: parece incompleto.');
    const current = await chatActor(req);
    const vid = current && current.role === 'visitor' ? current.vid : crypto.randomUUID();
    await pool.query(
      'UPDATE turbopoder_chat_threads SET visitor_name = $2, visitor_email = $3 WHERE visitor_id = $1::uuid',
      [vid, name, email]
    );
    const thread = await latestOpenThread(vid);
    res.json({
      token: signVisitorToken({ vid: vid, name: name, email: email }),
      visitor: { id: vid, name: name, email: email },
      adminOnline: isAdminOnline(),
      thread: thread ? mapThreadRow(thread) : null
    });
  }));

  router.get(CHAT_PREFIX + '/session', wrap(async function (req, res) {
    const actor = await requireChatActor(req);
    if (actor.role === 'admin') {
      return res.json({ visitor: null, admin: true, adminOnline: true, thread: null });
    }
    await pool.query(
      'UPDATE turbopoder_chat_threads SET visitor_name = $2, visitor_email = $3 WHERE visitor_id = $1::uuid',
      [actor.vid, actor.name, actor.email]
    );
    const thread = await latestOpenThread(actor.vid);
    res.json({
      visitor: { id: actor.vid, name: actor.name, email: actor.email },
      adminOnline: isAdminOnline(),
      thread: thread ? mapThreadRow(thread) : null
    });
  }));

  /* ------------------------------ push (web) ------------------------------- */

  router.get(CHAT_PREFIX + '/push/key', wrap(async function (req, res) {
    await ensureChatTables();
    const vapid = await ensureVapid();
    res.json({ publicKey: vapid.publicKey });
  }));

  router.post(CHAT_PREFIX + '/push/subscribe', wrap(async function (req, res) {
    await ensureChatTables();
    const actor = await requireChatActor(req);
    const subscription = req.body && req.body.subscription;
    if (!subscription || typeof subscription !== 'object' || !subscription.endpoint ||
        !subscription.keys || !subscription.keys.p256dh || !subscription.keys.auth) {
      throw fail(400, 'La suscripción de notificaciones está incompleta.');
    }
    const endpoint = text(subscription.endpoint, 800);
    if (!/^https:\/\//i.test(endpoint)) throw fail(400, 'La suscripción de notificaciones no es válida.');
    const visitorId = actor.role === 'visitor' ? actor.vid : null;
    const adminName = actor.role === 'admin' ? actor.name : null;
    await pool.query(
      `INSERT INTO turbopoder_chat_push_subscriptions
        (endpoint, role, visitor_id, admin_name, subscription)
       VALUES ($1, $2, $3::uuid, $4, $5::jsonb)
       ON CONFLICT (endpoint) DO UPDATE SET
         role = EXCLUDED.role,
         visitor_id = EXCLUDED.visitor_id,
         admin_name = EXCLUDED.admin_name,
         subscription = EXCLUDED.subscription,
         updated_at = NOW()`,
      [endpoint, actor.role, visitorId, adminName, JSON.stringify(subscription)]
    );
    res.json({ ok: true });
  }));

  router.post(CHAT_PREFIX + '/push/unsubscribe', wrap(async function (req, res) {
    await ensureChatTables();
    const actor = await requireChatActor(req);
    const endpoint = text(req.body && req.body.endpoint, 800);
    if (!endpoint) throw fail(400, 'Falta el identificador de la suscripción.');
    if (actor.role === 'visitor') {
      await pool.query(
        'DELETE FROM turbopoder_chat_push_subscriptions WHERE endpoint = $1 AND role = $2 AND visitor_id = $3::uuid',
        [endpoint, 'visitor', actor.vid]
      );
    } else {
      await pool.query(
        'DELETE FROM turbopoder_chat_push_subscriptions WHERE endpoint = $1 AND role = $2',
        [endpoint, 'admin']
      );
    }
    res.json({ ok: true });
  }));

  /* --------------------------------- hilos ---------------------------------- */

  router.get(CHAT_PREFIX + '/threads', wrap(async function (req, res) {
    await ensureChatTables();
    const actor = await requireChatActor(req);
    const status = text(req.query.status, 20) || 'all';
    const threads = await fetchThreads(actor, status);
    res.json({ threads: threads });
  }));

  router.post(CHAT_PREFIX + '/threads', wrap(async function (req, res) {
    await ensureChatTables();
    const actor = await requireChatActor(req);
    if (actor.role !== 'visitor') throw fail(403, 'El administrador no abre conversaciones nuevas.');
    const body = req.body || {};
    let product = await authoritativeProduct(body.product);
    if (!product && body.productId) product = await loadProduct(body.productId);

    const existing = await latestOpenThread(actor.vid);
    if (existing) {
      if (product) {
        const count = await pool.query('SELECT COUNT(*)::int AS total FROM turbopoder_chat_messages WHERE thread_id = $1', [existing.id]);
        if (!count.rows[0] || Number(count.rows[0].total) === 0) {
          const updated = await pool.query(
            'UPDATE turbopoder_chat_threads SET product = $2::jsonb WHERE id = $1 RETURNING id',
            [existing.id, product ? JSON.stringify(product) : null]
          );
          if (updated.rows.length) {
            const fresh = await fetchThread(existing.id);
            return res.json({ thread: mapThreadRow(fresh) });
          }
        }
      }
      return res.json({ thread: mapThreadRow(existing) });
    }

    const inserted = await pool.query(
      `INSERT INTO turbopoder_chat_threads
        (visitor_id, visitor_name, visitor_email, product, last_message_at, visitor_last_read_at)
       VALUES ($1::uuid, $2, $3, $4::jsonb, NOW(), NOW())
       RETURNING id`,
      [actor.vid, actor.name, actor.email, product ? JSON.stringify(product) : null]
    );
    const fresh = await fetchThread(inserted.rows[0].id);
    const view = mapThreadRow(fresh);
    sendToAdmins('thread', { thread: view });
    res.status(201).json({ thread: view });
  }));

  router.patch(CHAT_PREFIX + '/threads/:id', wrap(async function (req, res) {
    await ensureChatTables();
    const actor = await requireChatActor(req);
    if (actor.role !== 'admin') throw fail(403, 'Solo el administrador puede archivar conversaciones.');
    const thread = await fetchThread(req.params.id);
    if (!thread) throw fail(404, 'Esa conversación no existe.');
    const body = req.body || {};
    const status = body.status === 'archived' ? 'archived' : (body.status === 'open' ? 'open' : '');
    if (!status) throw fail(400, 'Estado de conversación inválido.');
    await pool.query(
      'UPDATE turbopoder_chat_threads SET status = $2, archived_at = CASE WHEN $2 = \'archived\' THEN NOW() ELSE NULL END WHERE id = $1',
      [thread.id, status]
    );
    const fresh = await fetchThread(thread.id);
    const view = mapThreadRow(fresh);
    sendToThread(thread.visitor_id, 'thread', { thread: view });
    res.json({ thread: view });
  }));

  /* -------------------------------- mensajes -------------------------------- */

  function uploadedFiles(req, field) {
    const files = req.files && req.files[field];
    return Array.isArray(files) ? files : [];
  }

  function fileUrl(file) {
    return safeHttpUrl(file && (file.path || file.secure_url || file.url));
  }

  function chatMediaFields(req, res, next) {
    // Autenticamos antes de subir nada a Cloudinary: así un desconocido no
    // puede usar el endpoint como almacenamiento gratuito.
    chatActor(req).then(function (actor) {
      if (!actor) return next(fail(401, 'Tu sesión del chat no es válida. Volvé a entrar.'));
      req.chatActor = actor;
      upload.fields([
        { name: 'images', maxCount: MAX_IMAGES },
        { name: 'videos', maxCount: MAX_VIDEOS }
      ])(req, res, function (error) {
        if (!error) return next();
        if (error.code === 'LIMIT_FILE_SIZE') {
          return next(fail(400, 'El archivo supera el tamaño permitido (fotos hasta ' + IMAGE_MB + ' MB, videos hasta ' + VIDEO_MB + ' MB).'));
        }
        if (error.code === 'LIMIT_FILE_COUNT' || error.code === 'LIMIT_UNEXPECTED_FILE') {
          return next(fail(400, 'Se adjuntaron más archivos de los permitidos.'));
        }
        return next(fail(400, 'Revisá los archivos: ' + (error.message || 'adjunto inválido')));
      });
    }).catch(next);
  }

  async function messageFields(req) {
    const body = req.body || {};
    const bodyText = text(body.body, TEXT_MAX + 1);
    if (bodyText.length > TEXT_MAX) throw fail(400, 'El mensaje supera los ' + TEXT_MAX + ' caracteres.');
    const images = uploadedFiles(req, 'images');
    const videos = uploadedFiles(req, 'videos');
    if (images.length > MAX_IMAGES) throw fail(400, 'Hasta ' + MAX_IMAGES + ' fotos por mensaje.');
    if (videos.length > MAX_VIDEOS) throw fail(400, 'Solo se puede enviar un video por mensaje.');
    const media = [];
    images.forEach(function (file) {
      if (Number(file.size) > IMAGE_MB * 1024 * 1024) throw fail(400, 'Cada foto puede pesar hasta ' + IMAGE_MB + ' MB.');
      const url = fileUrl(file);
      if (url) media.push({ type: 'image', url: url, name: text(file.originalname, 120) || 'Foto' });
    });
    videos.forEach(function (file) {
      if (Number(file.size) > VIDEO_MB * 1024 * 1024) throw fail(400, 'El video puede pesar hasta ' + VIDEO_MB + ' MB.');
      const url = fileUrl(file);
      if (url) media.push({ type: 'video', url: url, name: text(file.originalname, 120) || 'Video' });
    });
    return {
      body: bodyText,
      clientId: text(body.clientId, 64),
      replyTo: sanitizeReply(body.replyTo),
      product: await authoritativeProduct(body.product),
      media: media
    };
  }

  async function appendMessage(thread, actor, payload) {
    if (!payload.body && !payload.media.length && !payload.product) {
      throw fail(400, 'Escribí un mensaje o adjuntá una foto, un video o un producto.');
    }
    const senderName = actor.role === 'admin' ? actor.name : thread.visitor_name;
    const kind = payload.product ? 'product' : 'text';
    const preview = text(messagePreview({
      kind: kind,
      body: payload.body,
      media: payload.media,
      product: payload.product,
      call: null
    }), 140);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const inserted = await client.query(
        `INSERT INTO turbopoder_chat_messages
          (thread_id, client_id, sender_role, sender_name, body, kind, media, product, reply_to)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9::jsonb)
         RETURNING *`,
        [
          thread.id,
          payload.clientId || '',
          actor.role,
          senderName,
          payload.body || '',
          kind,
          JSON.stringify(payload.media || []),
          payload.product ? JSON.stringify(payload.product) : null,
          payload.replyTo ? JSON.stringify(payload.replyTo) : null
        ]
      );
      await client.query(
        `UPDATE turbopoder_chat_threads
            SET last_message_at = $2, last_message_preview = $3, status = 'open', archived_at = NULL
          WHERE id = $1`,
        [thread.id, inserted.rows[0].created_at, preview]
      );
      await client.query('COMMIT');
      const fresh = await fetchThread(thread.id);
      const view = mapThreadRow(fresh);
      const message = mapMessageRow(inserted.rows[0]);
      sendToThread(thread.visitor_id, 'message', { thread: view, message: message });
      queueMessagePush(thread, message, actor.role);
      return { thread: view, message: message };
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch (rollbackError) {}
      throw error;
    } finally {
      client.release();
    }
  }

  router.get(CHAT_PREFIX + '/threads/:id/messages', wrap(async function (req, res) {
    await ensureChatTables();
    const actor = await requireChatActor(req);
    const thread = await fetchThread(req.params.id);
    if (!thread) throw fail(404, 'Esa conversación no existe.');
    if (!canAccess(actor, thread)) throw fail(403, 'No podés ver esta conversación.');
    const limit = Math.min(80, Math.max(1, Number(req.query.limit) || PAGE_SIZE));
    let before = null;
    if (req.query.before) {
      const when = new Date(String(req.query.before));
      if (!Number.isNaN(when.getTime())) before = when;
    }
    const result = await pool.query(
      `SELECT * FROM turbopoder_chat_messages
        WHERE thread_id = $1 AND ($2::timestamptz IS NULL OR created_at < $2::timestamptz)
        ORDER BY created_at DESC, id DESC
        LIMIT $3`,
      [thread.id, before, limit + 1]
    );
    const hasMore = result.rows.length > limit;
    const page = result.rows.slice(0, limit).reverse();
    res.json({ messages: page.map(mapMessageRow), hasMore: hasMore });
  }));

  router.post(CHAT_PREFIX + '/threads/:id/messages', chatMediaFields, wrap(async function (req, res) {
    await ensureChatTables();
    const actor = req.chatActor || await requireChatActor(req);
    const thread = await fetchThread(req.params.id);
    if (!thread) throw fail(404, 'Esa conversación no existe.');
    if (!canAccess(actor, thread)) throw fail(403, 'No podés escribir en esta conversación.');
    const payload = await messageFields(req);
    const data = await appendMessage(thread, actor, payload);
    res.status(201).json(data);
  }));

  router.post(CHAT_PREFIX + '/threads/:id/read', wrap(async function (req, res) {
    await ensureChatTables();
    const actor = await requireChatActor(req);
    const thread = await fetchThread(req.params.id);
    if (!thread) throw fail(404, 'Esa conversación no existe.');
    if (!canAccess(actor, thread)) throw fail(403, 'No podés abrir esta conversación.');
    const at = new Date();
    const column = actor.role === 'admin' ? 'admin_last_read_at' : 'visitor_last_read_at';
    await pool.query('UPDATE turbopoder_chat_threads SET ' + column + ' = $2 WHERE id = $1', [thread.id, at]);
    await pool.query(
      'UPDATE turbopoder_chat_messages SET read_at = $2 WHERE thread_id = $1 AND sender_role <> $3 AND read_at IS NULL',
      [thread.id, at, actor.role]
    );
    sendToOther(thread.visitor_id, actor.role, 'read', {
      threadId: String(thread.id),
      role: actor.role,
      at: at.toISOString()
    });
    res.json({ ok: true, at: at.toISOString() });
  }));

  router.post(CHAT_PREFIX + '/threads/:id/typing', wrap(async function (req, res) {
    await ensureChatTables();
    const actor = await requireChatActor(req);
    const thread = await fetchThread(req.params.id);
    if (!thread) throw fail(404, 'Esa conversación no existe.');
    if (!canAccess(actor, thread)) throw fail(403, 'No podés escribir en esta conversación.');
    const body = req.body || {};
    sendToOther(thread.visitor_id, actor.role, 'typing', {
      threadId: String(thread.id),
      role: actor.role,
      name: actor.role === 'admin' ? actor.name : thread.visitor_name,
      typing: bool(body.typing)
    });
    res.json({ ok: true });
  }));

  /* -------------------------------- llamadas -------------------------------- */

  function numericId(value) {
    const id = Number(value);
    if (!Number.isFinite(id) || id <= 0 || Math.floor(id) !== id) throw fail(404, 'Ese recurso no existe.');
    return String(id);
  }

  async function fetchCall(callId) {
    const result = await pool.query('SELECT * FROM turbopoder_chat_calls WHERE id = $1 LIMIT 1', [numericId(callId)]);
    return result.rows[0] || null;
  }

  async function activeCallForThread(threadId) {
    const result = await pool.query(
      `SELECT * FROM turbopoder_chat_calls
        WHERE thread_id = $1 AND status IN ('ringing', 'active')
        ORDER BY id DESC LIMIT 1`,
      [threadId]
    );
    return result.rows[0] || null;
  }

  async function activeCallsFor(actor) {
    const params = [];
    let scope = 'TRUE';
    if (actor.role === 'visitor') {
      params.push(actor.vid);
      scope = 't.visitor_id = $1::uuid';
    }
    const result = await pool.query(
      `SELECT c.*, t.visitor_name
         FROM turbopoder_chat_calls c
         JOIN turbopoder_chat_threads t ON t.id = c.thread_id
        WHERE c.status IN ('ringing', 'active') AND ` + scope + `
        ORDER BY c.id DESC`,
      params
    );
    return result.rows.map(function (row) {
      return mapCall(row, actor.role, { visitor_name: row.visitor_name });
    });
  }

  function mapCall(row, viewerRole, thread) {
    return mapCallRow(row, viewerRole, thread);
  }

  async function logCallMessage(thread, call) {
    if (!thread || !call || call.logged) return;
    const updated = await pool.query(
      'UPDATE turbopoder_chat_calls SET logged = TRUE WHERE id = $1 AND logged = FALSE RETURNING id',
      [call.id]
    );
    if (!updated.rows.length) return;
    const kind = call.kind === 'video' ? 'Videollamada' : 'Llamada de voz';
    const suffix = call.status === 'ended'
      ? ' · ' + durationLabel(call.duration)
      : (call.status === 'declined' ? ' · rechazada'
        : (call.status === 'missed' ? ' · perdida'
          : (call.status === 'cancelled' ? ' · cancelada'
            : (call.status === 'failed' ? ' · sin conexión' : ''))));
    const preview = text(kind + suffix, 140);
    const callData = {
      id: String(call.id),
      kind: call.kind,
      status: call.status,
      duration: Number(call.duration) || 0
    };
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const inserted = await client.query(
        `INSERT INTO turbopoder_chat_messages
          (thread_id, client_id, sender_role, sender_name, body, kind, media, call_data)
         VALUES ($1, '', $2, $3, '', 'call', '[]'::jsonb, $4::jsonb)
         RETURNING *`,
        [
          thread.id,
          call.caller_role,
          call.caller_role === 'admin' ? 'Administrador' : thread.visitor_name,
          JSON.stringify(callData)
        ]
      );
      await client.query(
        'UPDATE turbopoder_chat_threads SET last_message_at = $2, last_message_preview = $3 WHERE id = $1',
        [thread.id, inserted.rows[0].created_at, preview]
      );
      await client.query('COMMIT');
      const fresh = await fetchThread(thread.id);
      sendToThread(thread.visitor_id, 'message', {
        thread: mapThreadRow(fresh),
        message: mapMessageRow(inserted.rows[0])
      });
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch (rollbackError) {}
      console.error('[TURBOPODER CHAT] No se pudo registrar la llamada:', error.message);
    } finally {
      client.release();
    }
  }

  router.get(CHAT_PREFIX + '/calls/active', wrap(async function (req, res) {
    await ensureChatTables();
    const actor = await requireChatActor(req);
    res.json({ calls: await activeCallsFor(actor) });
  }));

  router.post(CHAT_PREFIX + '/threads/:id/calls', wrap(async function (req, res) {
    await ensureChatTables();
    const actor = await requireChatActor(req);
    const thread = await fetchThread(req.params.id);
    if (!thread) throw fail(404, 'Esa conversación no existe.');
    if (!canAccess(actor, thread)) throw fail(403, 'No podés llamar en esta conversación.');
    const body = req.body || {};
    const kind = body.kind === 'video' ? 'video' : 'audio';
    // "En línea" significa que hay una pestaña con el stream SSE abierto. Un
    // admin que cerró la pestaña pero tiene push activo también puede recibir
    // y contestar la llamada, así que no la bloqueamos en ese caso.
    if (actor.role === 'visitor' && !isAdminOnline() && !(await hasPushSubscription('admin'))) {
      throw fail(409, 'El administrador no está en línea ahora. Dejale un mensaje y te responde.');
    }
    if (actor.role === 'admin' && !isVisitorOnline(thread.visitor_id) && !(await hasPushSubscription('visitor', thread.visitor_id))) {
      throw fail(409, 'El cliente no está en línea ahora. Podés dejarle un mensaje.');
    }
    if (await activeCallForThread(thread.id)) {
      throw fail(409, 'Ya hay una llamada en curso en esta conversación.');
    }
    const inserted = await pool.query(
      `INSERT INTO turbopoder_chat_calls (thread_id, caller_role, kind, status)
        VALUES ($1, $2, $3, 'ringing') RETURNING *`,
      [thread.id, actor.role, kind]
    );
    const call = inserted.rows[0];
    const otherRole = actor.role === 'admin' ? 'visitor' : 'admin';
    sendToOther(thread.visitor_id, actor.role, 'call', {
      action: 'incoming',
      call: mapCall(call, otherRole, thread)
    });
    const callPush = callPushPayload(thread, call, actor.role);
    const callTask = actor.role === 'visitor'
      ? pushToAdmins(callPush)
      : pushToVisitor(thread.visitor_id, callPush);
    callTask.catch(function () {});
    res.status(201).json({ call: mapCall(call, actor.role, thread) });
  }));

  router.post(CHAT_PREFIX + '/calls/:id/:action', wrap(async function (req, res) {
    await ensureChatTables();
    const action = String(req.params.action || '');
    if (['answer', 'decline', 'end', 'signal'].indexOf(action) === -1) {
      throw fail(404, 'Acción de llamada desconocida.');
    }
    const actor = await requireChatActor(req);
    const call = await fetchCall(req.params.id);
    if (!call) throw fail(404, 'Esa llamada no existe.');
    const thread = await fetchThread(call.thread_id);
    if (!thread) throw fail(404, 'Esa conversación no existe.');
    if (!canAccess(actor, thread)) throw fail(403, 'No podés participar de esta llamada.');
    const body = req.body || {};
    const otherRole = actor.role === 'admin' ? 'visitor' : 'admin';

    if (action === 'answer') {
      if (actor.role === call.caller_role) throw fail(403, 'Vos iniciaste la llamada: esperá que la otra persona atienda.');
      if (call.status !== 'ringing') throw fail(409, 'La llamada ya no está sonando.');
      const updated = await pool.query(
        `UPDATE turbopoder_chat_calls
            SET status = 'active', answered_at = NOW()
          WHERE id = $1 AND status = 'ringing' RETURNING *`,
        [call.id]
      );
      if (!updated.rows.length) throw fail(409, 'La llamada ya no está sonando.');
      sendToOther(thread.visitor_id, actor.role, 'call', {
        action: 'accepted',
        call: mapCall(updated.rows[0], otherRole, thread)
      });
      return res.json({ call: mapCall(updated.rows[0], actor.role, thread) });
    }

    if (action === 'decline') {
      if (call.status !== 'ringing') throw fail(409, 'La llamada ya no está sonando.');
      const updated = await pool.query(
        `UPDATE turbopoder_chat_calls
            SET status = 'declined', ended_at = NOW()
          WHERE id = $1 AND status = 'ringing' RETURNING *`,
        [call.id]
      );
      if (!updated.rows.length) throw fail(409, 'La llamada ya no está sonando.');
      sendToOther(thread.visitor_id, actor.role, 'call', {
        action: 'declined',
        call: mapCall(updated.rows[0], otherRole, thread)
      });
      await logCallMessage(thread, updated.rows[0]);
      return res.json({ call: mapCall(updated.rows[0], actor.role, thread) });
    }

    if (action === 'end') {
      if (['ended', 'declined', 'missed', 'cancelled', 'failed'].indexOf(call.status) !== -1) {
        return res.json({ call: mapCall(call, actor.role, thread) });
      }
      let status = 'cancelled';
      let duration = 0;
      if (call.status === 'active') {
        status = 'ended';
        duration = Math.max(0, Math.round((Date.now() - new Date(call.answered_at || Date.now()).getTime()) / 1000));
      } else if (body.reason === 'missed') {
        status = 'missed';
      } else if (body.reason === 'failed') {
        status = 'failed';
      }
      const updated = await pool.query(
        `UPDATE turbopoder_chat_calls
            SET status = $2, duration = $3, ended_at = NOW()
          WHERE id = $1 RETURNING *`,
        [call.id, status, duration]
      );
      sendToOther(thread.visitor_id, actor.role, 'call', {
        action: 'ended',
        call: mapCall(updated.rows[0], otherRole, thread)
      });
      await logCallMessage(thread, updated.rows[0]);
      return res.json({ call: mapCall(updated.rows[0], actor.role, thread) });
    }

    // action === 'signal'
    if (call.status !== 'active') throw fail(409, 'La llamada todavía no está conectada.');
    const type = text(body.type, 12);
    if (type !== 'offer' && type !== 'answer' && type !== 'ice') throw fail(400, 'Señal de llamada inválida.');
    if (!body.payload || typeof body.payload !== 'object') throw fail(400, 'Señal de llamada vacía.');
    sendToOther(thread.visitor_id, actor.role, 'call', {
      action: 'signal',
      call: mapCall(call, otherRole, thread),
      signal: { type: type, payload: body.payload }
    });
    res.json({ ok: true });
  }));

  /* --------------------------------- stream --------------------------------- */

  router.get(CHAT_PREFIX + '/stream', async function (req, res) {
    let actor = null;
    try {
      actor = await chatActor(req, String(req.query.token || ''));
    } catch (error) {
      actor = null;
    }
    if (!actor) {
      return res.status(401).json({ error: 'Tu sesión del chat no es válida. Volvé a entrar.' });
    }
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    if (typeof res.flushHeaders === 'function') res.flushHeaders();
    res.write(': chat\n\n');
    const client = {
      res: res,
      role: actor.role,
      vid: actor.vid || '',
      name: actor.name,
      closed: false
    };
    streams.add(client);
    if (actor.role === 'admin') {
      adminCount += 1;
      sendToVisitors('presence', { role: 'admin', online: true });
    } else {
      visitorCounts.set(actor.vid, (visitorCounts.get(actor.vid) || 0) + 1);
      sendToAdmins('presence', { role: 'visitor', visitorId: actor.vid, online: true });
    }
    try {
      await ensureChatTables();
      const payload = await readyPayload(actor);
      writeEvent(client, 'ready', payload);
    } catch (error) {
      writeEvent(client, 'error', { error: 'No pudimos cargar tu bandeja. Reintentando…' });
    }
    req.on('close', function () { removeClient(client); });
    req.on('error', function () { removeClient(client); });
  });

  /* ---------------------------------- meta ---------------------------------- */

  router.get(CHAT_PREFIX + '/meta', function (req, res) {
    const iceServers = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] }];
    const turnUrl = String(process.env.TP_CHAT_TURN_URL || '').trim();
    if (turnUrl) {
      iceServers.push({
        urls: turnUrl.split(',').map(function (item) { return item.trim(); }).filter(Boolean),
        username: String(process.env.TP_CHAT_TURN_USERNAME || ''),
        credential: String(process.env.TP_CHAT_TURN_CREDENTIAL || '')
      });
    }
    res.json({
      ok: true,
      calls: true,
      limits: {
        images: MAX_IMAGES,
        videos: MAX_VIDEOS,
        imageMb: IMAGE_MB,
        videoMb: VIDEO_MB,
        text: TEXT_MAX
      },
      iceServers: iceServers
    });
  });

  router.get(CHAT_PREFIX + '/health', function (req, res) {
    res.json({ ok: true, service: 'turbopoder-chat' });
  });
}
