// =====================================================================
// WILD FIREWORKS - MULTIJUGADOR ONLINE
// Endpoint: /wildfireworks  (WebSocket, JSON)
// Info:     /wildfireworks/info (HTTP, despierta Render y reporta estado)
//
// Salas por codigo de 5 caracteres, hasta 20 jugadores. Cada sala nace
// publica (aparece en la lista y en la busqueda automatica) o privada
// (solo se entra con el codigo).
// El servidor es dueno de la sala, la lista de jugadores, los fuegos
// colocados y el reloj de dia/noche. Las posiciones son del cliente:
// cada jugador manda su estado y el servidor lo reparte en snapshots
// a 10 Hz. Los eventos de artificios (colocar / encender / retirar) se
// relayan y se guardan para que quien entre despues vea los que siguen
// apoyados en el predio.
// =====================================================================

import { WebSocketServer } from 'ws';

const WF_MP_PATH = '/wildfireworks';
const WF_MP_MAX_PLAYERS = 20;
const WF_MP_CODE_LENGTH = 5;
const WF_MP_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const WF_MP_TICK_MS = 100;                 // snapshots a 10 Hz
const WF_MP_DAY_CYCLE_SECONDS = 120;       // debe coincidir con DayNightCycle
const WF_MP_MAP_WARNING_SECONDS = Math.max(1, Number(process.env.WF_MP_MAP_WARN_SECONDS) || 60);
const WF_MP_HEARTBEAT_MS = 30000;
const WF_MP_MAX_PAYLOAD = 16 * 1024;
const WF_MP_MESSAGES_PER_SECOND = 150;     // margen sobre los 10 Hz de estado
const WF_MP_MAX_WORLD_ITEMS = 120;
const WF_MP_SNOW_INTERVAL_MS = 30000;       // un copo cada 30 s por sala iniciada
const WF_MP_SNOW_LIFETIME_MS = 30000;       // desaparece solo a los 30 s
const WF_MP_SNOW_DOUBLE_CHANCE = 0.2;       // 20% de que caigan dos juntos
const WF_MP_SNOW_MAX = 8;
const WF_MP_SNOW_AREA = { minX: -32, maxX: 32, minY: -15, maxY: 11 };
const WF_MP_KEY_ITEM = 'llave_2027';
const WF_MP_MAP_KEY_ITEM = 'llave_mapa_2027';
const WF_MP_KEY_DROPS = [
  { item: WF_MP_KEY_ITEM, intervalMs: 180000 },      // Llave 2027 cada 3 min, garantizada
  { item: WF_MP_MAP_KEY_ITEM, intervalMs: 300000 }   // Llave del Mapa 2027 cada 5 min, garantizada
];
const WF_MP_BITACORA_LIMIT = 100;           // entradas que conserva la sala
const WF_MP_CHEST_IDS = new Set(['snowflake_box', 'new_year_2027_box']);
const WF_MP_NAME_MAX = 18;
const WF_MP_NAME_FALLBACK = 'Artificiero';
const WF_MP_ROOMS_MIN_INTERVAL_MS = 350;   // las consultas a la lista no se atropellan

const rooms = new Map();

const round2 = (value) => Math.round(value * 100) / 100;
const round4 = (value) => Math.round(value * 10000) / 10000;

function sanitizeName(raw) {
  const text = String(raw ?? '')
    .normalize('NFC')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!text) return WF_MP_NAME_FALLBACK;
  return text.slice(0, WF_MP_NAME_MAX).trim() || WF_MP_NAME_FALLBACK;
}

function sanitizeCode(raw) {
  const code = String(raw ?? '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  return code.length === WF_MP_CODE_LENGTH ? code : '';
}

function sanitizeToken(raw, maxLength) {
  return String(raw ?? '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, maxLength);
}

function sanitizeItem(raw) {
  return String(raw ?? '').replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 64);
}

function sanitizeMapId(raw) {
  return String(raw ?? '').replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 64);
}

function newRoomCode() {
  for (let attempt = 0; attempt < 60; attempt++) {
    let code = '';
    for (let i = 0; i < WF_MP_CODE_LENGTH; i++) {
      code += WF_MP_CODE_ALPHABET[Math.floor(Math.random() * WF_MP_CODE_ALPHABET.length)];
    }
    if (!rooms.has(code)) return code;
  }
  return null;
}

function send(ws, payload) {
  if (!ws || ws.readyState !== 1) return;
  try { ws.send(JSON.stringify(payload)); } catch (error) { /* socket cerrado */ }
}

function broadcast(room, payload, exceptId) {
  const text = JSON.stringify(payload);
  for (const player of room.players.values()) {
    if (player.id === exceptId) continue;
    if (player.ws.readyState !== 1) continue;
    try { player.ws.send(text); } catch (error) { /* socket cerrado */ }
  }
}

function playerList(room) {
  return [...room.players.values()].map((player) => ({
    id: player.id,
    name: player.name,
    host: player.id === room.hostId
  }));
}

function roomDaylight(room) {
  const elapsedSeconds = (Date.now() - room.dayStartMs) / 1000;
  return round4((room.dayStart + elapsedSeconds / WF_MP_DAY_CYCLE_SECONDS) % 1);
}

function clearMapWarning(room) {
  if (room.mapWarnTimer) {
    clearTimeout(room.mapWarnTimer);
    room.mapWarnTimer = null;
  }
  room.pendingMap = '';
  room.mapWarnEndsAt = 0;
}

function mapWarnLeft(room) {
  if (!room.pendingMap) return 0;
  return Math.max(0, Math.ceil((room.mapWarnEndsAt - Date.now()) / 1000));
}

// El predio cambia entero: se retiran todos los artificios apoyados en el
// anterior y se confirma el mapa nuevo a toda la sala.
function applyRoomMap(room, map) {
  clearMapWarning(room);
  room.map = map;
  room.world.clear();
  room.snow.clear();
  room.nextSnowAt = room.started ? Date.now() + WF_MP_SNOW_INTERVAL_MS : 0;
  for (const key of room.keys.values()) {
    broadcast(room, { t: 'key_take', id: key.id, by: '', item: key.item || WF_MP_KEY_ITEM });
  }
  room.keys.clear();
  broadcast(room, { t: 'map', map: room.map, hostId: room.hostId });
}

function snowList(room, now) {
  return [...room.snow.values()].map((entry) => ({
    id: entry.id,
    x: entry.x,
    y: entry.y,
    age: round2(Math.max(0, now - entry.bornAt) / 1000)
  }));
}

function keySnapshots(room, now) {
  return [...room.keys.values()].map((key) => ({
    id: key.id,
    item: key.item,
    x: key.x,
    y: key.y,
    age: round2(Math.max(0, now - key.bornAt) / 1000)
  }));
}

function keySnapshot(room, now) {
  return keySnapshots(room, now)[0] || null;
}

function bitacoraList(room) {
  return room.bitacora.slice();
}

function addBitacoraEntry(room, player, chest, item) {
  const entry = {
    id: 'b' + (++room.nextBitacoraId),
    playerId: player.id,
    player: player.name,
    chest,
    item,
    at: Math.floor(Date.now() / 1000)
  };
  room.bitacora.push(entry);
  if (room.bitacora.length > WF_MP_BITACORA_LIMIT) {
    room.bitacora.splice(0, room.bitacora.length - WF_MP_BITACORA_LIMIT);
  }
  return entry;
}

function spawnSnow(room) {
  if (room.snow.size >= WF_MP_SNOW_MAX) return;
  const id = 's' + (++room.nextSnowId);
  const area = WF_MP_SNOW_AREA;
  const x = round2(area.minX + Math.random() * (area.maxX - area.minX));
  const y = round2(area.minY + Math.random() * (area.maxY - area.minY));
  room.snow.set(id, { id, x, y, bornAt: Date.now() });
  broadcast(room, { t: 'snow_spawn', id, x, y });
}

// Los copos viven en la sala desde que arranca la partida: vencen solos a los
// 30 s y cada 30 s cae uno nuevo (a veces dos).
function stepSnow(room, now) {
  if (!room.started) return;

  for (const [id, entry] of [...room.snow]) {
    if (now - entry.bornAt < WF_MP_SNOW_LIFETIME_MS) continue;
    room.snow.delete(id);
    broadcast(room, { t: 'snow_take', id, by: '' });
  }

  if (!room.nextSnowAt) room.nextSnowAt = now + WF_MP_SNOW_INTERVAL_MS;
  if (now < room.nextSnowAt) return;
  room.nextSnowAt = now + WF_MP_SNOW_INTERVAL_MS;
  spawnSnow(room);
  if (Math.random() < WF_MP_SNOW_DOUBLE_CHANCE) spawnSnow(room);
}

function keyIntervalMs(item) {
  const drop = WF_MP_KEY_DROPS.find((entry) => entry.item === item);
  return drop ? drop.intervalMs : 180000;
}

function spawnKey(room, item, now) {
  const id = 'k' + (++room.nextKeyId);
  const area = WF_MP_SNOW_AREA;
  const x = round2(area.minX + Math.random() * (area.maxX - area.minX));
  const y = round2(area.minY + Math.random() * (area.maxY - area.minY));
  const key = { id, item, x, y, bornAt: now };
  room.keys.set(item, key);
  broadcast(room, { t: 'key_spawn', id, item, x, y });
}

// Cada llave tiene su propio reloj garantizado: la Llave 2027 cada 3 min y la
// Llave del Mapa 2027 cada 5 min. Si una ya espera en el predio se saltea su
// turno; al recogerla vuelve a contar su intervalo. Pueden convivir ambas.
function stepKey(room, now) {
  if (!room.started) return;
  for (const drop of WF_MP_KEY_DROPS) {
    if (room.keys.has(drop.item)) continue;
    let nextAt = room.keyNextAt.get(drop.item) || 0;
    if (!nextAt) {
      nextAt = (room.startedAt || now) + drop.intervalMs;
      room.keyNextAt.set(drop.item, nextAt);
    }
    if (now < nextAt) continue;
    room.keyNextAt.set(drop.item, now + drop.intervalMs);
    spawnKey(room, drop.item, now);
  }
}

function joinedPayload(room, player) {
  return {
    t: 'joined',
    v: 1,
    id: player.id,
    code: room.code,
    pub: room.pub === true,
    host: player.id === room.hostId,
    name: player.name,
    cap: WF_MP_MAX_PLAYERS,
    count: room.players.size,
    age: Math.max(0, Math.floor((Date.now() - room.createdAt) / 1000)),
    cycle: WF_MP_DAY_CYCLE_SECONDS,
    day: roomDaylight(room),
    map: room.map || '',
    mapWarn: room.pendingMap || '',
    mapWarnLeft: mapWarnLeft(room),
    players: playerList(room),
    world: [...room.world.values()]
      .filter((entry) => !entry.ignited)
      .map((entry) => ({ uid: entry.uid, item: entry.item, owner: entry.owner, x: entry.x, y: entry.y })),
    snow: snowList(room, Date.now()),
    key: keySnapshot(room, Date.now()),
    keys: keySnapshots(room, Date.now()),
    log: bitacoraList(room)
  };
}

function attach(ws, room, name) {
  const id = 'p' + (++room.nextId);
  const player = {
    id,
    name,
    ws,
    x: 0,
    y: 1.5,
    f: 1,
    a: 0,
    h: 0,
    joinedAt: Date.now()
  };
  room.players.set(id, player);
  room.lastActivity = Date.now();
  ws.wfRoom = room;
  ws.wfPlayer = player;
  return player;
}

function detach(ws) {
  const room = ws.wfRoom;
  const player = ws.wfPlayer;
  ws.wfRoom = null;
  ws.wfPlayer = null;
  if (!room || !player) return;

  room.players.delete(player.id);
  room.lastActivity = Date.now();

  if (room.hostId === player.id) {
    const next = room.players.values().next().value;
    room.hostId = next ? next.id : null;
  }

  if (room.players.size === 0) {
    clearMapWarning(room);
    rooms.delete(room.code);
    return;
  }

  // Los artificios del jugador que se va quedan sin dueño: se retiran para
  // que nadie se encuentre con artefactos que no puede accionar.
  for (const [uid, entry] of [...room.world]) {
    if (entry.owner !== player.id) continue;
    room.world.delete(uid);
    broadcast(room, { t: 'fw_remove', uid, owner: player.id });
  }

  broadcast(room, {
    t: 'player_leave',
    id: player.id,
    name: player.name,
    count: room.players.size,
    hostId: room.hostId
  });

  broadcast(room, {
    t: 'room',
    code: room.code,
    hostId: room.hostId,
    count: room.players.size,
    cap: WF_MP_MAX_PLAYERS,
    map: room.map || '',
    players: playerList(room)
  });
}

function leaveCurrentRoom(ws) {
  if (!ws.wfRoom) return;
  detach(ws);
}

function isTruthyFlag(value) {
  return value === true || value === 1 || value === '1' || value === 'true';
}

/**
 * Salas publicas abiertas ahora mismo. Se listan todas las que tienen
 * jugadores (las vacias se borran solas), incluso las que ya arrancaron:
 * el cliente decide si le sirve entrar a una partida en curso.
 */
function publicRoomList() {
  const list = [];
  for (const room of rooms.values()) {
    if (room.pub !== true) continue;
    if (room.players.size === 0) continue;
    const host = room.players.get(room.hostId) || room.players.values().next().value;
    list.push({
      code: room.code,
      host: host ? host.name : '',
      count: room.players.size,
      cap: WF_MP_MAX_PLAYERS,
      started: room.started === true,
      age: Math.max(0, Math.round((Date.now() - room.createdAt) / 1000))
    });
  }
  // Mas gente primero; a igual cantidad, la sala esperando mas reciente.
  list.sort((a, b) => (b.count - a.count) || (a.age - b.age) || a.code.localeCompare(b.code));
  return list;
}

function allowMessage(ws) {
  const now = Date.now();
  if (!ws.wfBudget || now - ws.wfBudget.start >= 1000) {
    ws.wfBudget = { start: now, count: 0 };
  }
  ws.wfBudget.count += 1;
  return ws.wfBudget.count <= WF_MP_MESSAGES_PER_SECOND;
}

function handleMessage(ws, msg) {
  const type = msg && typeof msg.t === 'string' ? msg.t : '';

  if (type === 'rooms') {
    const now = Date.now();
    if (ws.wfLastRoomsAt && now - ws.wfLastRoomsAt < WF_MP_ROOMS_MIN_INTERVAL_MS) return;
    ws.wfLastRoomsAt = now;
    send(ws, { t: 'rooms', rooms: publicRoomList() });
    return;
  }

  if (type === 'create') {
    leaveCurrentRoom(ws);
    const code = newRoomCode();
    if (!code) {
      send(ws, { t: 'error', code: 'server_busy', message: 'No hay salas disponibles. Intenta de nuevo.' });
      return;
    }

    const daylight = Number(msg.daylight);
    const room = {
      code,
      pub: isTruthyFlag(msg.pub),
      map: sanitizeMapId(msg.map),
      createdAt: Date.now(),
      dayStartMs: Date.now(),
      dayStart: Number.isFinite(daylight) ? ((daylight % 1) + 1) % 1 : 0.15,
      hostId: null,
      nextId: 0,
      started: false,
      startedAt: 0,
      pendingMap: '',
      mapWarnEndsAt: 0,
      mapWarnTimer: null,
      lastActivity: Date.now(),
      players: new Map(),
      world: new Map(),
      nextSnowId: 0,
      nextSnowAt: 0,
      snow: new Map(),
      keys: new Map(),
      keyNextAt: new Map(),
      nextKeyId: 0,
      nextBitacoraId: 0,
      bitacora: []
    };

    const player = attach(ws, room, sanitizeName(msg.name));
    room.hostId = player.id;
    rooms.set(code, room);
    send(ws, joinedPayload(room, player));
    return;
  }

  if (type === 'join') {
    const code = sanitizeCode(msg.code);
    if (!code) {
      send(ws, { t: 'error', code: 'bad_code', message: 'Escribe un codigo de 5 caracteres.' });
      return;
    }

    const room = rooms.get(code);
    if (!room) {
      send(ws, { t: 'error', code: 'room_not_found', message: 'No encontramos esa sala.' });
      return;
    }

    if (room.players.size >= WF_MP_MAX_PLAYERS) {
      send(ws, { t: 'error', code: 'room_full', message: 'La sala ya tiene 20 jugadores.' });
      return;
    }

    leaveCurrentRoom(ws);
    const player = attach(ws, room, sanitizeName(msg.name));
    send(ws, joinedPayload(room, player));

    // Quien entra a una sala que ya arranco cae directo en el predio, igual
    // que el resto: el menu se cierra solo al recibir este mensaje.
    if (room.started) {
      send(ws, { t: 'start', hostId: room.hostId, count: room.players.size, cap: WF_MP_MAX_PLAYERS, map: room.map || '' });
    }

    broadcast(room, {
      t: 'player_join',
      player: { id: player.id, name: player.name, host: false },
      count: room.players.size,
      cap: WF_MP_MAX_PLAYERS
    }, player.id);
    return;
  }

  const room = ws.wfRoom;
  const player = ws.wfPlayer;
  if (!room || !player) return;

  room.lastActivity = Date.now();

  if (type === 'state') {
    const x = Number(msg.x);
    const y = Number(msg.y);
    if (Number.isFinite(x) && Number.isFinite(y)) {
      player.x = Math.max(-500, Math.min(500, x));
      player.y = Math.max(-500, Math.min(500, y));
    }
    player.f = Number(msg.f) < 0 ? -1 : 1;
    const anim = Number(msg.a);
    player.a = anim === 2 ? 2 : (anim === 1 ? 1 : 0);
    player.h = Number(msg.h) ? 1 : 0;
    return;
  }

  if (type === 'fw_place') {
    const uid = sanitizeToken(msg.uid, 32);
    const item = sanitizeItem(msg.item);
    const x = Number(msg.x);
    const y = Number(msg.y);
    if (!uid || !item || !Number.isFinite(x) || !Number.isFinite(y)) return;
    if (!room.world.has(uid)) {
      if (room.world.size >= WF_MP_MAX_WORLD_ITEMS) {
        const oldest = room.world.keys().next().value;
        room.world.delete(oldest);
      }
      room.world.set(uid, {
        uid,
        item,
        owner: player.id,
        x: round2(Math.max(-500, Math.min(500, x))),
        y: round2(Math.max(-500, Math.min(500, y))),
        ignited: false
      });
    }
    broadcast(room, {
      t: 'fw_place',
      uid,
      item,
      owner: player.id,
      x: round2(x),
      y: round2(y),
      from: player.id
    }, player.id);
    return;
  }

  if (type === 'fw_ignite') {
    const uid = sanitizeToken(msg.uid, 32);
    if (!uid) return;
    const entry = room.world.get(uid);
    if (!entry || entry.owner !== player.id) return;
    entry.ignited = true;
    broadcast(room, { t: 'fw_ignite', uid, owner: entry.owner, from: player.id }, player.id);
    return;
  }

  if (type === 'fw_remove') {
    const uid = sanitizeToken(msg.uid, 32);
    if (!uid) return;
    const entry = room.world.get(uid);
    if (!entry || entry.owner !== player.id) return;
    room.world.delete(uid);
    broadcast(room, { t: 'fw_remove', uid, owner: entry.owner, from: player.id }, player.id);
    return;
  }

  if (type === 'snow_pick') {
    const id = sanitizeToken(msg.id, 32);
    if (!id) return;
    const entry = room.snow.get(id);
    if (!entry) return;
    room.snow.delete(id);
    broadcast(room, { t: 'snow_take', id, by: player.id });
    return;
  }

  if (type === 'key_pick') {
    const id = sanitizeToken(msg.id, 32);
    if (!id) return;
    let pickedItem = null;
    for (const [itemKey, key] of room.keys) {
      if (key.id === id) { pickedItem = itemKey; break; }
    }
    if (!pickedItem) return;
    const key = room.keys.get(pickedItem);
    const item = key.item || pickedItem || WF_MP_KEY_ITEM;
    room.keys.delete(pickedItem);
    room.keyNextAt.set(item, Date.now() + keyIntervalMs(item));
    broadcast(room, { t: 'key_take', id, by: player.id, item });
    const entry = addBitacoraEntry(room, player, item, item);
    broadcast(room, { t: 'bitacora_entry', entry });
    return;
  }

  if (type === 'chest_open') {
    if (!room.started) return;
    const chest = sanitizeItem(msg.chest);
    const item = sanitizeItem(msg.item);
    if (!WF_MP_CHEST_IDS.has(chest) || !item) return;
    const entry = addBitacoraEntry(room, player, chest, item);
    broadcast(room, { t: 'bitacora_entry', entry });
    return;
  }

  if (type === 'key_reveal') {
    const id = sanitizeToken(msg.id, 32);
    if (!/^llave_[a-z0-9_]+$/.test(id)) return;
    broadcast(room, { t: 'key_reveal', id, by: player.name }, player.id);
    return;
  }

  if (type === 'map') {
    // El predio lo elige el anfitrion. En el lobby se aplica al instante;
    // con la partida en curso se avisa 60 s para que cada uno retire o
    // encienda sus fuegos, y al vencer se cambia el mapa y se limpia el predio.
    if (player.id !== room.hostId) {
      send(ws, { t: 'error', code: 'not_host', message: 'Solo el anfitrion puede cambiar el mapa.' });
      return;
    }
    const map = sanitizeMapId(msg.map);
    if (!map) return;

    if (!room.started) {
      if (room.map === map && !room.pendingMap) return;
      applyRoomMap(room, map);
      return;
    }

    if (room.map === map) {
      if (!room.pendingMap) return;
      // El anfitrion volvio al mapa actual: se deshace el aviso.
      clearMapWarning(room);
      broadcast(room, { t: 'map', map: room.map, hostId: room.hostId });
      return;
    }
    if (room.pendingMap === map && room.mapWarnTimer) return;

    clearMapWarning(room);
    room.pendingMap = map;
    room.mapWarnEndsAt = Date.now() + WF_MP_MAP_WARNING_SECONDS * 1000;
    broadcast(room, {
      t: 'map_warn',
      map,
      seconds: WF_MP_MAP_WARNING_SECONDS,
      hostId: room.hostId
    });
    const code = room.code;
    room.mapWarnTimer = setTimeout(() => {
      room.mapWarnTimer = null;
      if (rooms.get(code) !== room) return;
      if (room.pendingMap !== map) return;
      applyRoomMap(room, map);
    }, WF_MP_MAP_WARNING_SECONDS * 1000);
    if (room.mapWarnTimer.unref) room.mapWarnTimer.unref();
    return;
  }

  if (type === 'start') {
    // Solo el anfitrion reparte el inicio; el servidor es la unica fuente de
    // verdad para que nadie entre antes que los demas.
    if (player.id !== room.hostId) {
      send(ws, { t: 'error', code: 'not_host', message: 'Solo el anfitrion puede iniciar la partida.' });
      return;
    }
    if (!room.started) {
      room.started = true;
      room.startedAt = Date.now();
      room.nextSnowAt = room.startedAt + WF_MP_SNOW_INTERVAL_MS;
      room.keyNextAt.clear();
      for (const drop of WF_MP_KEY_DROPS) {
        room.keyNextAt.set(drop.item, room.startedAt + drop.intervalMs);
      }
    }
    broadcast(room, {
      t: 'start',
      hostId: room.hostId,
      count: room.players.size,
      cap: WF_MP_MAX_PLAYERS,
      map: room.map || ''
    });
    return;
  }

  if (type === 'daylight') {
    if (player.id !== room.hostId) return;
    const value = Number(msg.day);
    if (!Number.isFinite(value)) return;
    room.dayStart = ((value % 1) + 1) % 1;
    room.dayStartMs = Date.now();
    return;
  }

  if (type === 'ping') {
    send(ws, { t: 'pong', ts: msg.ts });
    return;
  }

  if (type === 'leave') {
    detach(ws);
  }
}

/**
 * Monta el multijugador de Wild Fireworks sobre un servidor HTTP existente.
 * No toca ninguna ruta del backend: solo agrega /wildfireworks (upgrade) y
 * /wildfireworks/info (HTTP).
 */
export function registerWildFireworksMultiplayer(app, httpServer) {
  if (!app || !httpServer) throw new Error('Wild Fireworks MP: app y httpServer son requeridos');

  const wss = new WebSocketServer({ noServer: true, maxPayload: WF_MP_MAX_PAYLOAD });

  const onUpgrade = (req, socket, head) => {
    let pathname = '';
    try { pathname = new URL(req.url, 'http://localhost').pathname; } catch (error) { pathname = ''; }
    if (pathname !== WF_MP_PATH) return;
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
  };

  httpServer.on('upgrade', onUpgrade);

  app.get(WF_MP_PATH + '/info', (_req, res) => {
    let players = 0;
    let publicRooms = 0;
    for (const room of rooms.values()) {
      players += room.players.size;
      if (room.pub === true && room.players.size > 0) publicRooms += 1;
    }
    res.json({
      ok: true,
      game: 'Wild Fireworks',
      protocol: 1,
      maxPlayers: WF_MP_MAX_PLAYERS,
      rooms: rooms.size,
      publicRooms,
      players,
      tickHz: Math.round(1000 / WF_MP_TICK_MS),
      dayCycleSeconds: WF_MP_DAY_CYCLE_SECONDS
    });
  });

  wss.on('connection', (ws) => {
    ws.isAlive = true;
    ws.wfRoom = null;
    ws.wfPlayer = null;
    ws.wfBudget = { start: Date.now(), count: 0 };

    ws.on('pong', () => { ws.isAlive = true; });

    send(ws, {
      t: 'hello',
      v: 1,
      cap: WF_MP_MAX_PLAYERS,
      cycle: WF_MP_DAY_CYCLE_SECONDS,
      tick: Math.round(1000 / WF_MP_TICK_MS)
    });

    ws.on('message', (raw) => {
      if (!allowMessage(ws)) return;
      let msg;
      try { msg = JSON.parse(raw.toString()); } catch (error) { return; }
      if (!msg || typeof msg.t !== 'string') return;
      try { handleMessage(ws, msg); } catch (error) { /* nunca tumbar la sala por un mensaje */ }
    });

    ws.on('close', () => detach(ws));
    ws.on('error', () => { /* se limpia en close */ });
  });

  const tickTimer = setInterval(() => {
    for (const room of rooms.values()) {
      if (room.players.size === 0) {
        clearMapWarning(room);
        rooms.delete(room.code);
        continue;
      }

      const players = [];
      for (const player of room.players.values()) {
        players.push({
          id: player.id,
          x: round2(player.x),
          y: round2(player.y),
          f: player.f,
          a: player.a,
          h: player.h
        });
      }

      broadcast(room, {
        t: 'snap',
        day: roomDaylight(room),
        players
      });
      stepSnow(room, Date.now());
      stepKey(room, Date.now());
    }
  }, WF_MP_TICK_MS);

  const heartbeatTimer = setInterval(() => {
    for (const room of rooms.values()) {
      for (const player of room.players.values()) {
        const socket = player.ws;
        if (socket.isAlive === false) {
          try { socket.terminate(); } catch (error) { /* ya cerrado */ }
          continue;
        }
        socket.isAlive = false;
        try { socket.ping(); } catch (error) { /* ya cerrado */ }
      }
    }
  }, WF_MP_HEARTBEAT_MS);

  if (tickTimer.unref) tickTimer.unref();
  if (heartbeatTimer.unref) heartbeatTimer.unref();

  function close() {
    clearInterval(tickTimer);
    clearInterval(heartbeatTimer);
    httpServer.removeListener('upgrade', onUpgrade);
    for (const room of rooms.values()) {
      clearMapWarning(room);
      for (const player of room.players.values()) {
        try { player.ws.terminate(); } catch (error) { /* ya cerrado */ }
      }
    }
    rooms.clear();
    try { wss.close(); } catch (error) { /* ya cerrado */ }
  }

  console.log('[WF-MP] multijugador activo en ' + WF_MP_PATH + ' (max ' + WF_MP_MAX_PLAYERS + ' jugadores, ' +
              Math.round(1000 / WF_MP_TICK_MS) + ' Hz)');

  return { wss, rooms, close };
}
