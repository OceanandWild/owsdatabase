/* ============================================================
   WaverNote · recap
   Núcleo del Recap: registro de escucha, estadísticas y armado
   de los mazos de 21 capítulos (año) y 10 u 11 (mes).
   Sin DOM ni audio: todo se puede probar con Node.
   ============================================================ */

const RECAP_VERSION = 1;
const RECAP_START_YEAR = 2027;
const RECAP_MAX_EVENTS = 30000;
const RECAP_KEEP_YEARS = 6;
const RECAP_YEAR_CHAPTERS = 21;
const RECAP_MONTH_CHAPTERS = 10;
// El recap semanal tiene siempre 15 capítulos, haya o no semana anterior
// para comparar: la comparación se muestra igual, contra lo que haya.
const RECAP_WEEK_CHAPTERS = 15;
const RECAP_WEEK_COMPARE_WEEKS = 4;
const RECAP_WEEK_COMPARE_LOOKBACK = 16;
// La comparación con los meses anteriores suma un capítulo cuando hay datos.
const RECAP_MONTH_COMPARE_MONTHS = 5;
const RECAP_MONTH_COMPARE_LOOKBACK = 12;
const RECAP_SESSION_GAP = 30 * 60 * 1000;
const RECAP_MIN_SONG_MS = 15000;

const RECAP_FLAGS = Object.freeze({
  completed: 1,
  skipped: 2,
  shuffle: 4,
  repeat: 8,
  liked: 16,
  offline: 32,
  autoQueue: 64,
  // Las escuchas que ya existían en la cuenta antes del recap se importan
  // una vez. La marca evita contarlas de nuevo y las distingue de las que
  // registra el reproductor con duración y contexto reales.
  history: 128
});

const RECAP_MONTH_NAMES = [
  "enero",
  "febrero",
  "marzo",
  "abril",
  "mayo",
  "junio",
  "julio",
  "agosto",
  "septiembre",
  "octubre",
  "noviembre",
  "diciembre"
];

const RECAP_WEEKDAY_NAMES = ["domingo", "lunes", "martes", "miércoles", "jueves", "viernes", "sábado"];
const RECAP_WEEKDAY_SHORT = ["dom", "lun", "mar", "mié", "jue", "vie", "sáb"];

const recapStartTime = () => new Date(RECAP_START_YEAR, 0, 1).getTime();

// El registro puede empezar antes de 2027 si la cuenta ya tenía historial de
// reproducciones. En ese caso el log guarda la fecha real más antigua.
const recapLogStart = (log) => {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(log?.since || ""));
  if (!match) return recapStartTime();
  return new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3])).getTime();
};

const recapStartYear = (log) => new Date(recapLogStart(log)).getFullYear();

const recapTracked = (time = Date.now(), log = null) => Number(time) >= recapLogStart(log);

const recapPad = (value) => String(value).padStart(2, "0");

const recapDayKey = (time) => {
  const date = new Date(time);
  return date.getFullYear() + "-" + recapPad(date.getMonth() + 1) + "-" + recapPad(date.getDate());
};

const recapMonthKey = (time) => {
  const date = new Date(time);
  return date.getFullYear() + "-" + recapPad(date.getMonth() + 1);
};

const recapMonthRange = (year, month) => ({
  start: new Date(year, month, 1).getTime(),
  end: new Date(year, month + 1, 1).getTime()
});

const recapYearRange = (year) => ({
  start: new Date(year, 0, 1).getTime(),
  end: new Date(year + 1, 0, 1).getTime()
});

// El año se abre el 31 de diciembre: para entonces ya hay doce meses de datos
// y el recap se disfruta con la víspera.
const recapYearReady = (year, now = Date.now()) => {
  const start = recapYearRange(year).start;
  if (now < start) return false;
  if (now >= recapYearRange(year).end) return true;
  const date = new Date(now);
  return date.getFullYear() === year && date.getMonth() === 11 && date.getDate() === 31;
};

// Cada resumen mensual se abre cuando el mes termina. Diciembre se adelanta
// al 31 para acompañar el recap anual.
const recapMonthReady = (year, month, now = Date.now()) => {
  if (now < recapMonthRange(year, month).start) return false;
  if (now >= recapMonthRange(year, month).end) return true;
  const date = new Date(now);
  return date.getFullYear() === year && date.getMonth() === 11 && date.getDate() === 31 && month === 11;
};

// La semana del recap arranca el lunes, como la de Tendencias. Se abre el
// domingo (su último día), igual que diciembre se adelanta al 31: para
// entonces la semana ya tiene seis días completos de datos.
const recapWeekStart = (time = Date.now()) => {
  const date = new Date(time);
  date.setHours(0, 0, 0, 0);
  date.setDate(date.getDate() - ((date.getDay() + 6) % 7));
  return date.getTime();
};

const recapWeekRange = (time = Date.now()) => {
  const start = recapWeekStart(time);
  const endDate = new Date(start);
  endDate.setDate(endDate.getDate() + 7);
  const sundayDate = new Date(start);
  sundayDate.setDate(sundayDate.getDate() + 6);
  return { start, end: endDate.getTime(), sunday: sundayDate.getTime() };
};

const recapWeekPreviousRange = (time = Date.now()) =>
  recapWeekRange(recapWeekStart(time) - 1);

// Cada resumen semanal se abre el domingo de su propia semana; después
// queda disponible siempre, como los meses ya cerrados.
const recapWeekReady = (weekTime, now = Date.now()) =>
  Number(now) >= recapWeekRange(weekTime).sunday;

const recapWeekKey = (time = Date.now()) => recapDayKey(recapWeekStart(time));

const recapWeekLabel = (time = Date.now()) => {
  const range = time && typeof time === "object" && "start" in time ? time : recapWeekRange(time);
  return recapRangeLabel(range.start, range.end);
};

const recapWeekShortLabel = (time = Date.now()) => {
  const date = new Date(recapWeekStart(time));
  return date.getDate() + " " + RECAP_MONTH_NAMES[date.getMonth()].slice(0, 3);
};

const recapMonthLabel = (month, year = 0) =>
  year ? RECAP_MONTH_NAMES[month] + " de " + year : RECAP_MONTH_NAMES[month];

const recapDayLabel = (time) => {
  const date = new Date(time);
  return date.getDate() + " de " + RECAP_MONTH_NAMES[date.getMonth()];
};

const recapRangeLabel = (start, end) => {
  const from = new Date(start);
  const to = new Date(end - 1);
  return recapDayLabel(from.getTime()) + " al " + recapDayLabel(to.getTime());
};

const recapEmptyLog = () => ({
  v: RECAP_VERSION,
  since: RECAP_START_YEAR + "-01-01",
  events: [],
  tracks: {},
  playlists: {},
  updatedAt: 0
});

const recapCleanText = (value, limit = 160) => String(value ?? "").trim().slice(0, limit);

// La biblioteca guarda la duración en segundos, pero los eventos y las
// estadísticas del recap trabajan en milisegundos. Un valor de menos de
// 10000 es una duración en segundos (hasta 2 h 46 min); por encima ya viene
// en milisegundos, como los eventos y los registros importados.
const recapDurationMs = (value) => {
  const duration = Number(value) || 0;
  if (!(duration > 0)) return 0;
  return Math.round(duration < 10000 ? duration * 1000 : duration);
};

const recapNormalizeTrackMeta = (track) => {
  if (!track || typeof track !== "object") return null;
  const id = Number(track.id ?? track.trackId);
  if (!Number.isInteger(id) || id <= 0) return null;
  const bpm = Number(track.bpm);
  return {
    id,
    t: recapCleanText(track.title) || "Sin título",
    a: recapCleanText(track.artist),
    al: recapCleanText(track.album),
    g: recapCleanText(track.genre),
    d: recapDurationMs(track.duration),
    b: Number.isFinite(bpm) && bpm >= 40 && bpm <= 220 ? Math.round(bpm) : 0,
    added: Number(track.addedAt) || 0
  };
};

const recapNormalizeMeta = (raw) => {
  if (!raw || typeof raw !== "object") return null;
  const meta = {
    t: recapCleanText(raw.t) || "Sin título",
    a: recapCleanText(raw.a),
    al: recapCleanText(raw.al),
    g: recapCleanText(raw.g),
    d: recapDurationMs(raw.d),
    b: Math.round(Number(raw.b) || 0),
    added: Number(raw.added) || 0
  };
  if (meta.b < 40 || meta.b > 220) meta.b = 0;
  return meta;
};

const recapNormalizeEvent = (raw) => {
  if (!Array.isArray(raw) || raw.length < 5) return null;
  const at = Number(raw[0]);
  const id = Number(raw[1]);
  if (!Number.isFinite(at) || at <= 0 || !Number.isInteger(id) || id <= 0) return null;
  const listened = Math.max(0, Math.round(Number(raw[2]) || 0));
  const duration = Math.max(0, Math.round(Number(raw[3]) || 0));
  const ctx = recapCleanText(raw[4], 24) || "lib";
  const flags = Math.max(0, Math.round(Number(raw[5]) || 0));
  return [at, id, listened, duration, ctx, flags];
};

const recapNormalizeLog = (raw) => {
  const log = recapEmptyLog();
  if (!raw || typeof raw !== "object") return log;

  log.v = RECAP_VERSION;
  log.since = /^\d{4}-\d{2}-\d{2}$/.test(String(raw.since || ""))
    ? String(raw.since)
    : RECAP_START_YEAR + "-01-01";
  log.updatedAt = Number(raw.updatedAt) || 0;

  if (Array.isArray(raw.events)) {
    log.events = raw.events.map(recapNormalizeEvent).filter(Boolean);
  }

  if (raw.tracks && typeof raw.tracks === "object") {
    Object.entries(raw.tracks).forEach(([id, value]) => {
      const numeric = Number(id);
      if (!Number.isInteger(numeric) || numeric <= 0) return;
      const meta = recapNormalizeMeta(value);
      if (meta) log.tracks[String(numeric)] = meta;
    });
  }

  if (raw.playlists && typeof raw.playlists === "object") {
    Object.entries(raw.playlists).forEach(([id, value]) => {
      const name = recapCleanText(value);
      const numeric = Number(id);
      if (name && Number.isInteger(numeric) && numeric > 0) log.playlists[String(numeric)] = name;
    });
  }

  return log;
};

const recapLogPlays = (log) => (Array.isArray(log?.events) ? log.events.length : 0);

// Guarda una escucha. El evento se achica a seis campos para que miles de
// reproducciones entren en el almacenamiento local sin inflar la cuenta.
const recapAppendEvent = (log, data) => {
  if (!log || !data) return false;
  const meta = recapNormalizeTrackMeta(data.track);
  if (!meta) return false;
  const at = Number(data.at) || Date.now();
  if (at < recapLogStart(log)) return false;

  log.tracks[String(meta.id)] = {
    t: meta.t,
    a: meta.a,
    al: meta.al,
    g: meta.g,
    d: meta.d,
    b: meta.b,
    added: meta.added
  };

  const ctx = recapCleanText(data.ctx, 24) || "lib";
  if (ctx.startsWith("pl:")) {
    const playlistId = Number(ctx.slice(3));
    const name = recapCleanText(data.playlistName);
    if (playlistId > 0 && name) log.playlists[String(playlistId)] = name;
  }

  log.events.push([
    at,
    meta.id,
    Math.max(0, Math.round(Number(data.listenedMs) || 0)),
    Math.max(0, Math.round(Number(data.durationMs) || meta.d || 0)),
    ctx,
    Math.max(0, Math.round(Number(data.flags) || 0))
  ]);
  log.updatedAt = Date.now();
  return true;
};

// Importa el historial real de la cuenta (fechas de reproducción que la app
// ya guardaba) al log del recap. Solo suma lo anterior al primer evento que
// registró el reproductor, así una escucha no se cuenta dos veces.
const recapImportPlays = (log, plays, tracks, options = {}) => {
  if (!log || !plays || typeof plays !== "object") return 0;
  const now = Number(options.now) || Date.now();
  const byId = new Map();
  (Array.isArray(tracks) ? tracks : []).forEach((track) => {
    const meta = recapNormalizeTrackMeta(track);
    if (meta) byId.set(meta.id, meta);
  });

  let trackedFrom = Infinity;
  (log.events || []).forEach((raw) => {
    if (!Array.isArray(raw)) return;
    const flags = Number(raw[5]) || 0;
    if (flags & RECAP_FLAGS.history) return;
    const at = Number(raw[0]);
    if (Number.isFinite(at) && at > 0 && at < trackedFrom) trackedFrom = at;
  });

  const existing = new Set(
    (log.events || [])
      .filter((raw) => Array.isArray(raw))
      .map((raw) => String(raw[0]) + ":" + String(raw[1]))
  );
  const added = [];

  Object.entries(plays).forEach(([key, stats]) => {
    const id = Number(key);
    if (!Number.isInteger(id) || id <= 0) return;
    const meta = byId.get(id) || recapNormalizeMeta(log.tracks[String(id)]);
    if (!meta) return;
    const duration = Math.max(0, Math.round(Number(meta.d) || 0));
    const times = Array.isArray(stats?.events) ? stats.events : [];

    times.forEach((value) => {
      const at = typeof value === "number" ? value : new Date(value).getTime();
      if (!Number.isFinite(at) || at <= 0 || at > now + 86400000) return;
      if (at >= trackedFrom) return;
      const eventKey = at + ":" + id;
      if (existing.has(eventKey)) return;
      existing.add(eventKey);
      log.tracks[String(id)] = {
        t: meta.t,
        a: meta.a,
        al: meta.al,
        g: meta.g,
        d: meta.d,
        b: meta.b,
        added: meta.added
      };
      // Sin duración real por escucha, se asume la canción completa: deja
      // las métricas de tiempo y finalización coherentes con los totales.
      added.push([at, id, duration, duration, "lib", RECAP_FLAGS.completed | RECAP_FLAGS.history]);
    });
  });

  if (!added.length) return 0;

  added.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  log.events.push(...added);
  log.events.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const earliest = Math.min(recapLogStart(log), added[0][0]);
  log.since = recapDayKey(earliest);
  log.updatedAt = now;
  return added.length;
};

const recapSetTempo = (log, trackId, bpm) => {
  const id = Number(trackId);
  const value = Math.round(Number(bpm));
  if (!log || !Number.isInteger(id) || !(value >= 40 && value <= 220)) return false;
  const meta = log.tracks[String(id)];
  if (!meta || meta.b === value) return false;
  meta.b = value;
  log.updatedAt = Date.now();
  return true;
};

const recapTrimLog = (log, now = Date.now()) => {
  if (!log || !Array.isArray(log.events)) return log;
  const year = new Date(now).getFullYear();
  const cutoff = new Date(Math.max(recapStartYear(log), year - RECAP_KEEP_YEARS), 0, 1).getTime();
  let events = log.events.filter((event) => Number(event?.[0]) >= cutoff);
  if (events.length > RECAP_MAX_EVENTS) events = events.slice(events.length - RECAP_MAX_EVENTS);
  log.events = events;
  return log;
};

/* ------------------------------------------------------------
   Lectura de eventos y agrupaciones
   ------------------------------------------------------------ */

const normalizeRecap = (value) =>
  String(value || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim();

const recapSplit = (value, separators = /\s*(?:,|;|\/|\bfeat\.?\s+|\bft\.?\s+)\s*/i) =>
  String(value || "")
    .split(separators)
    .map((item) => item.trim())
    .filter(Boolean);

// Los créditos llegan como "A, B", "A & B", "A/B" o "A feat. B". La barra
// aparece seguido en las bibliotecas importadas, así que también separa
// colaboradores.
const RECAP_ARTIST_SEPARATOR = /\s*(?:,|;|\/|\\|&|\+|\||×|\bfeat\b\.?|\bft\b\.?|\bfeaturing\b|\bvs\b\.?)\s*/i;

const recapArtistsOf = (meta) => {
  const list = recapSplit(meta?.a, RECAP_ARTIST_SEPARATOR);
  const unique = [];
  const seen = new Set();
  list.forEach((name) => {
    const key = normalizeRecap(name);
    if (!key || seen.has(key)) return;
    seen.add(key);
    unique.push(name);
  });
  return unique.length ? unique : ["Artista desconocido"];
};

const recapGenresOf = (meta) => {
  const list = recapSplit(meta?.g);
  const unique = [];
  const seen = new Set();
  list.forEach((name) => {
    const key = normalizeRecap(name);
    if (!key || seen.has(key)) return;
    seen.add(key);
    unique.push(name);
  });
  return unique.length ? unique : ["Sin género"];
};

const recapCtxLabel = (ctx) => {
  if (ctx === "liked") return "Me gusta";
  if (ctx === "rec") return "Recomendaciones";
  if (ctx === "trend") return "Tendencias";
  if (ctx === "search") return "Búsqueda";
  if (ctx === "album" || ctx.startsWith("al:")) return "Álbum";
  if (ctx.startsWith("pl:")) return "Playlist";
  if (ctx === "queue") return "Cola";
  if (ctx === "auto") return "Cola al azar";
  if (ctx === "recent") return "Recientes";
  if (ctx === "home") return "Inicio";
  return "Biblioteca";
};

const recapEventsInRange = (log, start, end) => {
  const events = [];
  (log?.events || []).forEach((raw) => {
    const event = recapNormalizeEvent(raw);
    if (!event) return;
    const at = event[0];
    if (at < start || at >= end) return;
    const meta = log.tracks[String(event[1])];
    if (!meta) return;
    const listenedMs = Math.min(event[2], event[3] > 0 ? event[3] : event[2]);
    const durationMs = event[3] || meta.d || 0;
    events.push({
      at,
      trackId: event[1],
      listenedMs,
      durationMs,
      ctx: event[4],
      flags: event[5],
      meta,
      completed: Boolean(event[5] & RECAP_FLAGS.completed),
      skipped: Boolean(event[5] & RECAP_FLAGS.skipped),
      artists: recapArtistsOf(meta),
      genres: recapGenresOf(meta)
    });
  });
  return events.sort((a, b) => a.at - b.at);
};

const recapSignificant = (event) =>
  event.completed || event.listenedMs >= RECAP_MIN_SONG_MS || event.listenedMs >= event.durationMs * 0.4;

const recapTrackInfo = (event) => {
  const meta = event.meta;
  return {
    id: event.trackId,
    title: meta.t,
    artist: meta.a || "Artista desconocido",
    album: meta.al || "Sin álbum",
    genre: meta.g || "Sin género",
    bpm: meta.b || 0,
    durationMs: meta.d || event.durationMs || 0,
    coverTitle: meta.t
  };
};

const recapMakeGroup = (map, key, label, event) => {
  let group = map.get(key);
  if (!group) {
    group = {
      key,
      name: label,
      plays: 0,
      ms: 0,
      tracks: new Map(),
      lastAt: 0,
      firstAt: event.at,
      completed: 0,
      skipped: 0
    };
    map.set(key, group);
  }
  group.plays += 1;
  group.ms += event.listenedMs;
  group.lastAt = Math.max(group.lastAt, event.at);
  group.firstAt = Math.min(group.firstAt, event.at);
  if (event.completed) group.completed += 1;
  if (event.skipped) group.skipped += 1;
  return group;
};

const recapAvgBpmOf = (events) => {
  let weight = 0;
  let total = 0;
  events.forEach((event) => {
    const bpm = Number(event.meta?.b);
    if (!(bpm >= 40 && bpm <= 220)) return;
    const w = Math.max(1, event.listenedMs || event.durationMs || 1);
    weight += w;
    total += bpm * w;
  });
  return weight ? total / weight : 0;
};

const recapStreakOf = (days) => {
  const keys = Array.from(days.keys()).sort();
  let best = { length: 0, start: "", end: "" };
  let run = 0;
  let runStart = "";
  let previous = "";

  keys.forEach((key) => {
    const date = new Date(key + "T12:00:00");
    const previousDate = previous ? new Date(previous + "T12:00:00") : null;
    const gap = previousDate ? Math.round((date - previousDate) / 86400000) : 0;
    if (previous && gap === 1) {
      run += 1;
    } else {
      run = 1;
      runStart = key;
    }
    if (run > best.length) best = { length: run, start: runStart, end: key };
    previous = key;
  });

  return best;
};

const recapSessionStats = (events) => {
  if (!events.length) {
    return { count: 0, longestMs: 0, averageMs: 0, longestStart: 0 };
  }

  const sessions = [];
  let current = { start: events[0].at, end: events[0].at + events[0].listenedMs };

  events.forEach((event) => {
    const start = event.at;
    if (start - current.end > RECAP_SESSION_GAP) {
      sessions.push(current);
      current = { start, end: start + event.listenedMs };
    } else {
      current.end = Math.max(current.end, start + event.listenedMs);
    }
  });
  sessions.push(current);

  let longest = sessions[0];
  let total = 0;
  sessions.forEach((session) => {
    const span = Math.max(0, session.end - session.start);
    total += span;
    if (span > Math.max(0, longest.end - longest.start)) longest = session;
  });

  return {
    count: sessions.length,
    longestMs: Math.max(0, longest.end - longest.start),
    averageMs: total / sessions.length,
    longestStart: longest.start
  };
};

const recapPercent = (value, total) => (total > 0 ? Math.round((value / total) * 100) : 0);

const recapPersonOf = (stats) => {
  const night = stats.blocks.night.share;
  const morning = stats.blocks.morning.share;
  const discovery = recapPercent(stats.discoveries.artistCount, stats.artistsPlayed);
  const repeat = recapPercent(stats.topTracks[0]?.plays || 0, stats.plays);
  const bpm = Math.round(stats.avgBpm || 0);

  if (repeat >= 12 && stats.topTracks[0]) {
    return {
      name: "En bucle",
      line: "«" + stats.topTracks[0].title + "» se llevó " + repeat + "% de tus escuchas.",
      detail: "Un mismo tema sonó " + stats.topTracks[0].plays + " veces."
    };
  }
  if (night >= 34) {
    return {
      name: "Nocturno",
      line: night + "% de tus escuchas pasó después de las 22.",
      detail: "Tu hora más activa fue a las " + recapPad(stats.peakHour) + "."
    };
  }
  if (morning >= 32) {
    return {
      name: "Madrugador",
      line: morning + "% de lo escuchado pasó antes del mediodía.",
      detail: "El " + stats.peakWeekday.full + " fue tu día de más música."
    };
  }
  if (discovery >= 40 && stats.artistsPlayed >= 12) {
    return {
      name: "Explorador",
      line: stats.discoveries.artistCount + " artistas sonaron por primera vez en este período.",
      detail: stats.artistsPlayed + " artistas distintos en total."
    };
  }
  if (bpm >= 125) {
    return {
      name: "Pulso alto",
      line: "Tu tempo promedio fue de " + bpm + " BPM.",
      detail: recapPercent(stats.bpmBands[2]?.ms || 0, stats.bpmTotalMs) + "% de lo escuchado fue rápido."
    };
  }
  if (bpm > 0 && bpm <= 94) {
    return {
      name: "Calma",
      line: "Tu tempo promedio fue de " + bpm + " BPM.",
      detail: recapPercent(stats.bpmBands[0]?.ms || 0, stats.bpmTotalMs) + "% de lo escuchado fue lento."
    };
  }
  return {
    name: "Coleccionista",
    line: stats.tracksPlayed + " canciones y " + stats.artistsPlayed + " artistas en " + stats.daysActive + " días.",
    detail:
      "Con " +
      stats.plays +
      " reproducciones repartidas " +
      (stats.isYear ? "en el año." : stats.isWeek ? "en la semana." : "en el mes.")
  };
};

/* ------------------------------------------------------------
   Análisis
   ------------------------------------------------------------ */

const recapAnalyze = (log, options = {}) => {
  const now = Number(options.now) || Date.now();
  const start = Number(options.start);
  const end = Number(options.end);
  const rangeOk = Number.isFinite(start) && Number.isFinite(end) && end > start;
  const fallback = recapYearRange(new Date(now).getFullYear());
  const rangeStart = rangeOk ? start : fallback.start;
  const rangeEnd = rangeOk ? end : fallback.end;
  const events = recapEventsInRange(log, rangeStart, rangeEnd);
  const significant = events.filter(recapSignificant);
  const from = new Date(rangeStart);
  const yearRange = recapYearRange(from.getFullYear());
  // Diciembre termina justo cuando termina el año: sin comparar también el
  // inicio, el mes se confundía con un análisis anual y perdía su nombre.
  const isYear = rangeStart === yearRange.start && rangeEnd === yearRange.end;
  const isWeek = options.kind === "week" && !isYear;
  const year = from.getFullYear();
  const month = isYear || isWeek ? -1 : from.getMonth();
  const week = isWeek
    ? {
        start: rangeStart,
        end: rangeEnd,
        sunday: recapWeekRange(rangeStart).sunday,
        key: recapDayKey(rangeStart),
        label: recapRangeLabel(rangeStart, rangeEnd),
        short: recapWeekShortLabel(rangeStart)
      }
    : null;

  const tracksMap = new Map();
  const artistsMap = new Map();
  const albumsMap = new Map();
  const genresMap = new Map();
  const playlistMap = new Map();
  const days = new Map();
  const hours = Array.from({ length: 24 }, (_, hour) => ({ hour, plays: 0, ms: 0 }));
  const weekdays = Array.from({ length: 7 }, (_, index) => ({
    index,
    label: RECAP_WEEKDAY_SHORT[index],
    full: RECAP_WEEKDAY_NAMES[index],
    plays: 0,
    ms: 0
  }));
  const blocks = {
    dawn: { key: "dawn", label: "Madrugada", from: 0, to: 6, plays: 0, ms: 0, share: 0 },
    morning: { key: "morning", label: "Mañana", from: 6, to: 12, plays: 0, ms: 0, share: 0 },
    afternoon: { key: "afternoon", label: "Tarde", from: 12, to: 19, plays: 0, ms: 0, share: 0 },
    night: { key: "night", label: "Noche", from: 19, to: 24, plays: 0, ms: 0, share: 0 }
  };

  let listenedMs = 0;
  let completed = 0;
  let ratioSum = 0;
  let ratioCount = 0;
  let shuffle = 0;
  let liked = 0;
  let bpmTotalMs = 0;

  significant.forEach((event) => {
    const date = new Date(event.at);
    const info = recapTrackInfo(event);
    const ratio = event.durationMs > 0 ? Math.min(1, event.listenedMs / event.durationMs) : 0;

    listenedMs += event.listenedMs;
    if (event.completed || (event.durationMs > 0 && ratio >= 0.92)) completed += 1;
    if (event.durationMs > 0) {
      ratioSum += ratio;
      ratioCount += 1;
    }
    if (event.flags & RECAP_FLAGS.shuffle) shuffle += 1;
    if (event.flags & RECAP_FLAGS.liked) liked += 1;

    const dayKey = recapDayKey(event.at);
    const day = days.get(dayKey) || {
      key: dayKey,
      at: new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime(),
      plays: 0,
      ms: 0
    };
    day.plays += 1;
    day.ms += event.listenedMs;
    days.set(dayKey, day);

    hours[date.getHours()].plays += 1;
    hours[date.getHours()].ms += event.listenedMs;
    weekdays[date.getDay()].plays += 1;
    weekdays[date.getDay()].ms += event.listenedMs;

    const hour = date.getHours();
    const block = hour < 6 ? blocks.dawn : hour < 12 ? blocks.morning : hour < 19 ? blocks.afternoon : blocks.night;
    block.plays += 1;
    block.ms += event.listenedMs;

    let track = tracksMap.get(event.trackId);
    if (!track) {
      track = {
        ...info,
        plays: 0,
        ms: 0,
        skipped: 0,
        completed: 0,
        lastAt: 0,
        firstAt: event.at,
        days: new Set()
      };
      tracksMap.set(event.trackId, track);
    }
    track.plays += 1;
    track.ms += event.listenedMs;
    track.lastAt = Math.max(track.lastAt, event.at);
    track.firstAt = Math.min(track.firstAt, event.at);
    track.days.add(dayKey);
    if (event.completed) track.completed += 1;
    if (event.skipped) track.skipped += 1;

    event.artists.forEach((name) => {
      const key = normalizeRecap(name);
      const artist = recapMakeGroup(artistsMap, key, name, event);
      artist.tracks.set(event.trackId, info);
    });

    const albumName = info.album || "Sin álbum";
    const albumKey = normalizeRecap(albumName) + "::" + normalizeRecap(info.artist);
    const album = recapMakeGroup(albumsMap, albumKey, albumName, event);
    album.artist = info.artist;
    album.tracks.set(event.trackId, info);

    event.genres.forEach((name) => {
      recapMakeGroup(genresMap, normalizeRecap(name), name, event);
    });

    if (event.ctx.startsWith("pl:")) {
      const id = Number(event.ctx.slice(3));
      const saved = log.playlists?.[String(id)];
      const playlist = recapMakeGroup(playlistMap, String(id), saved || "Playlist " + id, event);
      playlist.id = id;
    }
  });

  const blockList = Object.values(blocks);
  blockList.forEach((block) => {
    block.share = recapPercent(block.plays, significant.length);
  });
  if (significant.length > 0) {
    const blockSum = blockList.reduce((sum, block) => sum + block.share, 0);
    const largestBlock = blockList.reduce((best, block) => (block.plays > best.plays ? block : best), blockList[0]);
    largestBlock.share = Math.max(0, largestBlock.share + 100 - blockSum);
  }

  const skipped = events.filter((event) => event.flags & RECAP_FLAGS.skipped).length;

  const topTracks = Array.from(tracksMap.values())
    .sort((a, b) => b.plays - a.plays || b.ms - a.ms || a.title.localeCompare(b.title, "es"))
    .map((track) => ({ ...track, days: track.days.size }));
  const topArtists = Array.from(artistsMap.values())
    .sort((a, b) => b.plays - a.plays || b.ms - a.ms || a.name.localeCompare(b.name, "es"))
    .map((artist) => {
      // Las portadas del capítulo de artista salen de sus propias canciones,
      // no del top general: un colaborador puede no aparecer en ese top.
      const tracks = Array.from(artist.tracks.keys())
        .map((id) => tracksMap.get(id))
        .filter(Boolean)
        .sort((a, b) => b.plays - a.plays || b.ms - a.ms || a.title.localeCompare(b.title, "es"));
      return {
        name: artist.name,
        plays: artist.plays,
        ms: artist.ms,
        trackCount: artist.tracks.size,
        topTrack: tracks[0] || null,
        covers: tracks.slice(0, 5),
        share: recapPercent(artist.plays, significant.length)
      };
    });
  const topAlbums = Array.from(albumsMap.values())
    .sort((a, b) => b.plays - a.plays || b.ms - a.ms || a.name.localeCompare(b.name, "es"))
    .map((album) => {
      // La canción más escuchada del álbum presta su portada al disco en el
      // recap: muchas pistas no traen carátula propia y el álbum sí.
      const tracks = Array.from(album.tracks.keys())
        .map((id) => tracksMap.get(id))
        .filter(Boolean)
        .sort((a, b) => b.plays - a.plays || b.ms - a.ms || a.title.localeCompare(b.title, "es"));
      return {
        key: album.key,
        name: album.name,
        artist: album.artist || "Artista desconocido",
        plays: album.plays,
        ms: album.ms,
        trackCount: album.tracks.size,
        share: recapPercent(album.plays, significant.length),
        topTrack: tracks[0] || null
      };
    });
  const topGenres = Array.from(genresMap.values())
    .sort((a, b) => b.plays - a.plays || b.ms - a.ms || a.name.localeCompare(b.name, "es"))
    .map((genre) => ({
      name: genre.name,
      plays: genre.plays,
      ms: genre.ms,
      share: recapPercent(genre.plays, significant.length)
    }));
  const topPlaylists = Array.from(playlistMap.values())
    .sort((a, b) => b.plays - a.plays || b.ms - a.ms || a.name.localeCompare(b.name, "es"))
    .map((playlist) => ({
      id: playlist.id,
      name: playlist.name,
      plays: playlist.plays,
      ms: playlist.ms,
      share: recapPercent(playlist.plays, significant.length)
    }));

  const dayList = Array.from(days.values()).sort((a, b) => a.key.localeCompare(b.key));
  const streak = recapStreakOf(new Map(dayList.map((day) => [day.key, day])));
  const session = recapSessionStats(significant);

  const peakHour = hours.reduce((best, hour) => (hour.plays > best.plays ? hour : best), hours[0]);
  const peakWeekday = weekdays.reduce((best, day) => (day.plays > best.plays ? day : best), weekdays[0]);
  const peakDay = dayList.reduce((best, day) => (!best || day.plays > best.plays ? day : best), null);
  const peakMonthIndex = (() => {
    if (!isYear) return -1;
    const totals = Array.from({ length: 12 }, () => ({ plays: 0, ms: 0 }));
    events.forEach((event) => {
      const index = new Date(event.at).getMonth();
      totals[index].plays += 1;
      totals[index].ms += event.listenedMs;
    });
    let best = 0;
    totals.forEach((item, index) => {
      if (item.plays > totals[best].plays) best = index;
    });
    return best;
  })();

  const bpmTracks = topTracks.filter((track) => track.bpm >= 40 && track.bpm <= 220);
  const avgBpm = recapAvgBpmOf(significant);
  const bpmBands = [
    { key: "slow", label: "Lento", hint: "menos de 95 BPM", from: 0, to: 95, plays: 0, ms: 0 },
    { key: "mid", label: "Medio", hint: "95 a 125 BPM", from: 95, to: 125, plays: 0, ms: 0 },
    { key: "fast", label: "Rápido", hint: "más de 125 BPM", from: 125, to: 999, plays: 0, ms: 0 }
  ];
  significant.forEach((event) => {
    const bpm = Number(event.meta?.b);
    if (!(bpm >= 40 && bpm <= 220)) return;
    const band = bpmBands.find((item) => bpm >= item.from && bpm < item.to) || bpmBands[1];
    band.plays += 1;
    band.ms += event.listenedMs;
    bpmTotalMs += event.listenedMs;
  });
  bpmBands.forEach((band) => {
    band.share = recapPercent(band.ms, bpmTotalMs);
  });
  if (bpmTotalMs > 0) {
const rounded = bpmBands.reduce((sum, band) => sum + band.share, 0);
const heaviest = bpmBands.reduce((best, band) => (band.ms > best.ms ? band : best), bpmBands[0]);
heaviest.share = Math.max(0, heaviest.share + 100 - rounded);
}
const cadence = listenedMs > 0 ? significant.length / (listenedMs / 3600000) : 0;

  // Descubrimientos: primera vez que un artista o una canción aparece en
  // todo el historial del recap.
  const firstByArtist = new Map();
  const firstByTrack = new Map();
  (log?.events || []).forEach((raw) => {
    const event = recapNormalizeEvent(raw);
    if (!event) return;
    const meta = log.tracks[String(event[1])];
    if (!meta) return;
    recapArtistsOf(meta).forEach((name) => {
      const key = normalizeRecap(name);
      const current = firstByArtist.get(key);
      if (!current || event[0] < current.at) firstByArtist.set(key, { name, at: event[0] });
    });
    const currentTrack = firstByTrack.get(event[1]);
    if (!currentTrack || event[0] < currentTrack.at) {
      firstByTrack.set(event[1], { id: event[1], meta, at: event[0] });
    }
  });
  const newArtistNames = topArtists.filter((artist) => {
    const first = firstByArtist.get(normalizeRecap(artist.name));
    return first && first.at >= rangeStart;
  });
  const newTrackItems = topTracks.filter((track) => {
    const first = firstByTrack.get(track.id);
    return first && first.at >= rangeStart;
  });
  const firstEvent = events[0] || null;

  const obsessions = (() => {
    const buckets = new Map();
    significant.forEach((event) => {
      const key = event.trackId + "|" + recapDayKey(event.at);
      const bucket = buckets.get(key) || {
        trackId: event.trackId,
        meta: event.meta,
        dayKey: recapDayKey(event.at),
        at: event.at,
        plays: 0
      };
      bucket.plays += 1;
      buckets.set(key, bucket);
    });
    const best = Array.from(buckets.values()).sort((a, b) => b.plays - a.plays || b.at - a.at)[0];
    if (!best || best.plays < 2) return null;
    return {
      ...recapTrackInfo({ trackId: best.trackId, meta: best.meta }),
      plays: best.plays,
      dayKey: best.dayKey,
      dayLabel: recapDayLabel(best.at)
    };
  })();

  const completionOf = (track) =>
    track.durationMs > 0 ? Math.min(1, track.ms / (track.durationMs * track.plays)) : 1;
  const gems = topTracks
    .filter((track) => track.plays <= 2 && track.ms >= 60000 && (track.completed > 0 || completionOf(track) >= 0.7))
    .sort((a, b) => b.ms - a.ms || a.plays - b.plays)
    .slice(0, 3)
    .map((track) => ({ ...track, completion: completionOf(track) }));
  const gemFallback = topTracks
    .slice()
    .sort((a, b) => a.plays - b.plays || b.ms - a.ms)
    .slice(0, 3)
    .map((track) => ({ ...track, completion: completionOf(track) }));

  const months = [];
  for (let index = 0; index < 12; index += 1) {
    const range = recapMonthRange(year, index);
    const monthEvents = recapEventsInRange(log, range.start, range.end).filter(recapSignificant);
    const monthTracks = new Map();
    const monthArtists = new Map();
    const monthGenres = new Map();
    const monthDays = new Set();
    let monthPlays = 0;
    let monthMs = 0;
    monthEvents.forEach((event) => {
      monthPlays += 1;
      monthMs += event.listenedMs;
      monthDays.add(recapDayKey(event.at));
      const info = recapTrackInfo(event);
      const track = monthTracks.get(event.trackId) || { ...info, plays: 0, ms: 0 };
      track.plays += 1;
      track.ms += event.listenedMs;
      monthTracks.set(event.trackId, track);
      event.artists.forEach((name) => {
        const key = normalizeRecap(name);
        const artist = monthArtists.get(key) || { name, plays: 0, ms: 0 };
        artist.plays += 1;
        artist.ms += event.listenedMs;
        monthArtists.set(key, artist);
      });
      event.genres.forEach((name) => {
        const key = normalizeRecap(name);
        const genre = monthGenres.get(key) || { name, plays: 0 };
        genre.plays += 1;
        monthGenres.set(key, genre);
      });
    });
    const topMonthTracks = Array.from(monthTracks.values()).sort(
      (a, b) => b.plays - a.plays || b.ms - a.ms || a.title.localeCompare(b.title, "es")
    );
    const topMonthArtist = Array.from(monthArtists.values()).sort((a, b) => b.plays - a.plays)[0] || null;
    const topMonthGenre = Array.from(monthGenres.values()).sort((a, b) => b.plays - a.plays)[0] || null;
    months.push({
      index,
      key: year + "-" + recapPad(index + 1),
      label: RECAP_MONTH_NAMES[index],
      plays: monthPlays,
      ms: monthMs,
      days: monthDays.size,
      topTracks: topMonthTracks.slice(0, 3),
      topTrack: topMonthTracks[0] || null,
      topArtist: topMonthArtist,
      topGenre: topMonthGenre,
      avgBpm: recapAvgBpmOf(monthEvents),
      completed: monthEvents.filter((event) => event.completed).length,
      skipped: monthEvents.filter((event) => event.skipped).length
    });
  }

  const halfPoint = new Date(year, 6, 1).getTime();
  const halves = [
    { label: "Enero a junio", plays: 0, ms: 0 },
    { label: "Julio a diciembre", plays: 0, ms: 0 }
  ];
  if (isYear) {
    significant.forEach((event) => {
      const bucket = event.at < halfPoint ? halves[0] : halves[1];
      bucket.plays += 1;
      bucket.ms += event.listenedMs;
    });
  }

  const quarters = [0, 1, 2, 3].map((index) => {
    const monthsForQuarter = months.slice(index * 3, index * 3 + 3);
    return {
      label: RECAP_MONTH_NAMES[index * 3].slice(0, 3) + "–" + RECAP_MONTH_NAMES[index * 3 + 2].slice(0, 3),
      plays: monthsForQuarter.reduce((sum, month) => sum + month.plays, 0),
      ms: monthsForQuarter.reduce((sum, month) => sum + month.ms, 0),
      months: monthsForQuarter.map((month) => month.index)
    };
  });
  quarters.forEach((quarter) => {
    quarter.share = recapPercent(quarter.ms, listenedMs);
  });
  if (listenedMs > 0) {
    const quarterSum = quarters.reduce((sum, quarter) => sum + quarter.share, 0);
    const largestQuarter = quarters.reduce((best, quarter) => (quarter.ms > best.ms ? quarter : best), quarters[0]);
    largestQuarter.share = Math.max(0, largestQuarter.share + 100 - quarterSum);
  }

  const stats = {
    kind: isYear ? "year" : isWeek ? "week" : "month",
    year,
    month,
    isYear,
    isWeek,
    week,
    range: {
      start: rangeStart,
      end: rangeEnd,
      label: isYear ? String(year) : isWeek ? recapRangeLabel(rangeStart, rangeEnd) : recapMonthLabel(month, year),
      fromLabel: recapRangeLabel(rangeStart, rangeEnd),
      days: Math.max(1, Math.round((rangeEnd - rangeStart) / 86400000))
    },
    plays: events.length,
    chartPlays: significant.length,
    listenedMs,
    avgTrackMs: significant.length ? listenedMs / significant.length : 0,
    // El promedio es por día con música, no por día del calendario.
    avgDailyMs: listenedMs / Math.max(1, days.size),
    tracksPlayed: tracksMap.size,
    artistsPlayed: artistsMap.size,
    albumsPlayed: albumsMap.size,
    genresPlayed: genresMap.size,
    daysActive: days.size,
    totalDays: Math.round((rangeEnd - rangeStart) / 86400000),
    completed,
    skipped,
    skipRate: recapPercent(skipped, events.length),
    avgCompletion: ratioCount ? ratioSum / ratioCount : 0,
    shuffleShare: recapPercent(shuffle, significant.length),
    likedShare: recapPercent(liked, significant.length),
    avgBpm,
    bpmTracks: bpmTracks.length,
    bpmTotalMs,
    bpmBands,
    cadence,
    topTracks,
    topArtists,
    topAlbums,
    topGenres,
    topPlaylists,
    months,
    weekdays,
    hours,
    blocks,
    halves,
    quarters,
    sessions: session.count,
    longestSessionMs: session.longestMs,
    averageSessionMs: session.averageMs,
    longestStreak: streak.length,
    streakStartKey: streak.start,
    streakEndKey: streak.end,
    days: dayList,
    maxDayPlays: dayList.reduce((max, day) => Math.max(max, day.plays), 0),
    peakHour: peakHour.hour,
    peakHourPlays: peakHour.plays,
    peakWeekday,
    peakDay,
    peakMonthIndex,
    obsessions,
    gems: gems.length ? gems : gemFallback,
    discoveries: {
      artists: newArtistNames.slice(0, 4),
      tracks: newTrackItems.slice(0, 4),
      artistCount: newArtistNames.length,
      trackCount: newTrackItems.length,
      firstArtist: newArtistNames[0] || null,
      firstTrack: newTrackItems[0] || null,
      firstEvent: firstEvent ? { ...recapTrackInfo(firstEvent), at: firstEvent.at } : null
    },
    firstAt: events[0]?.at || 0,
    lastAt: events.length ? events[events.length - 1].at : 0
  };

  stats.persona = recapPersonOf(stats);
  return stats;
};

/* ------------------------------------------------------------
   Mazos de diapositivas
   ------------------------------------------------------------ */

const recapChapter = (no, total, kind, eyebrow, title, lead, data) => ({
  no,
  total,
  kind,
  eyebrow,
  title,
  lead,
  data
});

const recapDeckTrack = (track) =>
  track
    ? {
        id: track.id,
        title: track.title,
        artist: track.artist,
        album: track.album,
        genre: track.genre,
        bpm: track.bpm || 0,
        coverTitle: track.title
      }
    : null;

const recapDeckMonthChampion = (month) => ({
  index: month.index,
  label: month.label,
  short: month.label.slice(0, 3),
  plays: month.plays,
  ms: month.ms,
  track: recapDeckTrack(month.topTrack),
  artist: month.topTrack?.artist || "",
  topArtist: month.topArtist?.name || "",
  hasData: month.plays > 0
});

// "Volver en el tiempo": los años anteriores que ya tienen escuchas.
// El log puede empezar antes de 2027 si la cuenta tenía historial.
const recapPreviousYears = (log, year, now = Date.now()) => {
  const target = Number(year) || 0;
  if (!target || !log) return [];
  const first = recapStartYear(log);
  const years = [];
  for (let past = first; past < target; past += 1) {
    const range = recapYearRange(past);
    if (range.start > now) break;
    const stats = recapAnalyze(log, { start: range.start, end: range.end, now });
    if (!stats.plays) continue;
    years.push({
      year: past,
      plays: stats.plays,
      topArtist: stats.topArtists[0]?.name || "",
      topTrack: recapDeckTrack(stats.topTracks[0] || null)
    });
  }
  // Del año más cercano al más lejano: el cierre vuelve hacia atrás.
  return years.slice(-RECAP_KEEP_YEARS).reverse();
};

const recapBuildYearDeck = (stats, options = {}) => {
  const previous = options.previous || null;
  const pastYears = Array.isArray(options.years) ? options.years : [];
  const total = RECAP_YEAR_CHAPTERS;
  const top = stats.topTracks;
  const topTrack = top[0] || null;
  const topArtist = stats.topArtists[0] || null;
  const topMonth = stats.months[stats.peakMonthIndex] || null;
  const hasPrevious = Boolean(previous && previous.plays > 0);
  const dayFor = (key) => {
    if (!key) return 0;
    const date = new Date(key + "T12:00:00");
    return Number.isFinite(date.getTime()) ? date.getTime() : 0;
  };
  const maxDay = Math.max(1, stats.maxDayPlays);
  const heatLevel = (plays) => (plays ? Math.max(1, Math.min(4, Math.ceil((plays / maxDay) * 4))) : 0);
  const monthCells = stats.months.map((month) => {
    const days = stats.days.filter((day) => day.key.startsWith(month.key));
    return {
      index: month.index,
      label: month.label,
      plays: month.plays,
      days: days.length,
      cells: days.map((day) => ({ day: Number(day.key.slice(8)), plays: day.plays, level: heatLevel(day.plays) }))
    };
  });
  const months = stats.months.map((month) => ({
    ...recapDeckMonthChampion(month),
    intensity: heatLevel(Math.round(month.plays / Math.max(1, month.days || 1))),
    cells: monthCells[month.index].cells
  }));
  const covers = top.slice(0, 4).map(recapDeckTrack);

  const deck = [
    recapChapter(1, total, "cover", "Recap anual", String(stats.year), "Del 1 de enero al 31 de diciembre de " + stats.year + ".", {
      year: stats.year,
      plays: stats.plays,
      listenedMs: stats.listenedMs,
      tracksPlayed: stats.tracksPlayed,
      artistsPlayed: stats.artistsPlayed,
      daysActive: stats.daysActive,
      covers,
      topArtist: topArtist?.name || "",
      topTrack: recapDeckTrack(topTrack)
    }),
    recapChapter(2, total, "time", "El año en horas", "Tu año sonó distinto", "Horas, canciones y días de " + stats.year + ".", {
      listenedMs: stats.listenedMs,
      plays: stats.plays,
      avgDailyMs: stats.avgDailyMs,
      daysActive: stats.daysActive,
      totalDays: stats.totalDays,
      previous: previous && previous.plays ? { listenedMs: previous.listenedMs, plays: previous.plays } : null,
      peakMonth: topMonth ? { label: topMonth.label, plays: topMonth.plays, ms: topMonth.ms } : null,
      longestSessionMs: stats.longestSessionMs
    }),
    recapChapter(3, total, "top-track", "Tu canción", "La que más sonó", "Tu tema más escuchado de " + stats.year + ".", {
      track: recapDeckTrack(topTrack),
      plays: topTrack?.plays || 0,
      ms: topTrack?.ms || 0,
      share: recapPercent(topTrack?.plays || 0, stats.chartPlays),
      days: topTrack?.days || 0,
      monthsTop: stats.months.filter((month) => month.topTrack && month.topTrack.id === topTrack?.id).length
    }),
    recapChapter(4, total, "top-tracks", "Top 5", "Las que no salieron de tu cabeza", "Tus cinco canciones más escuchadas del año.", {
      items: top.slice(0, 5).map((track, index) => ({
        rank: index + 1,
        ...recapDeckTrack(track),
        plays: track.plays,
        ms: track.ms,
        share: recapPercent(track.plays, stats.chartPlays)
      })),
      total: stats.chartPlays
    }),
    recapChapter(5, total, "top-artist", "Tu artista", "El sonido que te acompañó", "El artista con más reproducciones de " + stats.year + ".", {
      name: topArtist?.name || "Sin artistas",
      plays: topArtist?.plays || 0,
      ms: topArtist?.ms || 0,
      share: topArtist?.share || 0,
      trackCount: topArtist?.trackCount || 0,
      topTrack: recapDeckTrack(topArtist?.topTrack),
      covers: (topArtist?.covers || []).map(recapDeckTrack),
      monthsActive: stats.months.filter((month) => month.topArtist && month.topArtist.name === topArtist?.name).length
    }),
    recapChapter(6, total, "top-artists", "Artistas", "Los nombres del año", "Tus cinco artistas más escuchados.", {
      items: stats.topArtists.slice(0, 5).map((artist, index) => ({
        rank: index + 1,
        name: artist.name,
        plays: artist.plays,
        ms: artist.ms,
        share: artist.share,
        trackCount: artist.trackCount
      })),
      total: stats.artistsPlayed
    }),
    recapChapter(7, total, "albums", "Álbumes", "Los discos que volviste a poner", "Los álbumes que más escuchaste este año.", {
      items: stats.topAlbums.slice(0, 8).map((album, index) => ({
        rank: index + 1,
        name: album.name,
        artist: album.artist,
        plays: album.plays,
        ms: album.ms,
        share: album.share,
        trackCount: album.trackCount,
        topTrack: recapDeckTrack(album.topTrack)
      })),
      distinct: stats.albumsPlayed
    }),
    recapChapter(8, total, "genres", "Géneros", "Tu paleta sonora", "Los géneros que pintaron el año.", {
      items: stats.topGenres.slice(0, 6).map((genre) => ({
        name: genre.name,
        plays: genre.plays,
        ms: genre.ms,
        share: genre.share
      })),
      distinct: stats.genresPlayed,
      dominant: stats.topGenres[0]?.name || ""
    }),
    recapChapter(9, total, "months", "Los doce meses", "Una canción por mes", "Lo más escuchado en cada mes del año, de enero a diciembre.", {
      year: stats.year,
      months,
      bestMonth: topMonth ? { index: topMonth.index, label: topMonth.label, plays: topMonth.plays } : null,
      totalPlays: stats.chartPlays
    }),
    recapChapter(10, total, "tempo", "Ritmo", "A qué velocidad latió tu año", stats.bpmTotalMs ? "El tempo de lo que escuchaste, medido en BPM." : "El ritmo de tu año, medido en canciones por hora.", {
      avgBpm: Math.round(stats.avgBpm),
      bands: stats.bpmBands.map((band) => ({ key: band.key, label: band.label, hint: band.hint, share: band.share, plays: band.plays })),
      cadence: stats.cadence,
      bpmTracks: stats.bpmTracks,
      fastest: (() => {
        const list = stats.topTracks.filter((track) => track.bpm >= 40);
        const fastest = list.slice().sort((a, b) => b.bpm - a.bpm)[0];
        return fastest ? { title: fastest.title, artist: fastest.artist, bpm: fastest.bpm } : null;
      })(),
      slowest: (() => {
        const list = stats.topTracks.filter((track) => track.bpm >= 40);
        const slowest = list.slice().sort((a, b) => a.bpm - b.bpm)[0];
        return slowest ? { title: slowest.title, artist: slowest.artist, bpm: slowest.bpm } : null;
      })()
    }),
    recapChapter(11, total, "clock", "Reloj", "Tu hora y tu día", "Cuándo sonó tu música durante el año.", {
      peakHour: stats.peakHour,
      peakHourPlays: stats.peakHourPlays,
      hours: stats.hours.map((hour) => ({ hour: hour.hour, plays: hour.plays, level: heatLevel(hour.plays) })),
      peakWeekday: { index: stats.peakWeekday.index, label: stats.peakWeekday.label, full: stats.peakWeekday.full, plays: stats.peakWeekday.plays },
      weekdays: stats.weekdays.map((day) => ({ index: day.index, label: day.label, full: day.full, plays: day.plays, level: heatLevel(day.plays) })),
      blocks: Object.values(stats.blocks).map((block) => ({ key: block.key, label: block.label, share: block.share, plays: block.plays }))
    }),
    recapChapter(12, total, "playlists", "Playlists", "Las que armaron tu año", "Las playlists desde las que más música arrancaste.", {
      items: stats.topPlaylists.slice(0, 6).map((playlist, index) => ({
        rank: index + 1,
        name: playlist.name,
        plays: playlist.plays,
        ms: playlist.ms,
        share: playlist.share
      })),
      distinct: stats.topPlaylists.length,
      fromPlaylists: recapPercent(stats.topPlaylists.reduce((sum, playlist) => sum + playlist.plays, 0), stats.chartPlays),
      covers: covers.slice(0, 3)
    }),
    recapChapter(13, total, "streak", "Constancia", "Los días que no fallaste", "Escuchaste música en " + stats.daysActive + " de " + stats.totalDays + " días.", {
      daysActive: stats.daysActive,
      totalDays: stats.totalDays,
      longestStreak: stats.longestStreak,
      streakStart: dayFor(stats.streakStartKey),
      streakEnd: dayFor(stats.streakEndKey),
      months: monthCells,
      peakDay: stats.peakDay ? { key: stats.peakDay.key, plays: stats.peakDay.plays } : null,
      peakDayLabel: stats.peakDay ? recapDayLabel(stats.peakDay.at) : ""
    }),
    recapChapter(14, total, "discovery", "Descubrimientos", "Lo nuevo que te encontró", "Artistas y canciones que entraron por primera vez en tu recap.", {
      artists: stats.discoveries.artists.filter((artist) => artist && artist.name).map((artist) => ({
        name: artist.name,
        plays: artist.plays,
        trackCount: artist.trackCount || 0
      })),
      tracks: stats.discoveries.tracks.filter((track) => track && track.id).map(recapDeckTrack),
      counts: { artists: stats.discoveries.artistCount, tracks: stats.discoveries.trackCount },
      first: stats.discoveries.firstEvent
        ? {
            title: stats.discoveries.firstEvent.title,
            artist: stats.discoveries.firstEvent.artist,
            at: stats.discoveries.firstEvent.at,
            day: recapDayLabel(stats.discoveries.firstEvent.at)
          }
        : null,
      share: recapPercent(stats.discoveries.artistCount, stats.artistsPlayed)
    }),
    recapChapter(15, total, "obsession", "Obsesión", "La que pusiste en bucle", "El tema que más se repitió en un mismo día.", {
      track: stats.obsessions ? recapDeckTrack(stats.obsessions) : null,
      plays: stats.obsessions?.plays || 0,
      dayLabel: stats.obsessions?.dayLabel || "",
      repeatShare: recapPercent(topTrack?.plays || 0, stats.chartPlays),
      topTitle: topTrack?.title || "",
      topPlays: topTrack?.plays || 0,
      mostRepeatedDay: stats.obsessions ? stats.obsessions.plays : 0
    }),
    recapChapter(16, total, "completion", "Cómo escuchaste", "Lo que dejaste terminar", "Canciones completas, saltos y todo lo que pasó entre medio.", {
      completed: stats.completed,
      skipped: stats.skipped,
      skipRate: stats.skipRate,
      avgCompletion: Math.round(stats.avgCompletion * 100),
      mostSkipped: top
        .filter((track) => track.skipped > 0)
        .slice()
        .sort((a, b) => b.skipped - a.skipped || b.plays - a.plays)
        .slice(0, 2)
        .map((track) => ({ title: track.title, artist: track.artist, skipped: track.skipped, plays: track.plays })),
      mostCompleted: top
        .filter((track) => track.completed > 0)
        .slice()
        .sort((a, b) => b.completed - a.completed || b.plays - a.plays)
        .slice(0, 2)
        .map((track) => ({ title: track.title, artist: track.artist, completed: track.completed, plays: track.plays })),
      shuffleShare: stats.shuffleShare,
      likedShare: stats.likedShare
    }),
    recapChapter(17, total, "seasons", "El año se movió", "De enero a diciembre", "Cómo cambió el ritmo mes a mes.", {
      months: stats.months.map((month) => ({ label: month.label, short: month.label.slice(0, 3), plays: month.plays, ms: month.ms })),
      quarters: stats.quarters.map((quarter) => ({ label: quarter.label, plays: quarter.plays, ms: quarter.ms, share: quarter.share })),
      peak: topMonth ? { label: topMonth.label, plays: topMonth.plays } : null
    }),
    recapChapter(18, total, "gems", "Joyas", "Las que casi nadie escuchó", "Canciones que sonaron poco y completaste de punta a punta.", {
      items: stats.gems.map((track) => ({
        id: track.id,
        title: track.title,
        artist: track.artist,
        plays: track.plays,
        ms: track.ms,
        completion: Math.round((track.completion || 0) * 100)
      })),
      total: stats.tracksPlayed
    }),
    recapChapter(19, total, "compare", "Comparación", hasPrevious ? "Contra el año anterior" : "Tu año en dos mitades", hasPrevious ? "Qué cambió entre " + (stats.year - 1) + " y " + stats.year + "." : "La primera y la segunda mitad del año, cara a cara.", hasPrevious
      ? {
          mode: "previous",
          items: [
            { label: String(stats.year - 1), plays: previous.plays, ms: previous.listenedMs },
            { label: String(stats.year), plays: stats.plays, ms: stats.listenedMs }
          ],
          deltaPlays: stats.plays - previous.plays,
          deltaMs: stats.listenedMs - previous.listenedMs
        }
      : {
          mode: "halves",
          items: stats.halves.map((half) => ({ label: half.label, plays: half.plays, ms: half.ms })),
          deltaPlays: stats.halves[1].plays - stats.halves[0].plays,
          deltaMs: stats.halves[1].ms - stats.halves[0].ms
        }),
    recapChapter(20, total, "finale", "Cierre", "Así fue tu año", "Todo " + stats.year + " en una frase.", {
      persona: stats.persona,
      year: stats.year,
      plays: stats.plays,
      listenedMs: stats.listenedMs,
      tracksPlayed: stats.tracksPlayed,
      artistsPlayed: stats.artistsPlayed,
      daysActive: stats.daysActive,
      topTrack: recapDeckTrack(topTrack),
      covers
    }),
    recapChapter(
      21,
      total,
      "outro",
      pastYears.length ? "Volver en el tiempo" : "Fin",
      "Eso es Todo",
      pastYears.length
        ? "El artista y la canción que marcaron cada año anterior."
        : "El final del recorrido.",
      { year: stats.year, years: pastYears }
    )
  ];

  return deck;
};

/* ------------------------------------------------------------
   Comparación con los meses anteriores
   ------------------------------------------------------------ */

// Resumen liviano de un mes: solo lo que necesita la comparación, sin armar
// el mazo completo ni recorrer otra vez todo el año.
const recapMonthSummaryOf = (events, year, month) => {
  if (!events.length) return null;

  const significant = events.filter(recapSignificant);
  const artists = new Map();
  let listenedMs = 0;

  significant.forEach((event) => {
    listenedMs += event.listenedMs;
    event.artists.forEach((name) => {
      const key = normalizeRecap(name);
      const artist = artists.get(key) || { name, plays: 0 };
      artist.plays += 1;
      artists.set(key, artist);
    });
  });

  const topArtist = Array.from(artists.values()).sort((a, b) => b.plays - a.plays)[0] || null;

  return {
    key: year + "-" + recapPad(month + 1),
    year,
    month,
    label: recapMonthLabel(month),
    short: RECAP_MONTH_NAMES[month].slice(0, 3),
    plays: events.length,
    ms: listenedMs,
    daysActive: new Set(significant.map((event) => recapDayKey(event.at))).size,
    topArtist: topArtist?.name || ""
  };
};

// Meses anteriores con datos, del más viejo al más cercano. Busca hasta un
// año atrás para que un mes salteado no deje la comparación sin contexto.
const recapMonthHistory = (log, year, month, options = {}) => {
  const limit = Math.max(1, Number(options.limit) || RECAP_MONTH_COMPARE_MONTHS);
  const lookback = Math.max(limit, Number(options.lookback) || RECAP_MONTH_COMPARE_LOOKBACK);
  const now = Number(options.now) || Date.now();
  const current = new Date(year, month, 1).getTime();
  const start = new Date(year, month - lookback, 1).getTime();
  const end = Math.min(current, now);
  if (end <= start) return [];

  const events = recapEventsInRange(log, start, end);
  if (!events.length) return [];

  const buckets = new Map();
  events.forEach((event) => {
    const key = recapMonthKey(event.at);
    const bucket = buckets.get(key);
    if (bucket) bucket.push(event);
    else buckets.set(key, [event]);
  });

  const history = [];
  for (let step = 1; step <= lookback && history.length < limit; step += 1) {
    const date = new Date(year, month - step, 1);
    if (date.getTime() >= now) continue;
    const bucket = buckets.get(recapMonthKey(date.getTime()));
    if (!bucket || !bucket.length) continue;
    history.push(recapMonthSummaryOf(bucket, date.getFullYear(), date.getMonth()));
  }

  return history.reverse();
};

const recapBuildMonthDeck = (stats, options = {}) => {
  const previous = options.previous || null;
  const history = (Array.isArray(options.months) ? options.months : [])
    .map((month) => {
      const index = Number(month?.month ?? month?.index);
      const monthYear = Number(month?.year) || stats.year;
      if (!Number.isInteger(index) || index < 0 || index > 11) return null;
      return {
        ...month,
        year: monthYear,
        month: index,
        key: month.key || monthYear + "-" + recapPad(index + 1),
        label: month.label || recapMonthLabel(index),
        short: month.short || RECAP_MONTH_NAMES[index].slice(0, 3),
        topArtist: typeof month.topArtist === "string" ? month.topArtist : month.topArtist?.name || "",
        daysActive: Number(month.daysActive ?? month.days) || 0
      };
    })
    .filter((month) => month && month.plays > 0)
    .sort((a, b) => (a.year * 12 + a.month) - (b.year * 12 + b.month))
    .slice(-RECAP_MONTH_COMPARE_MONTHS);
  const hasCompare = history.length > 0 && stats.plays > 0;
  const total = RECAP_MONTH_CHAPTERS + (hasCompare ? 1 : 0);
  const top = stats.topTracks;
  const topTrack = top[0] || null;
  const topArtist = stats.topArtists[0] || null;
  const topAlbum = stats.topAlbums[0] || null;
  const topGenre = stats.topGenres[0] || null;
  const topPlaylist = stats.topPlaylists[0] || null;
  const peakBlock = Object.values(stats.blocks).slice().sort((a, b) => b.plays - a.plays)[0];
  const maxDay = Math.max(1, stats.maxDayPlays);
  const level = (plays) => (plays ? Math.max(1, Math.min(4, Math.ceil((plays / maxDay) * 4))) : 0);
  const calendar = [];
  const first = new Date(stats.range.start);
  const monthStart = new Date(first.getFullYear(), first.getMonth(), 1);
  const daysInMonth = new Date(first.getFullYear(), first.getMonth() + 1, 0).getDate();
  const dayByKey = new Map(stats.days.map((day) => [day.key, day]));
  for (let day = 1; day <= daysInMonth; day += 1) {
    const date = new Date(monthStart.getFullYear(), monthStart.getMonth(), day);
    const key = recapDayKey(date.getTime());
    const entry = dayByKey.get(key);
    calendar.push({
      day,
      weekday: date.getDay(),
      plays: entry?.plays || 0,
      ms: entry?.ms || 0,
      level: level(entry?.plays || 0)
    });
  }

  const historyItems = history.map((month) => ({
    key: month.key,
    year: month.year,
    month: month.month,
    label: month.label,
    short: month.short,
    plays: month.plays,
    ms: month.ms,
    daysActive: month.daysActive || 0,
    topArtist: month.topArtist || "",
    current: false
  }));
  const currentItem = {
    key: stats.year + "-" + recapPad(stats.month + 1),
    year: stats.year,
    month: stats.month,
    label: recapMonthLabel(stats.month),
    short: RECAP_MONTH_NAMES[stats.month].slice(0, 3),
    plays: stats.plays,
    ms: stats.listenedMs,
    daysActive: stats.daysActive,
    topArtist: topArtist?.name || "",
    current: true
  };
  const previousMonth = historyItems.length ? historyItems[historyItems.length - 1] : null;
  const comparison = hasCompare
    ? {
        year: stats.year,
        month: stats.month,
        items: [...historyItems, currentItem],
        previous: previousMonth
          ? {
              key: previousMonth.key,
              year: previousMonth.year,
              month: previousMonth.month,
              label: previousMonth.label,
              short: previousMonth.short,
              plays: previousMonth.plays,
              ms: previousMonth.ms
            }
          : null,
        current: {
          key: currentItem.key,
          year: currentItem.year,
          month: currentItem.month,
          label: currentItem.label,
          short: currentItem.short,
          plays: currentItem.plays,
          ms: currentItem.ms
        },
        months: historyItems.length
      }
    : null;

  return [
    recapChapter(1, total, "month-cover", "Resumen mensual", recapMonthLabel(stats.month) + " de " + stats.year, "Del 1 al último día de " + recapMonthLabel(stats.month) + ".", {
      year: stats.year,
      month: stats.month,
      label: recapMonthLabel(stats.month),
      plays: stats.plays,
      listenedMs: stats.listenedMs,
      daysActive: stats.daysActive,
      covers: top.slice(0, 3).map(recapDeckTrack),
      topTrack: recapDeckTrack(topTrack),
      topArtist: topArtist?.name || ""
    }),
    recapChapter(2, total, "month-time", "Tiempo", "El mes en horas", recapMonthLabel(stats.month) + " en números.", {
      listenedMs: stats.listenedMs,
      plays: stats.plays,
      daysActive: stats.daysActive,
      totalDays: stats.totalDays,
      avgDailyMs: stats.avgDailyMs,
      previous: previous && previous.plays ? { listenedMs: previous.listenedMs, plays: previous.plays } : null,
      longestSessionMs: stats.longestSessionMs
    }),
    recapChapter(3, total, "month-track", "Canción del mes", "La que sonó más", "Tu canción más escuchada del mes.", {
      track: recapDeckTrack(topTrack),
      plays: topTrack?.plays || 0,
      ms: topTrack?.ms || 0,
      share: recapPercent(topTrack?.plays || 0, stats.chartPlays),
      days: topTrack?.days || 0,
      rest: top.slice(1, 5).map(recapDeckTrack)
    }),
    recapChapter(4, total, "month-artists", "Artistas", "Los que marcaron el mes", "Los artistas que más escuchaste.", {
      items: stats.topArtists.slice(0, 5).map((artist, index) => ({
        rank: index + 1,
        name: artist.name,
        plays: artist.plays,
        ms: artist.ms,
        share: artist.share,
        trackCount: artist.trackCount
      })),
      artist: topArtist?.name || "",
      total: stats.artistsPlayed
    }),
    recapChapter(5, total, "month-sound", "Sonido", "Con qué sabor sonó", "El álbum, el género y el pulso del mes.", {
      album: topAlbum ? { name: topAlbum.name, artist: topAlbum.artist, plays: topAlbum.plays, topTrack: recapDeckTrack(topAlbum.topTrack) } : null,
      genre: topGenre ? { name: topGenre.name, share: topGenre.share, plays: topGenre.plays } : null,
      genres: stats.topGenres.slice(0, 3).map((genre) => ({ name: genre.name, share: genre.share })),
      avgBpm: Math.round(stats.avgBpm),
      bands: stats.bpmBands.map((band) => ({ label: band.label, share: band.share })),
      cadence: stats.cadence
    }),
    recapChapter(6, total, "month-calendar", "Calendario", "Los días que sonaron", "Tu mes, día por día.", {
      label: recapMonthLabel(stats.month),
      year: stats.year,
      month: stats.month,
      calendar,
      peakDay: stats.peakDay ? { label: recapDayLabel(stats.peakDay.at), plays: stats.peakDay.plays } : null,
      daysActive: stats.daysActive,
      longestStreak: stats.longestStreak
    }),
    recapChapter(7, total, "month-week", "Semana y horas", "Cuándo sonó", "Tus días y horarios del mes.", {
      weekdays: stats.weekdays.map((day) => ({ label: day.label, full: day.full, plays: day.plays, level: level(day.plays) })),
      hours: stats.hours.map((hour) => ({ hour: hour.hour, plays: hour.plays, level: level(hour.plays) })),
      peakHour: stats.peakHour,
      peakWeekday: { label: stats.peakWeekday.label, full: stats.peakWeekday.full, plays: stats.peakWeekday.plays },
      block: peakBlock ? { label: peakBlock.label, share: peakBlock.share } : null
    }),
    recapChapter(8, total, "month-habits", "Hábitos", "Cómo escuchaste", "Completas, saltos y sesiones del mes.", {
      completed: stats.completed,
      skipped: stats.skipped,
      skipRate: stats.skipRate,
      avgCompletion: Math.round(stats.avgCompletion * 100),
      sessions: stats.sessions,
      longestSessionMs: stats.longestSessionMs,
      averageSessionMs: stats.averageSessionMs,
      shuffleShare: stats.shuffleShare,
      likedShare: stats.likedShare
    }),
    recapChapter(9, total, "month-discovery", "Descubrimientos", stats.discoveries.artistCount + stats.discoveries.trackCount > 0 ? "Algo nuevo en el mes" : "El mes de lo conocido", stats.discoveries.artistCount + stats.discoveries.trackCount > 0 ? "Lo que entró por primera vez y desde dónde lo escuchaste." : "No hubo nombres nuevos: el mes giró alrededor de lo que ya tenías.", {
      artists: stats.discoveries.artists.filter((artist) => artist && artist.name).slice(0, 3).map((artist) => ({ name: artist.name, plays: artist.plays })),
      tracks: stats.discoveries.tracks.filter((track) => track && track.id).slice(0, 3).map(recapDeckTrack),
      count: stats.discoveries.artistCount,
      trackCount: stats.discoveries.trackCount,
      playlist: topPlaylist ? { name: topPlaylist.name, plays: topPlaylist.plays, share: topPlaylist.share } : null,
      topGenre: topGenre ? { name: topGenre.name, share: topGenre.share } : null,
      topArtist: topArtist?.name || "",
      topArtistPlays: topArtist?.plays || 0,
      topTrack: recapDeckTrack(topTrack),
      topTrackPlays: topTrack?.plays || 0,
      plays: stats.plays,
      daysActive: stats.daysActive
    }),
    ...(comparison
      ? [
          recapChapter(
            total - 1,
            total,
            "month-compare",
            "Comparación",
            "Contra los meses anteriores",
            "Lo que sonó en los meses anteriores, al lado de " + recapMonthLabel(stats.month) + ".",
            comparison
          )
        ]
      : []),
    recapChapter(total, total, "month-finale", "Cierre", recapMonthLabel(stats.month) + " en una frase", "Lo que dejó el mes.", {
      persona: stats.persona,
      label: recapMonthLabel(stats.month),
      year: stats.year,
      plays: stats.plays,
      listenedMs: stats.listenedMs,
      tracksPlayed: stats.tracksPlayed,
      artistsPlayed: stats.artistsPlayed,
      topTrack: recapDeckTrack(topTrack),
      topArtist: topArtist?.name || "",
      covers: top.slice(0, 3).map(recapDeckTrack)
    })
  ];
};

const recapBuildWeekDeck = (stats, options = {}) => {
  const previous = options.previous || null;
  const history = (Array.isArray(options.weeks) ? options.weeks : [])
    .map((week) => {
      const start = Number(week?.start);
      if (!Number.isFinite(start)) return null;
      const range = recapWeekRange(start);
      return {
        key: week.key || recapDayKey(range.start),
        start: range.start,
        end: range.end,
        label: week.label || recapRangeLabel(range.start, range.end),
        short: week.short || recapWeekShortLabel(range.start),
        plays: Number(week.plays) || 0,
        ms: Number(week.ms ?? week.listenedMs) || 0,
        listenedMs: Number(week.listenedMs ?? week.ms) || 0,
        daysActive: Number(week.daysActive ?? week.days) || 0,
        topArtist: typeof week.topArtist === "string" ? week.topArtist : week.topArtist?.name || "",
        current: false
      };
    })
    .filter((week) => week && week.plays > 0)
    .sort((a, b) => a.start - b.start)
    .slice(-RECAP_WEEK_COMPARE_WEEKS);
  const total = RECAP_WEEK_CHAPTERS;
  const top = stats.topTracks;
  const topTrack = top[0] || null;
  const topArtist = stats.topArtists[0] || null;
  const topAlbum = stats.topAlbums[0] || null;
  const topGenre = stats.topGenres[0] || null;
  const peakBlock = Object.values(stats.blocks).slice().sort((a, b) => b.plays - a.plays)[0];
  const label = stats.week?.label || stats.range.label;
  const shortLabel = stats.week?.short || recapWeekShortLabel(stats.range.start);
  const maxDay = Math.max(1, stats.maxDayPlays);
  const level = (plays) => (plays ? Math.max(1, Math.min(4, Math.ceil((plays / maxDay) * 4))) : 0);
  const dayByKey = new Map(stats.days.map((day) => [day.key, day]));
  const weekDays = [];
  for (let offset = 0; offset < 7; offset += 1) {
    const date = new Date(stats.range.start);
    date.setDate(date.getDate() + offset);
    const entry = dayByKey.get(recapDayKey(date.getTime()));
    weekDays.push({
      label: RECAP_WEEKDAY_SHORT[date.getDay()],
      full: RECAP_WEEKDAY_NAMES[date.getDay()],
      day: date.getDate(),
      dateLabel: recapDayLabel(date.getTime()),
      plays: entry?.plays || 0,
      ms: entry?.ms || 0,
      level: level(entry?.plays || 0)
    });
  }
  const previousItem = previous && previous.plays
    ? {
        key: previous.week?.key || recapDayKey(previous.range.start),
        start: previous.range.start,
        label: previous.week?.label || previous.range.label,
        short: previous.week?.short || recapWeekShortLabel(previous.range.start),
        plays: previous.plays,
        ms: previous.listenedMs,
        listenedMs: previous.listenedMs
      }
    : null;
  const currentItem = {
    key: stats.week?.key || recapDayKey(stats.range.start),
    start: stats.range.start,
    label,
    short: shortLabel,
    plays: stats.plays,
    ms: stats.listenedMs,
    listenedMs: stats.listenedMs,
    daysActive: stats.daysActive,
    topArtist: topArtist?.name || "",
    current: true
  };

  return [
    recapChapter(1, total, "week-cover", "Resumen semanal", label, "Del lunes al domingo: " + label + ".", {
      year: stats.year,
      label,
      shortLabel,
      weekStart: stats.range.start,
      weekEnd: stats.range.end,
      plays: stats.plays,
      listenedMs: stats.listenedMs,
      daysActive: stats.daysActive,
      covers: top.slice(0, 3).map(recapDeckTrack),
      topTrack: recapDeckTrack(topTrack),
      topTrackPlays: topTrack?.plays || 0,
      topArtist: topArtist?.name || ""
    }),
    recapChapter(2, total, "week-time", "Tiempo", "La semana en horas", label + " en números.", {
      listenedMs: stats.listenedMs,
      plays: stats.plays,
      daysActive: stats.daysActive,
      totalDays: 7,
      avgDailyMs: stats.avgDailyMs,
      previous: previousItem ? { listenedMs: previousItem.ms, plays: previousItem.plays } : null,
      longestSessionMs: stats.longestSessionMs
    }),
    recapChapter(3, total, "week-track", "Canción de la semana", "La que sonó más", "Tu canción más escuchada de la semana.", {
      track: recapDeckTrack(topTrack),
      plays: topTrack?.plays || 0,
      ms: topTrack?.ms || 0,
      share: recapPercent(topTrack?.plays || 0, stats.chartPlays),
      days: topTrack?.days || 0,
      rest: top.slice(1, 5).map(recapDeckTrack)
    }),
    recapChapter(4, total, "week-top-tracks", "Top 5", "Las que no salieron de tu cabeza", "Tus cinco canciones más escuchadas de la semana.", {
      items: top.slice(0, 5).map((track, index) => ({
        rank: index + 1,
        ...recapDeckTrack(track),
        plays: track.plays,
        ms: track.ms,
        share: recapPercent(track.plays, stats.chartPlays)
      })),
      total: stats.chartPlays
    }),
    recapChapter(5, total, "week-artists", "Artistas", "Los que marcaron la semana", "Los artistas que más escuchaste.", {
      items: stats.topArtists.slice(0, 5).map((artist, index) => ({
        rank: index + 1,
        name: artist.name,
        plays: artist.plays,
        ms: artist.ms,
        share: artist.share,
        trackCount: artist.trackCount
      })),
      artist: topArtist?.name || "",
      total: stats.artistsPlayed
    }),
    recapChapter(6, total, "week-sound", "Sonido", "Con qué sabor sonó", "El álbum, el género y el pulso de la semana.", {
      album: topAlbum ? { name: topAlbum.name, artist: topAlbum.artist, plays: topAlbum.plays, topTrack: recapDeckTrack(topAlbum.topTrack) } : null,
      genre: topGenre ? { name: topGenre.name, share: topGenre.share, plays: topGenre.plays } : null,
      genres: stats.topGenres.slice(0, 3).map((genre) => ({ name: genre.name, share: genre.share })),
      avgBpm: Math.round(stats.avgBpm),
      bands: stats.bpmBands.map((band) => ({ label: band.label, share: band.share })),
      cadence: stats.cadence
    }),
    recapChapter(7, total, "week-days", "Día por día", "Los siete días", "La semana, lunes a domingo.", {
      label,
      days: weekDays,
      peakDay: stats.peakDay ? { label: recapDayLabel(stats.peakDay.at), plays: stats.peakDay.plays } : null,
      daysActive: stats.daysActive,
      longestStreak: stats.longestStreak
    }),
    recapChapter(8, total, "week-clock", "Semana y horas", "Cuándo sonó", "Tus días y horarios de la semana.", {
      weekdays: stats.weekdays.map((day) => ({ label: day.label, full: day.full, plays: day.plays, level: level(day.plays) })),
      hours: stats.hours.map((hour) => ({ hour: hour.hour, plays: hour.plays, level: level(hour.plays) })),
      peakHour: stats.peakHour,
      peakWeekday: { label: stats.peakWeekday.label, full: stats.peakWeekday.full, plays: stats.peakWeekday.plays },
      block: peakBlock ? { label: peakBlock.label, share: peakBlock.share } : null
    }),
    recapChapter(9, total, "week-habits", "Hábitos", "Cómo escuchaste", "Completas, saltos y sesiones de la semana.", {
      completed: stats.completed,
      skipped: stats.skipped,
      skipRate: stats.skipRate,
      avgCompletion: Math.round(stats.avgCompletion * 100),
      sessions: stats.sessions,
      longestSessionMs: stats.longestSessionMs,
      averageSessionMs: stats.averageSessionMs,
      shuffleShare: stats.shuffleShare,
      likedShare: stats.likedShare
    }),
    recapChapter(10, total, "week-playlists", "Playlists", "Las que armaron la semana", "Las playlists desde las que más música arrancaste.", {
      items: stats.topPlaylists.slice(0, 5).map((playlist, index) => ({
        rank: index + 1,
        name: playlist.name,
        plays: playlist.plays,
        ms: playlist.ms,
        share: playlist.share
      })),
      fromPlaylists: recapPercent(stats.topPlaylists.reduce((sum, playlist) => sum + playlist.plays, 0), stats.chartPlays),
      total: stats.topPlaylists.length
    }),
    recapChapter(11, total, "week-discovery", "Descubrimientos", stats.discoveries.artistCount + stats.discoveries.trackCount > 0 ? "Algo nuevo en la semana" : "La semana de lo conocido", stats.discoveries.artistCount + stats.discoveries.trackCount > 0 ? "Lo que entró por primera vez y desde dónde lo escuchaste." : "No hubo nombres nuevos: la semana giró alrededor de lo que ya tenías.", {
      artists: stats.discoveries.artists.filter((artist) => artist && artist.name).slice(0, 3).map((artist) => ({ name: artist.name, plays: artist.plays })),
      tracks: stats.discoveries.tracks.filter((track) => track && track.id).slice(0, 3).map(recapDeckTrack),
      count: stats.discoveries.artistCount,
      trackCount: stats.discoveries.trackCount,
      playlist: stats.topPlaylists[0] ? { name: stats.topPlaylists[0].name, plays: stats.topPlaylists[0].plays, share: stats.topPlaylists[0].share } : null,
      topGenre: topGenre ? { name: topGenre.name, share: topGenre.share } : null,
      topArtist: topArtist?.name || "",
      topArtistPlays: topArtist?.plays || 0,
      topTrack: recapDeckTrack(topTrack),
      topTrackPlays: topTrack?.plays || 0,
      plays: stats.plays,
      daysActive: stats.daysActive
    }),
    recapChapter(12, total, "week-obsession", "Obsesión", "La que pusiste en bucle", "El tema que más se repitió en un mismo día.", {
      track: stats.obsessions ? recapDeckTrack(stats.obsessions) : null,
      plays: stats.obsessions?.plays || 0,
      dayLabel: stats.obsessions?.dayLabel || ""
    }),
    recapChapter(13, total, "week-gems", "Joyas", "Las que casi nadie escuchó", "Canciones que sonaron poco y completaste de punta a punta.", {
      items: stats.gems.slice(0, 3).map((track, index) => ({
        rank: index + 1,
        ...recapDeckTrack(track),
        plays: track.plays,
        ms: track.ms,
        completion: track.completion != null ? Math.round(track.completion * 100) : 0
      }))
    }),
    recapChapter(14, total, "week-compare", "Comparación", "Contra la semana anterior", "Lo que sonó antes, al lado de esta semana.", {
      label,
      shortLabel,
      year: new Date(stats.range.start).getFullYear(),
      weeks: [...history, currentItem],
      weekCount: history.length,
      previous: previousItem,
      current: currentItem
    }),
    recapChapter(total, total, "week-finale", "Cierre", label + " en una frase", "Lo que dejó la semana.", {
      persona: stats.persona,
      label,
      shortLabel,
      year: new Date(stats.range.start).getFullYear(),
      plays: stats.plays,
      listenedMs: stats.listenedMs,
      tracksPlayed: stats.tracksPlayed,
      artistsPlayed: stats.artistsPlayed,
      topTrack: recapDeckTrack(topTrack),
      topArtist: topArtist?.name || "",
      covers: top.slice(0, 3).map(recapDeckTrack)
    })
  ];
};

// Todas las escuchas significativas agrupadas por semana (lunes a domingo),
// en una sola pasada: sirve al historial de comparación y al hub semanal.
const recapWeekBuckets = (log) => {
  const buckets = new Map();
  recapEventsInRange(log, 0, Number.MAX_SAFE_INTEGER)
    .filter(recapSignificant)
    .forEach((event) => {
      const start = recapWeekStart(event.at);
      let bucket = buckets.get(start);
      if (!bucket) {
        bucket = { start, plays: 0, listenedMs: 0, days: new Set(), tracks: new Map(), artists: new Map() };
        buckets.set(start, bucket);
      }
      bucket.plays += 1;
      bucket.listenedMs += event.listenedMs;
      bucket.days.add(recapDayKey(event.at));
      const info = recapTrackInfo(event);
      const track = bucket.tracks.get(event.trackId) || { ...info, plays: 0, ms: 0 };
      track.plays += 1;
      track.ms += event.listenedMs;
      bucket.tracks.set(event.trackId, track);
      event.artists.forEach((name) => {
        const artist = bucket.artists.get(name) || { name, plays: 0 };
        artist.plays += 1;
        bucket.artists.set(name, artist);
      });
    });
  return buckets;
};

const recapWeekBucketTopTrack = (bucket) =>
  Array.from(bucket.tracks.values()).sort(
    (a, b) => b.plays - a.plays || b.ms - a.ms || a.title.localeCompare(b.title, "es")
  )[0] || null;

const recapWeekBucketSummary = (bucket) => {
  const range = recapWeekRange(bucket.start);
  const topTrack = recapWeekBucketTopTrack(bucket);
  const topArtist = Array.from(bucket.artists.values()).sort((a, b) => b.plays - a.plays)[0] || null;
  return {
    key: recapDayKey(range.start),
    start: range.start,
    end: range.end,
    sunday: range.sunday,
    label: recapRangeLabel(range.start, range.end),
    short: recapWeekShortLabel(range.start),
    year: new Date(range.start).getFullYear(),
    plays: bucket.plays,
    listenedMs: bucket.listenedMs,
    ms: bucket.listenedMs,
    daysActive: bucket.days.size,
    trackCount: bucket.tracks.size,
    artistCount: bucket.artists.size,
    topTrack: recapDeckTrack(topTrack),
    topArtist: topArtist?.name || "",
    topArtistPlays: topArtist?.plays || 0
  };
};

const recapWeekHistory = (log, weekStart, options = {}) => {
  const currentStart = recapWeekStart(weekStart);
  const limit = Math.max(1, Number(options.limit) || RECAP_WEEK_COMPARE_WEEKS);
  return Array.from(recapWeekBuckets(log).values())
    .filter((bucket) => bucket.start < currentStart)
    .sort((a, b) => a.start - b.start)
    .slice(-limit)
    .map((bucket) => ({ ...recapWeekBucketSummary(bucket), current: false }));
};

// Semanas para el hub, de la más reciente a la más antigua. Incluye la
// semana en curso (cerrada hasta el domingo) y solo semanas con escucha.
const recapWeekOverview = (log, now = Date.now(), options = {}) => {
  const buckets = recapWeekBuckets(log);
  if (!buckets.size) return [];
  const limit = Math.max(1, Number(options.limit) || 12);
  const currentStart = recapWeekStart(now);
  const starts = [currentStart, ...Array.from(buckets.keys()).filter((start) => start !== currentStart).sort((a, b) => b - a)];
  return starts.slice(0, limit).map((start) => {
    const range = recapWeekRange(start);
    const bucket = buckets.get(start) || { start, plays: 0, listenedMs: 0, days: new Set(), tracks: new Map(), artists: new Map() };
    const summary = recapWeekBucketSummary(bucket);
    return {
      ...summary,
      weekStart: range.start,
      isCurrent: start === currentStart,
      ready: recapWeekReady(start, now) && summary.plays > 0,
      hasData: summary.plays > 0
    };
  });
};

/* ------------------------------------------------------------
   Vista general para el hub
   ------------------------------------------------------------ */

const recapYearOverview = (log, now = Date.now()) => {
  const years = new Map();
  (log?.events || []).forEach((raw) => {
    const event = recapNormalizeEvent(raw);
    if (!event) return;
    const year = new Date(event[0]).getFullYear();
    if (year < recapStartYear(log)) return;
    if (!log.tracks[String(event[1])]) return;
    const bucket = years.get(year) || { year };
    years.set(year, bucket);
  });

  return Array.from(years.values())
    .sort((a, b) => b.year - a.year)
    .map((bucket) => {
      const yearStats = recapAnalyze(log, {
        start: recapYearRange(bucket.year).start,
        end: recapYearRange(bucket.year).end,
        now
      });
      const months = yearStats.months.map((month) => ({
        index: month.index,
        label: month.label,
        short: month.label.slice(0, 3),
        plays: month.plays,
        listenedMs: month.ms,
        daysActive: month.days,
        ready: recapMonthReady(bucket.year, month.index, now) && month.plays > 0,
        hasData: month.plays > 0,
        topTrack: recapDeckTrack(month.topTrack),
        topArtist: month.topArtist?.name || ""
      }));
      return {
        year: bucket.year,
        plays: yearStats.plays,
        listenedMs: yearStats.listenedMs,
        tracks: yearStats.tracksPlayed,
        artists: yearStats.artistsPlayed,
        ready: recapYearReady(bucket.year, now) && yearStats.chartPlays > 0,
        hasData: yearStats.chartPlays > 0,
        topTrack: recapDeckTrack(yearStats.topTracks[0] || null),
        topArtist: yearStats.topArtists[0]?.name || "",
        months,
        stats: yearStats
      };
    });
};

const recapDeckFor = (log, options = {}) => {
  const now = Number(options.now) || Date.now();
  const kind = options.kind === "month" ? "month" : options.kind === "week" ? "week" : "year";
  const year = Number(options.year) || new Date(now).getFullYear();
  if (kind === "week") {
    const range = recapWeekRange(Number(options.weekStart ?? options.week) || now);
    const stats = recapAnalyze(log, { start: range.start, end: range.end, now, kind: "week" });
    const previousRange = recapWeekPreviousRange(range.start);
    const previous = recapAnalyze(log, { start: previousRange.start, end: previousRange.end, now, kind: "week" });
    const weeks = stats.plays > 0 ? recapWeekHistory(log, range.start, { now }) : [];
    return recapBuildWeekDeck(stats, { previous, weeks });
  }
  if (kind === "month") {
    const month = Math.max(0, Math.min(11, Number(options.month) || 0));
    const range = recapMonthRange(year, month);
    const stats = recapAnalyze(log, { start: range.start, end: range.end, now });
    const previousRange = month === 0 ? recapMonthRange(year - 1, 11) : recapMonthRange(year, month - 1);
    const previous = recapAnalyze(log, { start: previousRange.start, end: previousRange.end, now });
    const months = stats.plays > 0 ? recapMonthHistory(log, year, month, { now }) : [];
    return recapBuildMonthDeck(stats, { previous, months });
  }
  const range = recapYearRange(year);
  const stats = recapAnalyze(log, { start: range.start, end: range.end, now });
  const previousRange = recapYearRange(year - 1);
  const previous = recapAnalyze(log, { start: previousRange.start, end: previousRange.end, now });
  return recapBuildYearDeck(stats, { previous, years: recapPreviousYears(log, year, now) });
};

const recapDeckForStats = (stats, options = {}) =>
  stats.kind === "week"
    ? recapBuildWeekDeck(stats, { previous: options.previous || null, weeks: options.weeks || [] })
    : stats.kind === "month"
      ? recapBuildMonthDeck(stats, { previous: options.previous || null, months: options.months || [] })
      : recapBuildYearDeck(stats, { previous: options.previous || null, years: options.years || [] });

const recapTotalListenedMs = (log) => (log?.events || []).reduce((sum, event) => sum + Math.max(0, Number(event?.[2]) || 0), 0);
