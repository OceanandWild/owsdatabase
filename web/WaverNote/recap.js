/* ============================================================
   WaverNote · recap (interfaz)
   Registro silencioso de lo que suena, hub de años y reproductor
   de diapositivas a pantalla completa.
   ============================================================ */

const RECAP_SEEN_KEY = "wavernote.recap.seen.v1.";
const RECAP_TEMPO_KEY = "wavernote.recap.tempo.v1.";
const RECAP_STORAGE_PREFIX = "wavernote.recap.v1.";
const RECAP_SLIDE_MS = 9200;

const recapRuntime = {
  userId: 0,
  log: null,
  seen: new Set(),
  session: null,
  sampleTimer: 0,
  tempoQueue: new Set(),
  tempoBusy: false,
  tempoTried: new Map(),
  deck: null,
  deckIndex: 0,
  deckDir: 0,
  deckSwipeAt: 0,
  deckTimer: 0,
  deckRevealTimers: [],
  deckPlaying: false,
  deckKind: "year",
  deckYear: 0,
  deckMonth: 0,
  deckWeekStart: 0,
  deckKeyHandler: null,
  deckPreviousFocus: null,
  initialized: false,
  viewTimer: 0
};

const recapUserStorage = (prefix, userId) => (userId ? prefix + userId : "");

const recapReadSeen = (userId) => {
  const key = recapUserStorage(RECAP_SEEN_KEY, userId);
  if (!key) return new Set();
  try {
    const raw = readJSON(key, []);
    return new Set((Array.isArray(raw) ? raw : []).map(String));
  } catch (err) {
    return new Set();
  }
};

const recapWriteSeen = () => {
  const key = recapUserStorage(RECAP_SEEN_KEY, recapRuntime.userId);
  if (!key) return;
  writeJSON(key, Array.from(recapRuntime.seen).slice(-240));
};

const recapMarkSeen = (key) => {
  if (!key) return;
  recapRuntime.seen.add(String(key));
  recapWriteSeen();
};

const recapLoadTempoCache = (userId) => {
  const key = recapUserStorage(RECAP_TEMPO_KEY, userId);
  recapRuntime.tempoTried = new Map();
  if (!key) return;
  try {
    const raw = readJSON(key, {});
    if (!raw || typeof raw !== "object") return;
    Object.entries(raw).forEach(([id, value]) => {
      const numeric = Number(id);
      const bpm = Number(value);
      if (Number.isInteger(numeric) && bpm >= 40 && bpm <= 220) recapRuntime.tempoTried.set(numeric, Math.round(bpm));
      else if (Number.isInteger(numeric) && bpm === 0) recapRuntime.tempoTried.set(numeric, 0);
    });
  } catch (err) {
    /* caché ilegible: se vuelve a intentar */
  }
};

const recapSaveTempoCache = () => {
  const key = recapUserStorage(RECAP_TEMPO_KEY, recapRuntime.userId);
  if (!key) return;
  const payload = {};
  recapRuntime.tempoTried.forEach((bpm, id) => {
    payload[id] = bpm;
  });
  writeJSON(key, payload);
};

const recapPersist = () => {
  const key = recapUserStorage(RECAP_STORAGE_PREFIX, recapRuntime.userId);
  if (!key || !recapRuntime.log) return;
  recapRuntime.log.updatedAt = Date.now();
  writeJSON(key, recapRuntime.log);
};

const recapLog = () => recapRuntime.log || recapEmptyLog();

// Suma al recap el historial que la cuenta ya tenía antes de este registro.
// Es idempotente: cada escucha se importa una sola vez.
const recapImportHistory = () => {
  if (!recapRuntime.userId || !recapRuntime.log) return 0;
  if (!state.tracks?.length || !state.plays) return 0;
  const added = recapImportPlays(recapRuntime.log, state.plays, state.tracks);
  if (!added) return 0;
  recapTrimLog(recapRuntime.log);
  recapPersist();
  return added;
};

const recapAttachUser = (user) => {
  const userId = Number(user?.id) || 0;
  if (userId === recapRuntime.userId) return;

  if (recapRuntime.session) recapFinish("switch");
  recapPersist();

  recapRuntime.userId = userId;
  recapRuntime.log = null;
  recapRuntime.session = null;
  recapRuntime.tempoQueue.clear();
  recapRuntime.seen = new Set();
  if (!userId) return;

  const key = recapUserStorage(RECAP_STORAGE_PREFIX, userId);
  const raw = key ? readJSON(key, null) : null;
  recapRuntime.log = recapNormalizeLog(raw);
  recapRuntime.seen = recapReadSeen(userId);
  recapLoadTempoCache(userId);
  recapImportHistory();
};

const recapDetachUser = () => {
  if (recapRuntime.session) recapFinish("logout");
  recapPersist();
  recapRuntime.userId = 0;
  recapRuntime.log = null;
  recapRuntime.tempoQueue.clear();
  recapRuntime.seen = new Set();
};

const recapPlaylistName = (id) => {
  const found = (state.playlists || []).find((playlist) => Number(playlist.id) === Number(id));
  return found?.name || "";
};

const recapRouteContext = () => {
  const route = state.route || { view: "home" };
  if (route.view === "playlist") {
    return { ctx: "pl:" + Number(route.id), playlistName: recapPlaylistName(route.id) };
  }
  if (route.view === "album") return { ctx: "al:" + Number(route.id), playlistName: "" };
  if (route.view === "trends") return { ctx: "trend", playlistName: "" };
  if (route.view === "recommendations") return { ctx: "rec", playlistName: "" };
  if (route.view === "search") return { ctx: "search", playlistName: "" };
  if (route.view === "catalog") return { ctx: "cat", playlistName: "" };
  if (route.view === "home") return { ctx: "home", playlistName: "" };
  if (route.view === "library" && (state.libraryTab === "liked" || route.tab === "liked")) {
    return { ctx: "liked", playlistName: "" };
  }
  return { ctx: "lib", playlistName: "" };
};

const recapFlagsFor = (track) => {
  let flags = 0;
  if (state.shuffle) flags |= RECAP_FLAGS.shuffle;
  if (state.repeat && state.repeat !== "off") flags |= RECAP_FLAGS.repeat;
  if (state.liked?.has?.(Number(track.id))) flags |= RECAP_FLAGS.liked;
  if (track.offline || track.offlineReady) flags |= RECAP_FLAGS.offline;
  return flags;
};

const recapTrackDuration = (track) => {
  const duration = Number(track?.duration) || 0;
  return duration > 0 && duration < 36000 ? duration : 0;
};

const recapSampleSession = () => {
  const session = recapRuntime.session;
  if (!session) return;
  const time = typeof engine?.getTime === "function" ? Number(engine.getTime()) : Number(state.currentTime);
  if (!Number.isFinite(time) || time < 0) return;
  if (session.lastTime === null) {
    session.lastTime = time;
    return;
  }
  const delta = time - session.lastTime;
  if (delta > 0 && delta < 90) session.listenedMs += delta * 1000;
  session.lastTime = time;
};

const recapBegin = (track) => {
  recapImportHistory();
  if (!recapRuntime.log || !recapTracked(Date.now(), recapRuntime.log) || !track) return;
  if (recapRuntime.session) recapFinish("switch");

  const context = recapRouteContext();
  recapRuntime.session = {
    track: {
      id: Number(track.id),
      title: track.title,
      artist: track.artist,
      album: track.album,
      albumArtist: track.albumArtist,
      genre: track.genre,
      duration: recapTrackDuration(track),
      bpm: Number(track.bpm) || 0,
      addedAt: track.createdAt ? new Date(track.createdAt).getTime() : 0
    },
    at: Date.now(),
    listenedMs: 0,
    lastTime: null,
    ctx: context.ctx,
    playlistName: context.playlistName,
    flags: recapFlagsFor(track)
  };

  window.clearInterval(recapRuntime.sampleTimer);
  recapRuntime.sampleTimer = window.setInterval(recapSampleSession, 1800);
};

const recapAbandon = () => {
  if (!recapRuntime.session) return;
  window.clearInterval(recapRuntime.sampleTimer);
  recapRuntime.sampleTimer = 0;
  recapRuntime.session = null;
};

const recapFinish = (reason = "stop") => {
  const session = recapRuntime.session;
  if (!session) return;
  recapSampleSession();
  window.clearInterval(recapRuntime.sampleTimer);
  recapRuntime.sampleTimer = 0;
  recapRuntime.session = null;

  const durationMs = Math.max(0, Math.round(session.track.duration * 1000));
  let listenedMs = Math.max(0, session.listenedMs);
  if (reason === "end") listenedMs = Math.max(listenedMs, durationMs);
  if (durationMs > 0) listenedMs = Math.min(listenedMs, Math.max(durationMs, 1000));
  if (listenedMs < 1500 && reason !== "end") return;
  if (listenedMs < 1000) return;

  let flags = session.flags;
  const ratio = durationMs > 0 ? listenedMs / durationMs : 1;
  if (reason === "end" || ratio >= 0.92) flags |= RECAP_FLAGS.completed;
  if (reason !== "end" && ratio < 0.45) flags |= RECAP_FLAGS.skipped;

  recapAppendEvent(recapRuntime.log, {
    track: session.track,
    at: session.at,
    listenedMs,
    durationMs: durationMs || Math.round(session.track.duration * 1000),
    ctx: session.ctx,
    playlistName: session.playlistName,
    flags
  });

  if (recapRuntime.log.events.length > RECAP_MAX_EVENTS) recapTrimLog(recapRuntime.log);
  recapPersist();
  recapQueueTempo(session.track.id);
};

/* ------------------------------------------------------------
   Tempo: se analiza una vez por canción y queda guardado
   ------------------------------------------------------------ */

const recapQueueTempo = (trackId) => {
  const id = Number(trackId);
  if (!recapRuntime.log || !Number.isInteger(id) || id <= 0) return;
  if (recapRuntime.tempoTried.has(id)) return;
  if (Number(recapRuntime.log.tracks[String(id)]?.b) >= 40) return;
  if (recapRuntime.tempoQueue.size >= 30) return;
  recapRuntime.tempoQueue.add(id);
  const schedule = window.requestIdleCallback || ((callback) => window.setTimeout(callback, 1200));
  schedule(() => recapPumpTempo(), { timeout: 4000 });
};

const recapPumpTempo = () => {
  if (recapRuntime.tempoBusy || !recapRuntime.tempoQueue.size || !recapRuntime.log) return;
  const id = recapRuntime.tempoQueue.values().next().value;
  recapRuntime.tempoQueue.delete(id);
  if (recapRuntime.tempoTried.has(id)) return recapPumpTempo();
  const track = state.trackById?.get?.(id);
  const meta = recapRuntime.log.tracks[String(id)];
  if (!track || !meta || Number(meta.b) >= 40) return recapPumpTempo();
  if (!(recapTrackDuration(track) >= 45)) return recapPumpTempo();

  recapRuntime.tempoBusy = true;
  recapTempoOf(track)
    .then((bpm) => {
      if (bpm >= 40 && bpm <= 220) {
        recapSetTempo(recapRuntime.log, id, bpm);
        recapRuntime.tempoTried.set(id, Math.round(bpm));
        recapPersist();
      } else {
        recapRuntime.tempoTried.set(id, 0);
      }
      recapSaveTempoCache();
    })
    .catch(() => {
      recapRuntime.tempoTried.set(id, 0);
      recapSaveTempoCache();
    })
    .finally(() => {
      recapRuntime.tempoBusy = false;
      recapPumpTempo();
    });
};

const recapTempoOf = async (track) => {
  if (typeof engine?.resolveSource !== "function") return 0;
  const src = await engine.resolveSource(track);
  if (!src) return 0;
  if (!navigator.onLine && /^https?:/i.test(src)) return 0;

  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 20000);
  let buffer = null;
  try {
    const response = await fetch(src, { signal: controller.signal });
    if (!response.ok) return 0;
    buffer = await response.arrayBuffer();
  } finally {
    window.clearTimeout(timeout);
  }
  if (!buffer || buffer.byteLength < 20000) return 0;

  const Ctx = window.AudioContext || window.webkitAudioContext;
  if (!Ctx) return 0;
  const audio = new Ctx();
  try {
    const decoded = await audio.decodeAudioData(buffer);
    return recapDetectBpm(decoded);
  } finally {
    audio.close?.().catch?.(() => {});
  }
};

const recapDetectBpm = (audioBuffer) => {
  const channel = audioBuffer.getChannelData(0);
  const sampleRate = audioBuffer.sampleRate;
  const seconds = Math.min(60, audioBuffer.duration);
  if (seconds < 12) return 0;
  const offset = Math.max(0, Math.floor((audioBuffer.duration - seconds) / 2) * sampleRate);
  const samples = Math.floor(seconds * sampleRate);
  const frame = 1024;
  const hop = 512;
  const fps = sampleRate / hop;
  const energy = [];

  for (let start = offset; start + frame < offset + samples; start += hop) {
    let sum = 0;
    for (let index = 0; index < frame; index += 1) {
      const value = channel[start + index] || 0;
      sum += value * value;
    }
    energy.push(Math.sqrt(sum / frame));
  }
  if (energy.length < fps * 10) return 0;

  // Flujo de energía: los golpes suman y los silencios restan. Ayuda a que
  // la autocorrelación encuentre el pulso y no el volumen general.
  const flux = energy.map((value, index) => Math.max(0, value - (energy[index - 1] || value)));
  const mean = flux.reduce((sum, value) => sum + value, 0) / flux.length;
  const centered = flux.map((value) => value - mean);

  const minBpm = 55;
  const maxBpm = 200;
  const minLag = Math.max(2, Math.floor((60 / maxBpm) * fps));
  const maxLag = Math.min(centered.length - 2, Math.ceil((60 / minBpm) * fps));
  if (maxLag <= minLag) return 0;

  let bestLag = 0;
  let bestScore = 0;
  for (let lag = minLag; lag <= maxLag; lag += 1) {
    let score = 0;
    for (let index = 0; index < centered.length - lag; index += 1) {
      score += centered[index] * centered[index + lag];
    }
    score /= centered.length - lag;
    if (score > bestScore) {
      bestScore = score;
      bestLag = lag;
    }
  }
  if (!bestLag || bestScore <= 0) return 0;

  let bpm = (60 * fps) / bestLag;
  while (bpm < 70 && bpm * 2 <= maxBpm) bpm *= 2;
  while (bpm > 180 && bpm / 2 >= minBpm) bpm /= 2;
  return Math.round(bpm);
};

/* ------------------------------------------------------------
   Formato
   ------------------------------------------------------------ */

const recapFmt = (value, decimals = 0) => {
  const number = Number(value);
  if (!Number.isFinite(number)) return "0";
  return new Intl.NumberFormat("es", {
    maximumFractionDigits: decimals,
    minimumFractionDigits: decimals
  }).format(number);
};

const recapHoursText = (ms) => {
  const minutes = Math.round(Math.max(0, Number(ms) || 0) / 60000);
  if (minutes < 60) return minutes + " min";
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest ? hours + " h " + rest + " min" : hours + " h";
};

const recapBigHours = (ms) => {
  const hours = Math.max(0, Number(ms) || 0) / 3600000;
  return hours >= 1000 ? Math.round(hours) : Math.round(hours * 10) / 10;
};

// En el hub la tarjeta anual es angosta: los minutos sueltos no entran.
const recapHoursStat = (ms) => {
  const minutes = Math.round(Math.max(0, Number(ms) || 0) / 60000);
  if (minutes < 60) return minutes + " min";
  return recapFmt(recapBigHours(ms), 1) + " h";
};

const recapPct = (value) => Math.max(0, Math.min(100, Math.round(Number(value) || 0)));

const recapCover = (item, className = "") => {
  const track = item?.id ? state.trackById?.get?.(Number(item.id)) : null;
  const source = track || { title: item?.title || item?.name || "WaverNote" };
  return coverHTML(source, className);
};

const recapStack = (covers, className = "") => {
  const items = (covers || []).filter(Boolean).slice(0, 4);
  if (!items.length) {
    return `<div class="recap-stack ${className}"><span class="recap-stack__card" style="--i:0">${recapCover({ title: "WaverNote" })}</span></div>`;
  }
  return `<div class="recap-stack ${className}">${items
    .map((item, index) => `<span class="recap-stack__card" style="--i:${index}">${recapCover(item)}</span>`)
    .join("")}</div>`;
};

const recapCoverMini = (item, className = "") =>
  `<span class="recap-mini-cover ${className}">${recapCover(item)}</span>`;

const recapStat = (value, label, options = {}) => `
  <div class="recap-stat">
    <strong${options.count ? ` data-count="${options.count}"${options.decimals ? ` data-decimals="${options.decimals}"` : ""}` : ""}>${value}</strong>
    <span>${escapeHTML(label)}</span>
  </div>`;

const recapBar = (label, share, meta = "", options = {}) => `
  <div class="recap-bar" style="--d:${options.delay || 0}ms">
    <div class="recap-bar__head"><span>${escapeHTML(label)}</span><small>${escapeHTML(meta || share + "%")}</small></div>
    <div class="recap-bar__track"><span class="recap-bar__fill" style="--v:${recapPct(options.width ?? share)}"></span></div>
  </div>`;

const recapHourMarks = () =>
  [0, 6, 12, 18].map((hour) => `<span class="recap-hours__mark" style="--h:${hour}">${String(hour).padStart(2, "0")}</span>`).join("");

/* ------------------------------------------------------------
   Hub
   ------------------------------------------------------------ */

const recapCurrentYearBlock = (overview, now) => {
  const year = new Date(now).getFullYear();
  if (year < recapStartYear(recapLog())) return null;
  if (overview.some((entry) => entry.year === year)) return null;
  const stats = recapAnalyze(recapLog(), {
    start: recapYearRange(year).start,
    end: recapYearRange(year).end,
    now
  });
  return {
    year,
    plays: 0,
    listenedMs: 0,
    tracks: 0,
    artists: 0,
    ready: false,
    hasData: false,
    topTrack: null,
    topArtist: "",
    months: stats.months.map((month) => ({
      index: month.index,
      label: month.label,
      short: month.label.slice(0, 3),
      plays: 0,
      listenedMs: 0,
      daysActive: 0,
      ready: false,
      hasData: false,
      topTrack: null,
      topArtist: ""
    })),
    stats
  };
};

const recapWeekCard = (entry, now, isLatestReady = false) => {
  const ready = Boolean(entry.ready);
  const seen = recapRuntime.seen.has("week-" + entry.key);
  const track = entry.topTrack;
  const stateLabel = ready
    ? entry.plays
      ? plural(entry.plays, "reproducción", "reproducciones")
      : "Sin reproducciones"
    : entry.isCurrent
      ? "Se abre el domingo"
      : "En preparación";
  const dayNumber = String(new Date(entry.start).getDate()).padStart(2, "0");
  const artist = track?.artist || entry.topArtist || "";
  const meta = ready && entry.plays
    ? `<span class="recap-week__stat"><strong>${recapFmt(entry.plays)}</strong><small>${entry.plays === 1 ? "play" : "plays"}</small></span>
       <span class="recap-week__stat"><strong>${recapHoursText(entry.listenedMs)}</strong><small>música</small></span>
       <span class="recap-week__stat"><strong>${recapFmt(entry.daysActive)}</strong><small>${entry.daysActive === 1 ? "día" : "días"}</small></span>`
    : `<span class="recap-week__state">${escapeHTML(stateLabel)}</span>`;
  const content = `<span class="recap-month__top">
      <span class="recap-month__name">${escapeHTML(entry.short)}</span>
      ${ready && !seen && isLatestReady ? `<span class="recap-month__new">Nuevo</span>` : ""}
      ${entry.isCurrent && !ready ? `<span class="recap-week__live">En curso</span>` : ""}
      ${ready ? "" : icon("lock")}
    </span>
    <span class="recap-week__hero">
      <span class="recap-week__art">${track ? recapCoverMini(track) : `<span class="recap-month__empty">${dayNumber}</span>`}</span>
      <span class="recap-week__copy">
        <strong class="recap-week__track">${escapeHTML(track?.title || (entry.isCurrent ? "En curso" : "Sin datos"))}</strong>
        ${artist ? `<small class="recap-week__artist">${escapeHTML(artist)}</small>` : ""}
      </span>
    </span>
    <span class="recap-week__meta">${meta}</span>`;
  return `<button class="recap-month recap-week ${ready ? "is-ready" : "is-locked"} ${entry.isCurrent ? "is-current" : ""}" type="button"
    data-recap-open="week" data-week-start="${entry.start}"
    ${ready ? "" : "disabled"} aria-label="${escapeHTML("Semana del " + entry.label + (ready ? "" : " · " + stateLabel))}">${content}</button>`;
};

const recapWeeksSection = (weeks, now) => {
  if (!weeks.length) return "";
  const latestReadyStart = weeks.find((week) => week.ready)?.start ?? null;
  return `<section class="recap-weeks-section" aria-label="Recaps semanales">
    <div class="section__head">
      <div>
        <h2>Semana a semana</h2>
        <p class="section__sub">Quince capítulos por semana, listos cada domingo.</p>
      </div>
      <span class="count-label">${plural(weeks.length, "semana", "semanas")}</span>
    </div>
    <div class="recap-months recap-weeks">${weeks.map((week) => recapWeekCard(week, now, week.start === latestReadyStart)).join("")}</div>
  </section>`;
};

const recapMonthCard = (yearEntry, month, now) => {
  const year = yearEntry.year;
  const current = new Date(now);
  const isCurrent = current.getFullYear() === year && current.getMonth() === month.index;
  const isFuture = year > current.getFullYear() || (year === current.getFullYear() && month.index > current.getMonth());
  const seen = recapRuntime.seen.has(year + "-" + month.index);
  const latestReady = yearEntry.months.reduce((best, item) => (item.ready ? Math.max(best, item.index) : best), -1);
  const ready = Boolean(month.ready);
  const track = month.topTrack;
  const stateLabel = ready
    ? (month.plays ? plural(month.plays, "reproducción", "reproducciones") : "Sin reproducciones")
    : isCurrent
      ? "En curso"
      : isFuture
        ? "Próximamente"
        : month.hasData
          ? "En preparación"
          : "Sin reproducciones";
  const content = `
    <span class="recap-month__top">
      <span class="recap-month__name">${escapeHTML(month.label)}</span>
      ${ready && !seen && month.index === latestReady ? `<span class="recap-month__new">Nuevo</span>` : ""}
      ${ready ? "" : icon("lock")}
    </span>
    <span class="recap-month__art">${track ? recapCoverMini(track) : `<span class="recap-month__empty">${String(month.index + 1).padStart(2, "0")}</span>`}</span>
    <strong class="recap-month__track">${escapeHTML(track?.title || (isFuture ? "Todavía no" : month.hasData ? "Preparando" : "Sin datos"))}</strong>
    <small>${escapeHTML(stateLabel)}</small>`;
  return `<button class="recap-month ${ready ? "is-ready" : "is-locked"} ${isCurrent ? "is-current" : ""}" type="button"
    data-recap-open="month" data-year="${year}" data-month="${month.index}"
    ${ready ? "" : "disabled"} aria-label="${escapeHTML(month.label + " de " + year + (ready ? "" : " · " + stateLabel))}">${content}</button>`;
};

const recapYearCard = (entry, now) => {
  const year = entry.year;
  const stats = entry.stats;
  const topArtist = entry.topArtist;
  const current = new Date(now);
  const annualOpen = entry.ready && entry.hasData;
  const annualLabel = annualOpen
    ? icon("play", "icon--fill") + " Abrir el año"
    : year < current.getFullYear()
      ? icon("lock") + " Sin capítulos"
      : icon("clock") + " Se abre el 31 de diciembre";
  const openMonths = entry.months.filter((month) => month.ready).length;
  const line = topArtist ? "El año de " + escapeHTML(topArtist) : "Tu " + year + " todavía no tiene canciones.";
  return `
  <article class="recap-year" id="recap-year-${year}">
    <div class="recap-year__hero">
      <div class="recap-year__art">
        <span class="recap-year__ghost" aria-hidden="true">${year}</span>
        ${recapStack((entry.stats?.topTracks || (entry.topTrack ? [entry.topTrack] : [])).slice(0, 4), "recap-stack--year")}
        <span class="recap-year__badge">${annualOpen ? "Completo" : openMonths + " de 12 recaps"}</span>
      </div>
      <div class="recap-year__copy">
        <p class="eyebrow">Recap anual</p>
        <h2>${year}<span class="dot-accent">.</span></h2>
        <p class="recap-year__line">${line}</p>
        <div class="recap-year__stats">
          ${recapStat(recapFmt(entry.plays), "reproducciones")}
          ${recapStat(recapHoursStat(entry.listenedMs), "de música")}
          ${recapStat(recapFmt(entry.artists), "artistas")}
          ${recapStat(recapFmt(entry.months.filter((month) => month.hasData).length) + " / 12", "meses con música")}
        </div>
        <div class="recap-year__actions">
          <button class="btn btn--primary" type="button" data-recap-open="year" data-year="${year}" ${annualOpen ? "" : "disabled"}>${annualLabel}</button>
          ${stats?.peakMonthIndex >= 0 && entry.ready ? `<span class="recap-year__hint">El mes más fuerte: ${escapeHTML(recapMonthLabel(stats.peakMonthIndex))}</span>` : ""}
        </div>
      </div>
    </div>
    <div class="recap-months" aria-label="Resúmenes mensuales de ${year}">
      ${entry.months.map((month) => recapMonthCard(entry, month, now)).join("")}
    </div>
  </article>`;
};

const recapWaitingHero = (now) => {
  const start = recapStartTime();
  const days = Math.max(0, Math.ceil((start - now) / 86400000));
  return `
  <section class="recap-wait">
    <div class="recap-wait__art" aria-hidden="true">
      <span class="recap-wait__ring recap-wait__ring--a"></span>
      <span class="recap-wait__ring recap-wait__ring--b"></span>
      <span class="recap-wait__year">${RECAP_START_YEAR}</span>
      <span class="recap-wait__dot recap-wait__dot--a"></span>
      <span class="recap-wait__dot recap-wait__dot--b"></span>
    </div>
    <div class="recap-wait__copy">
      <p class="eyebrow">Recap · desde ${RECAP_START_YEAR}</p>
      <h1>Tu año empieza a contarse en enero<span class="dot-accent">.</span></h1>
      <p class="recap-wait__lead">Cada canción, cada horario y cada playlist quedan registrados desde el 1 de enero. El primer recap se abre el 31 de diciembre de ${RECAP_START_YEAR}.</p>
      <div class="recap-countdown"><strong>${recapFmt(days)}</strong><span>${days === 1 ? "día" : "días"}</span></div>
      <div class="recap-wait__chips">
        <span>${icon("music")} Canciones y artistas</span>
        <span>${icon("clock")} Horarios y días</span>
        <span>${icon("wave")} Ritmo y BPM</span>
        <span>${icon("list")} Playlists</span>
      </div>
    </div>
  </section>`;
};

const recapView = () => {
  recapImportHistory();
  const now = Date.now();
  const log = recapLog();
  const overview = recapYearOverview(log, now);
  const tracking = recapTracked(now, log);

  if (!tracking) {
    return `
    <section class="page-head recap-head">
      <div>
        <p class="eyebrow">Recap</p>
        <h1>Tu año, en capítulos<span class="dot-accent">.</span></h1>
        <p class="page-head__sub">Los años, los meses y las semanas, en capítulos armados con lo que escuchás. Cada semana se abre el domingo.</p>
      </div>
      <span class="recap-head__pill">${icon("clock")} Arranca en ${RECAP_START_YEAR}</span>
    </section>
    ${recapWaitingHero(now)}
    <p class="recap-foot">${icon("lock")} El registro se guarda en este dispositivo y queda ligado a tu cuenta.</p>`;
  }

  if (!state.tracks.length) {
    return `
    <section class="page-head recap-head">
      <div>
        <p class="eyebrow">Recap</p>
        <h1>Tu año, en capítulos<span class="dot-accent">.</span></h1>
        <p class="page-head__sub">Los años, los meses y las semanas, en capítulos armados con lo que escuchás. Cada semana se abre el domingo.</p>
      </div>
    </section>
    ${emptyState("El recap empieza con una canción", "Subí música y escuchala: desde el 1 de enero cada reproducción suma capítulos para tu año y tus meses.", `<div class="empty__actions">${uploadAction()}</div>`, "disc")}`;
  }

  const weeks = recapWeekOverview(log, now);
  const current = recapCurrentYearBlock(overview, now);
  if (current) overview.unshift(current);
  const hasAnyData = overview.some((entry) => entry.hasData);
  const title = hasAnyData ? "Tu año, en capítulos" : "El primer capítulo se está escribiendo";
  const sub = hasAnyData ? "Los años, los meses y las semanas, en capítulos armados con lo que escuchás. Cada semana se abre el domingo." : "Tu música ya forma parte del recap. Los capítulos se abren a medida que pasan los meses.";

  return `
  <section class="page-head recap-head">
    <div>
      <p class="eyebrow">Recap</p>
      <h1>${title}<span class="dot-accent">.</span></h1>
      <p class="page-head__sub">${sub}</p>
    </div>
    <span class="recap-head__pill ${hasAnyData ? "is-live" : ""}">${icon("wave")} ${hasAnyData ? "Recopilando" : "En curso"}</span>
  </section>
  ${recapWeeksSection(weeks, now)}
  <div class="recap-years">${overview.map((entry) => recapYearCard(entry, now)).join("")}</div>
  <p class="recap-foot">${icon("disc")} Cada capítulo se arma con tus reproducciones. Se guarda en este dispositivo.</p>`;
};

/* ------------------------------------------------------------
   Piezas compartidas de las diapositivas
   ------------------------------------------------------------ */

const recapKicker = (chapter) => `
  <p class="recap-chapter__kicker"><span>${String(chapter.no).padStart(2, "0")}</span>${escapeHTML(chapter.eyebrow)}</p>`;

const recapHead = (chapter, aside = "") => `
  <header class="recap-chapter__head">
    <div>${recapKicker(chapter)}<h2>${escapeHTML(chapter.title)}</h2></div>
    ${aside ? `<div class="recap-chapter__aside">${aside}</div>` : ""}
  </header>`;

const recapDelta = (current, previous, suffix = "", empty = "Primer año con datos") => {
  if (!previous) return `<span class="recap-chip">${escapeHTML(empty)}</span>`;
  const delta = Math.round(((current - previous) / Math.max(1, previous)) * 100);
  if (!delta) return `<span class="recap-chip">Igual que antes</span>`;
  return `<span class="recap-chip ${delta > 0 ? "is-up" : "is-down"}">${delta > 0 ? "↑" : "↓"} ${recapFmt(Math.abs(delta))}% ${escapeHTML(suffix)}</span>`;
};

const recapRing = (value, label, options = {}) => {
  const pct = recapPct(value);
  return `
  <div class="recap-ring-wrap ${options.className || ""}">
    <svg class="recap-ring" viewBox="0 0 120 120" aria-hidden="true">
      <circle class="recap-ring__track" cx="60" cy="60" r="52"></circle>
      <circle class="recap-ring__value" cx="60" cy="60" r="52" style="--p:${pct}"></circle>
    </svg>
    <div class="recap-ring__label">
      <strong data-count="${pct}">${recapFmt(pct)}</strong><span>%</span>
      <small>${escapeHTML(label)}</small>
    </div>
  </div>`;
};

const recapHoursChart = (hours) => {
  const max = Math.max(1, ...hours.map((hour) => hour.plays));
  return `
  <div class="recap-hours" role="img" aria-label="Reproducciones por hora del día">
    ${hours
      .map(
        (hour, index) => `<span class="recap-hours__bar ${hour.plays === max && max > 1 ? "is-peak" : ""}" style="--v:${recapPct((hour.plays / max) * 100)};--d:${index * 22}ms" title="${String(hour.hour).padStart(2, "0")}:00 · ${plural(hour.plays, "reproducción", "reproducciones")}"><i></i></span>`
      )
      .join("")}
  </div>
  <div class="recap-hours__axis">${recapHourMarks()}</div>`;
};

const recapWeekdaysChart = (weekdays) => {
  const max = Math.max(1, ...weekdays.map((day) => day.plays));
  return `
  <div class="recap-weekdays" role="img" aria-label="Reproducciones por día de la semana">
    ${weekdays
      .map(
        (day, index) => `<div class="recap-weekday ${day.plays === max && max > 1 ? "is-peak" : ""}" style="--d:${index * 55}ms"><span class="recap-weekday__bar" style="--v:${recapPct((day.plays / max) * 100)}"></span><strong>${escapeHTML(day.label)}</strong><small>${recapFmt(day.plays)}</small></div>`
      )
      .join("")}
  </div>`;
};

const recapHeatYear = (year, months) => `
  <div class="recap-heat" role="img" aria-label="Calendario de escucha de ${year}">
    ${months
      .map((month) => {
        const totalDays = new Date(year, month.index + 1, 0).getDate();
        const byDay = new Map((month.cells || []).map((cell) => [Number(cell.day), cell]));
        const cells = [];
        for (let day = 1; day <= totalDays; day += 1) {
          const cell = byDay.get(day);
          cells.push(`<span class="recap-heat__cell level-${cell?.level || 0}" title="${escapeHTML(day + " de " + month.label)}"></span>`);
        }
        return `<div class="recap-heat__month"><span>${escapeHTML((month.short || month.label || "").slice(0, 3))}</span><div class="recap-heat__cells">${cells.join("")}</div></div>`;
      })
      .join("")}
  </div>`;

const recapCalendar = (chapter) => {
  const data = chapter.data;
  const offset = data.calendar?.length ? (data.calendar[0].weekday + 6) % 7 : 0;
  const labels = ["L", "M", "M", "J", "V", "S", "D"];
  return `
  ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.daysActive)} días con música</span>`)}
  <div class="recap-calendar">
    <div class="recap-calendar__labels">${labels.map((label) => `<span>${label}</span>`).join("")}</div>
    <div class="recap-calendar__grid">
      ${Array.from({ length: offset }, (_, index) => `<span class="recap-calendar__blank" style="--i:${index}"></span>`).join("")}
      ${(data.calendar || [])
        .map(
          (day, index) => `<span class="recap-calendar__day level-${day.level}" style="--d:${index * 10}ms"><i>${day.day}</i></span>`
        )
        .join("")}
    </div>
  </div>
  <div class="recap-calendar__foot">
    <div><strong>${data.longestStreak ? recapFmt(data.longestStreak) : "—"}</strong><span>días seguidos</span></div>
    <div><strong>${data.peakDay ? escapeHTML(data.peakDay.label) : "—"}</strong><span>${data.peakDay ? plural(data.peakDay.plays, "reproducción", "reproducciones") : "Sin pico"}</span></div>
  </div>`;
};

const recapRankRows = (items, options = {}) => {
  const max = Math.max(1, ...items.map((item) => item.plays || 0));
  if (!items.length) return `<p class="recap-empty">Sin datos suficientes.</p>`;
  return `<div class="recap-ranks">${items
    .map(
      (item, index) => `<div class="recap-rank" style="--d:${index * 70}ms">
        <span class="recap-rank__no">${String(item.rank || index + 1).padStart(2, "0")}</span>
        ${options.covers ? recapCoverMini(item) : `<span class="recap-monogram">${escapeHTML(String(item.name || item.title || "?").slice(0, 1).toUpperCase())}</span>`}
        <div class="recap-rank__copy">
          <strong>${escapeHTML(item.title || item.name)}</strong>
          <small>${escapeHTML(item.artist || (item.trackCount ? plural(item.trackCount, "canción", "canciones") : "Tu biblioteca"))}</small>
        </div>
        <div class="recap-rank__num"><strong>${recapFmt(item.plays)}</strong><span>${item.plays === 1 ? "play" : "plays"}</span></div>
        <span class="recap-rank__bar" style="--v:${recapPct(((item.plays || 0) / max) * 100)}"></span>
      </div>`
    )
    .join("")}</div>`;
};

const recapCoverStrip = (covers, className = "") => `
  <div class="recap-cover-strip ${className}">${(covers || [])
    .filter(Boolean)
    .map((item, index) => `<span style="--i:${index}">${recapCover(item)}</span>`)
    .join("")}</div>`;

/* ------------------------------------------------------------
   Año: 21 capítulos
   ------------------------------------------------------------ */

const recapYearSlide = (chapter) => {
  const data = chapter.data;

  if (chapter.kind === "cover") {
    const digits = String(data.year).split("");
    return `<article class="recap-slide recap-slide--cover" data-kind="cover">
      <div class="recap-cover">
        <div class="recap-cover__copy">
          <p class="recap-cover__kicker"><span class="recap-brand">Recap</span> ${data.year}</p>
          <h2 class="recap-cover__year" aria-label="${data.year}">${digits.map((digit, index) => `<span style="--d:${index * 90}ms">${digit}</span>`).join("")}</h2>
          <p class="recap-cover__line">El año de <strong>${escapeHTML(data.topArtist || "tu música")}</strong></p>
          <div class="recap-cover__strip">
            <span><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong> reproducciones</span>
            <span><strong>${recapHoursText(data.listenedMs)}</strong> de música</span>
            <span><strong data-count="${data.artistsPlayed}">${recapFmt(data.artistsPlayed)}</strong> artistas</span>
          </div>
        </div>
        <div class="recap-cover__art">
          ${recapStack(data.covers, "recap-stack--hero")}
          <span class="recap-cover__orbit recap-cover__orbit--a"></span>
          <span class="recap-cover__orbit recap-cover__orbit--b"></span>
          <span class="recap-cover__tag">${icon("wave")} ${data.tracksPlayed} canciones</span>
        </div>
        <span class="recap-cover__hint">${chapter.total} capítulos ${icon("chevron-right")}</span>
      </div>
    </article>`;
  }

  if (chapter.kind === "time") {
    const hours = recapBigHours(data.listenedMs);
    return `<article class="recap-slide recap-slide--time" data-kind="time">
      ${recapHead(chapter, recapDelta(data.listenedMs, data.previous?.listenedMs, "vs. el año pasado"))}
      <div class="recap-time__figure"><strong data-count="${hours}" data-decimals="1">${recapFmt(hours, 1)}</strong><span>horas</span></div>
      <div class="recap-time__grid">
        <div class="recap-fact"><strong>${recapHoursText(data.avgDailyMs)}</strong><span>por día con música</span></div>
        <div class="recap-fact"><strong>${recapFmt(data.daysActive)}<small> / ${recapFmt(data.totalDays)}</small></strong><span>días escuchados</span></div>
        <div class="recap-fact"><strong>${recapHoursText(data.longestSessionMs)}</strong><span>la sesión más larga</span></div>
        <div class="recap-fact"><strong>${data.peakMonth ? escapeHTML(data.peakMonth.label) : "—"}</strong><span>el mes más fuerte</span></div>
      </div>
      <div class="recap-time__bar">
        <span style="--v:${recapPct((data.daysActive / Math.max(1, data.totalDays)) * 100)}"></span>
      </div>
    </article>`;
  }

  if (chapter.kind === "top-track") {
    const track = data.track || { title: "Sin canciones", artist: "" };
    return `<article class="recap-slide recap-slide--track" data-kind="top-track">
      ${recapKicker(chapter)}
      <div class="recap-track-hero">
        <div class="recap-track-hero__cover">
          ${recapCover(track, "recap-track-hero__img")}
          <span class="recap-track-hero__badge">01</span>
        </div>
        <div class="recap-track-hero__copy">
          <p class="recap-track-hero__artist">${escapeHTML(track.artist || "Sin artista")}</p>
          <h2>${escapeHTML(track.title)}</h2>
          <div class="recap-track-hero__stats">
            <span><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong> reproducciones</span>
            <span><strong>${recapHoursText(data.ms)}</strong> escuchados</span>
            ${data.monthsTop ? `<span><strong>${recapFmt(data.monthsTop)}</strong> ${data.monthsTop === 1 ? "mes" : "meses"} en el puesto 1</span>` : ""}
          </div>
          ${recapRing(data.share, "del año", { className: "recap-ring--corner" })}
        </div>
      </div>
    </article>`;
  }

  if (chapter.kind === "top-tracks") {
    return `<article class="recap-slide recap-slide--list" data-kind="top-tracks">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.total)} plays con datos</span>`)}
      ${recapRankRows(data.items, { covers: true })}
    </article>`;
  }

  if (chapter.kind === "top-artist") {
    return `<article class="recap-slide recap-slide--artist" data-kind="top-artist">
      ${recapKicker(chapter)}
      <div class="recap-artist-hero">
        <p class="recap-artist-hero__label">El nombre que más volvió</p>
        <h2>${escapeHTML(data.name)}</h2>
        <div class="recap-cover-strip recap-cover-strip--artists">${(data.covers || []).slice(0, 5).map((item) => `<span>${recapCover(item)}</span>`).join("")}</div>
        <div class="recap-artist-hero__stats">
          <div><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong><span>reproducciones</span></div>
          <div><strong data-count="${data.share}">${recapFmt(data.share)}</strong><span>% de tu año</span></div>
          <div><strong data-count="${data.trackCount}">${recapFmt(data.trackCount)}</strong><span>canciones</span></div>
          <div><strong data-count="${data.monthsActive}">${recapFmt(data.monthsActive)}</strong><span>${data.monthsActive === 1 ? "mes" : "meses"} como n.º 1</span></div>
        </div>
      </div>
    </article>`;
  }

  if (chapter.kind === "top-artists") {
    return `<article class="recap-slide recap-slide--list" data-kind="top-artists">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.total)} artistas escuchados</span>`)}
      ${recapRankRows(data.items)}
    </article>`;
  }

  if (chapter.kind === "albums") {
    return `<article class="recap-slide recap-slide--albums" data-kind="albums">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.distinct)} discos</span>`)}
      <div class="recap-albums">${(data.items || [])
        .map(
          (album, index) => `<div class="recap-album" style="--d:${index * 80}ms">
            <div class="recap-album__art">${album.topTrack ? recapCover(album.topTrack) : coverHTML({ title: album.name, name: album.name })}</div>
            <div class="recap-album__copy"><strong>${escapeHTML(album.name)}</strong><small>${escapeHTML(album.artist || "Varios artistas")}${album.topTrack?.title ? ` · ${escapeHTML(album.topTrack.title)}` : ""}</small></div>
            <span class="recap-album__plays">${recapFmt(album.plays)} plays</span>
          </div>`
        )
        .join("")}</div>
    </article>`;
  }

  if (chapter.kind === "genres") {
    return `<article class="recap-slide recap-slide--genres" data-kind="genres">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.distinct)} géneros</span>`)}
      <div class="recap-genres">
        <div class="recap-genres__dominant"><span>El que más pintó</span><strong>${escapeHTML(data.dominant || "Sin género")}</strong></div>
        <div class="recap-genres__bars">${(data.items || [])
          .map((genre, index) => recapBar(genre.name, genre.share, genre.share + "% · " + recapFmt(genre.plays) + " plays", { delay: index * 90, width: genre.share }))
          .join("")}</div>
      </div>
    </article>`;
  }

  if (chapter.kind === "months") {
    const best = data.bestMonth?.index;
    return `<article class="recap-slide recap-slide--months" data-kind="months">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.totalPlays)} plays</span>`)}
      <div class="recap-month-grid">
        ${(data.months || [])
          .map(
            (month, index) => `<div class="recap-month-cell ${month.hasData ? "" : "is-empty"} ${best === month.index ? "is-best" : ""}" style="--d:${index * 45}ms">
              <span class="recap-month-cell__label">${escapeHTML(month.short)}</span>
              ${best === month.index ? `<span class="recap-month-cell__crown">${icon("fire")}</span>` : ""}
              <div class="recap-month-cell__cover">${month.track ? recapCover(month.track) : `<span>${String(month.index + 1).padStart(2, "0")}</span>`}</div>
              <strong>${escapeHTML(month.track?.title || "—")}</strong>
              <span class="recap-month-cell__artist">${month.track ? escapeHTML(month.track.artist) : ""}</span>
              <small>${month.hasData ? plural(month.plays, "play", "plays") : "sin datos"}</small>
            </div>`
          )
          .join("")}
      </div>
    </article>`;
  }

  if (chapter.kind === "tempo") {
    const hasBpm = data.bpmTracks > 0 && data.avgBpm >= 40;
    const gauge = hasBpm ? Math.min(100, (data.avgBpm / 190) * 100) : 0;
    return `<article class="recap-slide recap-slide--tempo${hasBpm ? "" : " recap-slide--tempo-solo"}" data-kind="tempo">
      ${recapHead(chapter)}
      <div class="recap-tempo">
        <div class="recap-tempo__gauge" style="--p:${gauge}">
          <div class="recap-tempo__dial"><strong data-count="${hasBpm ? data.avgBpm : data.cadence}"${hasBpm ? "" : ` data-decimals="1"`}>${hasBpm ? recapFmt(data.avgBpm) : recapFmt(data.cadence, 1)}</strong><span>${hasBpm ? "BPM" : "canciones / hora"}</span></div>
          <span class="recap-tempo__tick recap-tempo__tick--a"></span>
          <span class="recap-tempo__tick recap-tempo__tick--b"></span>
        </div>
        ${hasBpm
          ? `<div class="recap-tempo__copy">${(data.bands || [])
              .map((band, index) => `<div class="recap-tempo__band" style="--d:${index * 90}ms"><div><strong>${escapeHTML(band.label)}</strong><small>${escapeHTML(band.hint || "")}</small></div><span class="recap-tempo__value">${recapFmt(band.share)}%</span><span class="recap-tempo__track"><i style="--v:${recapPct(band.share)}"></i></span></div>`)
              .join("")}</div>`
          : ""}
      </div>
      ${hasBpm
        ? `<div class="recap-tempo__poles">
        <div><span>La más rápida</span><strong>${escapeHTML(data.fastest?.title || "—")}</strong><small>${data.fastest ? recapFmt(data.fastest.bpm) + " BPM" : ""}</small></div>
        <div><span>La más lenta</span><strong>${escapeHTML(data.slowest?.title || "—")}</strong><small>${data.slowest ? recapFmt(data.slowest.bpm) + " BPM" : ""}</small></div>
      </div>`
        : ""}
    </article>`;
  }

  if (chapter.kind === "clock") {
    return `<article class="recap-slide recap-slide--clock" data-kind="clock">
      ${recapHead(chapter, `<span class="recap-chip">${escapeHTML(data.peakWeekday.full)} · ${plural(data.peakWeekday.plays, "reproducción", "reproducciones")}</span>`)}
      <div class="recap-clock">
        <div class="recap-clock__hero"><strong>${String(data.peakHour).padStart(2, "0")}<small>h</small></strong><span>tu hora más sonora</span><small>${plural(data.peakHourPlays, "reproducción", "reproducciones")}</small></div>
        <div class="recap-clock__chart">${recapHoursChart(data.hours)}</div>
      </div>
      <div class="recap-clock__bottom">
        <div class="recap-clock__week">${recapWeekdaysChart(data.weekdays)}</div>
        <div class="recap-blocks">${(data.blocks || []).map((block) => `<div><span>${escapeHTML(block.label)}</span><span class="recap-blocks__track"><i style="--v:${recapPct(block.share)}"></i></span><strong>${recapFmt(block.share)}%</strong></div>`).join("")}</div>
      </div>
    </article>`;
  }

  if (chapter.kind === "playlists") {
    return `<article class="recap-slide recap-slide--playlists" data-kind="playlists">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.fromPlaylists)}% arrancó en una playlist</span>`)}
      <div class="recap-playlists recap-playlists--wide">
        <div class="recap-playlists__list">${(data.items || [])
          .map(
            (item, index) => `<div class="recap-playlist" style="--d:${index * 70}ms">
              <span class="recap-playlist__no">${String(item.rank || index + 1).padStart(2, "0")}</span>
              <span class="recap-playlist__art">${coverHTML({ title: item.name, name: item.name })}</span>
              <div class="recap-playlist__copy"><strong>${escapeHTML(item.name)}</strong><small>${recapHoursText(item.ms)} · ${recapFmt(item.share)}% del año</small></div>
              <strong class="recap-playlist__plays">${recapFmt(item.plays)}</strong>
            </div>`
          )
          .join("")}</div>
      </div>
    </article>`;
  }

  if (chapter.kind === "streak") {
    const heatYear = Number(String(data.peakDay?.key || "").slice(0, 4)) || new Date(data.streakEnd || Date.now()).getFullYear();
  return `<article class="recap-slide recap-slide--streak" data-kind="streak">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.daysActive)} de ${recapFmt(data.totalDays)} días</span>`)}
      <div class="recap-streak">
        <div class="recap-streak__hero"><strong data-count="${data.longestStreak}">${recapFmt(data.longestStreak)}</strong><span>días seguidos</span><small>${data.streakStart && data.streakEnd ? "Tu racha más larga del año" : "Todavía sin racha"}</small></div>
        <div class="recap-streak__heat">${recapHeatYear(heatYear, data.months || [])}</div>
      </div>
      <div class="recap-streak__foot">
        <span>${icon("clock")} Día más activo: <strong>${escapeHTML(data.peakDayLabel || "—")}</strong></span>
        <span>${data.peakDay ? plural(data.peakDay.plays, "reproducción", "reproducciones") : ""}</span>
      </div>
    </article>`;
  }

  if (chapter.kind === "discovery") {
    return `<article class="recap-slide recap-slide--discovery" data-kind="discovery">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.share)}% de tus artistas</span>`)}
      <div class="recap-discovery">
        <div class="recap-discovery__main">
          <div class="recap-discovery__count"><strong data-count="${data.counts.artists}">${recapFmt(data.counts.artists)}</strong><span>artistas nuevos</span></div>
          <div class="recap-discovery__chips">${(data.artists || []).map((artist, index) => `<span style="--d:${index * 60}ms">${escapeHTML(artist.name)}</span>`).join("")}</div>
          <div class="recap-discovery__count"><strong data-count="${data.counts.tracks}">${recapFmt(data.counts.tracks)}</strong><span>canciones nuevas</span></div>
        </div>
        <div class="recap-discovery__tracks">${(data.tracks || [])
          .map(
            (track, index) => `<div class="recap-discovery__track" style="--d:${index * 70}ms">${recapCoverMini(track)}<div><strong>${escapeHTML(track.title)}</strong><small>${escapeHTML(track.artist || "")}</small></div></div>`
          )
          .join("")}</div>
      </div>
      ${data.first ? `<p class="recap-discovery__first">Lo primero que sonó: <strong>${escapeHTML(data.first.title)}</strong> · ${escapeHTML(data.first.day)}</p>` : ""}
    </article>`;
  }

  if (chapter.kind === "obsession") {
    return `<article class="recap-slide recap-slide--obsession" data-kind="obsession">
      ${recapKicker(chapter)}
      <div class="recap-obsession">
        <div class="recap-obsession__copy">
          <p>${escapeHTML(data.track?.artist || "Sin artista")}</p>
          <h2>${escapeHTML(data.track?.title || "Sin obsesión")}</h2>
          <div class="recap-obsession__meta"><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong><span>reproducciones en un solo día</span></div>
          <small>${escapeHTML(data.dayLabel)}</small>
        </div>
        <div class="recap-obsession__art">${data.track ? recapCover(data.track) : ""}</div>
      </div>
    </article>`;
  }

  if (chapter.kind === "completion") {
    return `<article class="recap-slide recap-slide--completion" data-kind="completion">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.skipRate)}% saltadas</span>`)}
      <div class="recap-completion">
        ${recapRing(data.avgCompletion, "promedio escuchado", { className: "recap-ring--big" })}
        <div class="recap-completion__numbers">
          <div><strong data-count="${data.completed}">${recapFmt(data.completed)}</strong><span>completas</span></div>
          <div><strong data-count="${data.skipped}">${recapFmt(data.skipped)}</strong><span>saltadas</span></div>
          <div><strong data-count="${data.shuffleShare}">${recapFmt(data.shuffleShare)}%</strong><span>en aleatorio</span></div>
          <div><strong data-count="${data.likedShare}">${recapFmt(data.likedShare)}%</strong><span>que te gustan</span></div>
        </div>
      </div>
      <div class="recap-completion__lists">
        <div><span>Las que dejaste terminar</span>${(data.mostCompleted || []).map((item) => `<p><strong>${escapeHTML(item.title)}</strong><small>${recapFmt(item.completed)} veces</small></p>`).join("") || `<p class="recap-empty">Sin datos.</p>`}</div>
        <div><span>Las que saltaste más</span>${(data.mostSkipped || []).map((item) => `<p><strong>${escapeHTML(item.title)}</strong><small>${recapFmt(item.skipped)} de ${recapFmt(item.plays)}</small></p>`).join("") || `<p class="recap-empty">Sin saltos.</p>`}</div>
      </div>
    </article>`;
  }

  if (chapter.kind === "seasons") {
    const max = Math.max(1, ...(data.months || []).map((month) => month.plays));
    return `<article class="recap-slide recap-slide--seasons" data-kind="seasons">
      ${recapHead(chapter, data.peak ? `<span class="recap-chip">Pico en ${escapeHTML(data.peak.label)}</span>` : "")}
      <div class="recap-seasons">
        <div class="recap-seasons__chart">${(data.months || []).map((month, index) => `<div class="recap-seasons__bar" style="--d:${index * 45}ms"><span style="--v:${recapPct((month.plays / max) * 100)}"></span><strong>${escapeHTML(month.short)}</strong><small>${recapFmt(month.plays)}</small></div>`).join("")}</div>
        <div class="recap-seasons__quarters">${(data.quarters || []).map((quarter) => `<div><strong>${escapeHTML(quarter.label)}</strong><span>${recapFmt(quarter.share)}%</span><small>${recapHoursText(quarter.ms)}</small></div>`).join("")}</div>
      </div>
    </article>`;
  }

  if (chapter.kind === "gems") {
    return `<article class="recap-slide recap-slide--gems" data-kind="gems">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.total)} canciones escuchadas</span>`)}
      <div class="recap-gems">${(data.items || [])
        .map(
          (item, index) => `<div class="recap-gem" style="--d:${index * 90}ms">
            <div class="recap-gem__art">${recapCover(item)}</div>
            <span class="recap-gem__pct">${recapFmt(item.completion)}% completa</span>
            <strong>${escapeHTML(item.title)}</strong>
            <small>${escapeHTML(item.artist || "")}</small>
            <div class="recap-gem__foot"><span>${recapFmt(item.plays)} ${item.plays === 1 ? "play" : "plays"}</span><span>${recapHoursText(item.ms)}</span></div>
          </div>`
        )
        .join("")}</div>
    </article>`;
  }

  if (chapter.kind === "compare") {
    const max = Math.max(1, ...(data.items || []).map((item) => item.plays));
    return `<article class="recap-slide recap-slide--compare" data-kind="compare">
      ${recapHead(chapter)}
      <div class="recap-compare">
        ${(data.items || [])
          .map(
            (item, index) => `<div class="recap-compare__col" style="--d:${index * 120}ms">
              <span>${escapeHTML(item.label)}</span>
              <div class="recap-compare__bar" style="--v:${recapPct((item.plays / max) * 100)}"></div>
              <strong data-count="${item.plays}">${recapFmt(item.plays)}</strong>
              <small>reproducciones · ${recapHoursText(item.ms)}</small>
            </div>`
          )
          .join("")}
      </div>
      <div class="recap-compare__delta">
        ${recapDelta(data.items?.[1]?.ms || 0, data.items?.[0]?.ms || 0, "de música")}
        <span>${data.mode === "previous" ? "Contra el año anterior" : "Segunda mitad contra la primera"}</span>
      </div>
    </article>`;
  }

  if (chapter.kind === "outro") {
    const past = (data.years || []).filter((entry) => entry && entry.year);
    const rows = past
      .map(
        (entry, index) => `<div class="recap-outro__past" style="--i:${index}">
          <span class="recap-outro__past-year">${entry.year}</span>
          ${recapCoverMini(entry.topTrack)}
          <div class="recap-outro__past-copy">
            <strong>${escapeHTML(entry.topArtist || "Sin artistas")}</strong>
            <span>${escapeHTML(entry.topTrack?.title || "Sin canciones")}</span>
          </div>
        </div>`
      )
      .join("");
    return `<article class="recap-slide recap-slide--outro" data-kind="outro">
      <div class="recap-outro">
        <h2 class="recap-outro__title">Eso es Todo</h2>
        <p class="recap-outro__compare" data-outro-compare>pero antes comparemos meses anteriores</p>
        ${
          rows
            ? `<div class="recap-outro__timeline" data-outro-years>
                <p class="recap-outro__timeline-label">Volver en el tiempo</p>
                <div class="recap-outro__past-list">${rows}</div>
              </div>`
            : ""
        }
        <span class="recap-outro__watermark">${escapeHTML(String(data.year || ""))}</span>
      </div>
    </article>`;
  }

  // finale
  return `<article class="recap-slide recap-slide--finale" data-kind="finale">
    <div class="recap-finale">
      <p class="recap-chapter__kicker"><span>20</span>Cierre</p>
      <p class="recap-finale__label">Tu año se resume así</p>
      <h2>${escapeHTML(data.persona?.name || "Tu año")}</h2>
      ${data.persona?.line ? `<p class="recap-finale__line">${escapeHTML(data.persona.line)}</p>` : ""}
      <div class="recap-finale__stats">
        <div><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong><span>reproducciones</span></div>
        <div><strong>${recapHoursText(data.listenedMs)}</strong><span>de música</span></div>
        <div><strong data-count="${data.daysActive}">${recapFmt(data.daysActive)}</strong><span>días</span></div>
      </div>
      <p class="recap-finale__track">${data.topTrack ? `Tu canción: <strong>${escapeHTML(data.topTrack.title)}</strong> · ${escapeHTML(data.topTrack.artist || "")}` : ""}</p>
      ${recapCoverStrip(data.covers)}
      <span class="recap-finale__year">${data.year}</span>
    </div>
  </article>`;
};

/* ------------------------------------------------------------
   Mes: 10 u 11 capítulos
   ------------------------------------------------------------ */

const recapMonthSlide = (chapter) => {
  const data = chapter.data;

  if (chapter.kind === "month-cover") {
    return `<article class="recap-slide recap-slide--month-cover" data-kind="month-cover">
      <div class="recap-month-cover">
        <div class="recap-month-cover__copy">
          <p class="recap-cover__kicker"><span class="recap-brand">Recap</span> ${data.year}</p>
          <h2 class="${data.label.length > 8 ? "is-long" : ""}">${escapeHTML(data.label)}</h2>
          <p class="recap-cover__line">El mes de <strong>${escapeHTML(data.topArtist || "tu música")}</strong></p>
          <div class="recap-cover__strip">
            <span><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong> reproducciones</span>
            <span><strong>${recapHoursText(data.listenedMs)}</strong> de música</span>
            <span><strong data-count="${data.daysActive}">${recapFmt(data.daysActive)}</strong> días</span>
          </div>
        </div>
        <div class="recap-month-cover__art">${recapStack(data.covers, "recap-stack--hero")}</div>
        <span class="recap-cover__hint">${chapter.total} capítulos ${icon("chevron-right")}</span>
      </div>
    </article>`;
  }

  if (chapter.kind === "month-time") {
    const hours = recapBigHours(data.listenedMs);
    return `<article class="recap-slide recap-slide--time" data-kind="month-time">
      ${recapHead(chapter, recapDelta(data.listenedMs, data.previous?.listenedMs, "vs. el mes anterior", "Primer mes con datos"))}
      <div class="recap-time__figure"><strong data-count="${hours}" data-decimals="1">${recapFmt(hours, 1)}</strong><span>horas</span></div>
      <div class="recap-time__grid">
        <div class="recap-fact"><strong>${recapFmt(data.plays)}</strong><span>reproducciones</span></div>
        <div class="recap-fact"><strong>${recapHoursText(data.avgDailyMs)}</strong><span>por día con música</span></div>
        <div class="recap-fact"><strong>${recapFmt(data.daysActive)}<small> / ${recapFmt(data.totalDays)}</small></strong><span>días escuchados</span></div>
        <div class="recap-fact"><strong>${recapHoursText(data.longestSessionMs)}</strong><span>la sesión más larga</span></div>
      </div>
    </article>`;
  }

  if (chapter.kind === "month-track") {
    const track = data.track || { title: "Sin canciones", artist: "" };
    return `<article class="recap-slide recap-slide--track" data-kind="month-track">
      ${recapKicker(chapter)}
      <div class="recap-track-hero">
        <div class="recap-track-hero__cover">${recapCover(track, "recap-track-hero__img")}<span class="recap-track-hero__badge">01</span></div>
        <div class="recap-track-hero__copy">
          <p class="recap-track-hero__artist">${escapeHTML(track.artist || "Sin artista")}</p>
          <h2>${escapeHTML(track.title)}</h2>
          <div class="recap-track-hero__stats">
            <span><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong> reproducciones</span>
            <span><strong>${recapHoursText(data.ms)}</strong> escuchados</span>
          </div>
          ${recapRing(data.share, "del mes", { className: "recap-ring--corner" })}
        </div>
      </div>
      <div class="recap-track-rest">${(data.rest || []).map((item, index) => `<div class="recap-track-rest__item" style="--d:${index * 70}ms">${recapCoverMini(item)}<div><strong>${escapeHTML(item.title)}</strong><small>${escapeHTML(item.artist || "")}</small></div></div>`).join("")}</div>
    </article>`;
  }

  if (chapter.kind === "month-artists") {
    return `<article class="recap-slide recap-slide--list" data-kind="month-artists">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.total)} artistas</span>`)}
      ${recapRankRows(data.items)}
    </article>`;
  }

  if (chapter.kind === "month-sound") {
    const bands = data.bands || [];
    const hasBpm = data.avgBpm >= 40;
    return `<article class="recap-slide recap-slide--sound" data-kind="month-sound">
      ${recapHead(chapter)}
      <div class="recap-sound">
        <div class="recap-sound__album">
          <div class="recap-sound__art">${data.album ? (data.album.topTrack ? recapCover(data.album.topTrack) : coverHTML({ title: data.album.name, name: data.album.name })) : `<span class="recap-sound__empty">—</span>`}</div>
          <span>Álbum del mes</span>
          <strong>${escapeHTML(data.album?.name || "Sin álbum")}</strong>
          <small class="recap-sound__meta">${escapeHTML([data.album?.artist, data.album?.plays ? plural(data.album.plays, "reproducción", "reproducciones") : ""].filter(Boolean).join(" · "))}</small>
          ${data.album?.topTrack?.title ? `<small class="recap-sound__track">${icon("music")}${escapeHTML(data.album.topTrack.title)}</small>` : ""}
        </div>
        <div class="recap-sound__copy">
          <div class="recap-sound__row"><span>Género</span><strong>${escapeHTML(data.genre?.name || "Sin género")}</strong><small>${data.genre ? recapFmt(data.genre.share) + "% del mes" : ""}</small></div>
          ${(data.genres || []).length > 1 ? `<div class="recap-sound__genres">${data.genres.slice(1).map((genre, index) => `<span style="--d:${index * 70}ms">${escapeHTML(genre.name)}<em>${recapFmt(genre.share)}%</em></span>`).join("")}</div>` : ""}
          <div class="recap-sound__bpm"><span>${hasBpm ? "Pulso promedio" : "Cadencia"}</span><strong>${hasBpm ? recapFmt(data.avgBpm) + "<small> BPM</small>" : recapFmt(data.cadence, 1) + "<small> canciones/h</small>"}</strong></div>
          ${hasBpm ? `<div class="recap-tempo__bands">${bands.map((band, index) => `<div class="recap-tempo__band" style="--d:${index * 80}ms"><div><strong>${escapeHTML(band.label)}</strong></div><span class="recap-tempo__value">${recapFmt(band.share)}%</span><span class="recap-tempo__track"><i style="--v:${recapPct(band.share)}"></i></span></div>`).join("")}</div>` : ""}
        </div>
      </div>
    </article>`;
  }

  if (chapter.kind === "month-calendar") {
    return `<article class="recap-slide recap-slide--calendar" data-kind="month-calendar">${recapCalendar(chapter)}</article>`;
  }

  if (chapter.kind === "month-week") {
    return `<article class="recap-slide recap-slide--clock" data-kind="month-week">
      ${recapHead(chapter, `<span class="recap-chip">${escapeHTML(data.peakWeekday.label)} · ${plural(data.peakWeekday.plays, "reproducción", "reproducciones")}</span>`)}
      <div class="recap-clock">
        <div class="recap-clock__hero"><strong>${String(data.peakHour).padStart(2, "0")}<small>h</small></strong><span>tu hora más sonora</span>${data.block ? `<small>${recapFmt(data.block.share)}% ${escapeHTML(data.block.label.toLowerCase())}</small>` : ""}</div>
        <div class="recap-clock__chart">${recapHoursChart(data.hours)}</div>
      </div>
      <div class="recap-clock__bottom recap-clock__bottom--week">
        <div class="recap-clock__week">${recapWeekdaysChart(data.weekdays)}</div>
      </div>
    </article>`;
  }

  if (chapter.kind === "month-habits") {
    return `<article class="recap-slide recap-slide--completion" data-kind="month-habits">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.sessions)} sesiones</span>`)}
      <div class="recap-completion">
        ${recapRing(data.avgCompletion, "promedio escuchado", { className: "recap-ring--big" })}
        <div class="recap-completion__numbers">
          <div><strong data-count="${data.completed}">${recapFmt(data.completed)}</strong><span>completas</span></div>
          <div><strong data-count="${data.skipped}">${recapFmt(data.skipped)}</strong><span>saltadas</span></div>
          <div><strong>${recapHoursText(data.averageSessionMs)}</strong><span>por sesión</span></div>
          <div><strong>${recapHoursText(data.longestSessionMs)}</strong><span>la más larga</span></div>
        </div>
      </div>
      <div class="recap-completion__lists">
        <div><span>Modo de escucha</span><p><strong>Aleatorio</strong><small>${recapFmt(data.shuffleShare)}% del mes</small></p><p><strong>Con tus me gusta</strong><small>${recapFmt(data.likedShare)}% del mes</small></p></div>
        <div><span>Saltos</span><p><strong>${recapFmt(data.skipRate)}%</strong><small>de lo que empezó</small></p></div>
      </div>
    </article>`;
  }

  if (chapter.kind === "month-discovery") {
    return `<article class="recap-slide recap-slide--month-discovery" data-kind="month-discovery">
      ${recapHead(chapter, `<span class="recap-chip">${data.count > 0 ? recapFmt(data.count) + " artistas nuevos" : data.trackCount > 0 ? recapFmt(data.trackCount) + " canciones nuevas" : "Sin estrenos"}</span>`)}
      <div class="recap-month-discovery${data.count + (data.trackCount || 0) > 0 ? "" : " is-quiet"}">
        <div class="recap-month-discovery__artists">${(data.artists || []).map((artist, index) => `<div style="--d:${index * 80}ms"><span>Artista nuevo</span><strong>${escapeHTML(artist.name)}</strong><small>${plural(artist.plays, "reproducción", "reproducciones")}</small></div>`).join("") || `<div class="recap-month-discovery__quiet"><span>El artista del mes</span><strong>${escapeHTML(data.topArtist || "Tu biblioteca")}</strong><small>${plural(data.topArtistPlays || 0, "reproducción", "reproducciones")}</small></div>`}</div>
        <div class="recap-month-discovery__tracks">${(data.tracks || []).map((track, index) => `<div style="--d:${index * 80}ms">${recapCoverMini(track)}<div><strong>${escapeHTML(track.title)}</strong><small>${escapeHTML(track.artist || "")}</small></div></div>`).join("") || `<div class="recap-month-discovery__quiet"><span>La canción del mes</span><strong>${escapeHTML(data.topTrack?.title || "Sin canciones")}</strong><small>${escapeHTML(data.topTrack?.artist || "")} · ${plural(data.topTrackPlays || 0, "reproducción", "reproducciones")}</small></div>`}</div>
        <div class="recap-month-discovery__playlist">
          <span>${data.playlist ? "Desde dónde arrancó" : "El género que dominó"}</span>
          <strong>${escapeHTML(data.playlist?.name || data.topGenre?.name || "Sin datos")}</strong>
          <small>${data.playlist ? playlistLine(data.playlist) : data.topGenre ? recapFmt(data.topGenre.share) + "% del mes" : ""}</small>
        </div>
      </div>
    </article>`;
  }

  if (chapter.kind === "month-compare") {
    const items = data.items || [];
    const max = Math.max(1, ...items.map((item) => item.plays || 0));
    const previous = data.previous || null;
    return `<article class="recap-slide recap-slide--compare recap-slide--month-compare" data-kind="month-compare">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.months)} ${data.months === 1 ? "mes anterior" : "meses anteriores"}</span>`)}
      <div class="recap-compare recap-compare--months" style="--cols:${Math.max(2, items.length)}" role="img" aria-label="Reproducciones por mes">
        ${items
          .map(
            (item, index) => `<div class="recap-compare__col ${item.current ? "is-current" : ""}" style="--d:${index * 100}ms" title="${escapeHTML(item.label)} de ${item.year}: ${recapFmt(item.plays || 0)} reproducciones · ${recapHoursText(item.ms || 0)}${item.topArtist ? " · " + escapeHTML(item.topArtist) : ""}">
              <span>${escapeHTML(item.short)}${item.year !== data.year ? `<em>${String(item.year).slice(2)}</em>` : ""}</span>
              <div class="recap-compare__bar" style="--v:${recapPct(((item.plays || 0) / max) * 100)}"></div>
              <strong data-count="${item.plays || 0}">${recapFmt(item.plays || 0)}</strong>
              <small>${recapHoursText(item.ms || 0)}</small>
            </div>`
          )
          .join("")}
      </div>
      <div class="recap-compare__delta">
        ${recapDelta(data.current?.ms || 0, previous?.ms || 0, "de música", "Sin tiempo para comparar")}
        <span>${previous ? "Contra " + escapeHTML(previous.label) + (previous.year !== data.year ? " de " + previous.year : "") : "Sin meses anteriores"}</span>
      </div>
    </article>`;
  }

  // month-finale
  return `<article class="recap-slide recap-slide--finale recap-slide--month-finale" data-kind="month-finale">
    <div class="recap-finale">
      <p class="recap-chapter__kicker"><span>${String(chapter.no).padStart(2, "0")}</span>Cierre del mes</p>
      <p class="recap-finale__label">${escapeHTML(data.label)} de ${data.year} fue así</p>
      <h2>${escapeHTML(data.persona?.name || "Tu mes")}</h2>
      ${data.persona?.line ? `<p class="recap-finale__line">${escapeHTML(data.persona.line)}</p>` : ""}
      <div class="recap-finale__stats">
        <div><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong><span>reproducciones</span></div>
        <div><strong>${recapHoursText(data.listenedMs)}</strong><span>de música</span></div>
        <div><strong data-count="${data.artistsPlayed}">${recapFmt(data.artistsPlayed)}</strong><span>artistas</span></div>
      </div>
      <p class="recap-finale__track">${data.topTrack ? `Sonó más: <strong>${escapeHTML(data.topTrack.title)}</strong>` : ""}</p>
      ${recapCoverStrip(data.covers)}
      <span class="recap-finale__year">${escapeHTML(data.label)}</span>
    </div>
  </article>`;
};

/* ------------------------------------------------------------
   Semana: 15 capítulos
   ------------------------------------------------------------ */

const recapWeekSlide = (chapter) => {
  const data = chapter.data;

  if (chapter.kind === "week-cover") {
    return `<article class="recap-slide recap-slide--month-cover recap-slide--week-cover" data-kind="week-cover">
      <div class="recap-month-cover">
        <div class="recap-month-cover__copy">
          <p class="recap-cover__kicker"><span class="recap-brand">Recap</span> semanal</p>
          <h2 class="is-long">${escapeHTML(data.label)}</h2>
          <p class="recap-cover__line">La semana de <strong>${escapeHTML(data.topArtist || "tu música")}</strong></p>
          ${data.topTrack ? `<div class="recap-week-cover__spot">
            <span class="recap-week-cover__art">${recapCoverMini(data.topTrack)}</span>
            <span class="recap-week-cover__copy">
              <small>Canción de la semana</small>
              <strong>${escapeHTML(data.topTrack.title)}</strong>
              <em>${escapeHTML(data.topTrack.artist || "")}${data.topTrackPlays ? ` · ${plural(data.topTrackPlays, "reproducción", "reproducciones")}` : ""}</em>
            </span>
          </div>` : ""}
          <div class="recap-cover__strip">
            <span><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong> reproducciones</span>
            <span><strong>${recapHoursText(data.listenedMs)}</strong> de música</span>
            <span><strong data-count="${data.daysActive}">${recapFmt(data.daysActive)}</strong> días</span>
          </div>
        </div>
        <div class="recap-month-cover__art">${recapStack(data.covers, "recap-stack--hero")}</div>
        <span class="recap-cover__hint">${chapter.total} capítulos ${icon("chevron-right")}</span>
      </div>
    </article>`;
  }

  if (chapter.kind === "week-time") {
    const hours = recapBigHours(data.listenedMs);
    return `<article class="recap-slide recap-slide--time" data-kind="week-time">
      ${recapHead(chapter, recapDelta(data.listenedMs, data.previous?.listenedMs, "vs. la semana anterior", "Primera semana con datos"))}
      <div class="recap-time__figure"><strong data-count="${hours}" data-decimals="1">${recapFmt(hours, 1)}</strong><span>horas</span></div>
      <div class="recap-time__grid">
        <div class="recap-fact"><strong>${recapFmt(data.plays)}</strong><span>reproducciones</span></div>
        <div class="recap-fact"><strong>${recapHoursText(data.avgDailyMs)}</strong><span>por día con música</span></div>
        <div class="recap-fact"><strong>${recapFmt(data.daysActive)}<small> / ${recapFmt(data.totalDays)}</small></strong><span>días escuchados</span></div>
        <div class="recap-fact"><strong>${recapHoursText(data.longestSessionMs)}</strong><span>la sesión más larga</span></div>
      </div>
    </article>`;
  }

  if (chapter.kind === "week-track") {
    const track = data.track || { title: "Sin canciones", artist: "" };
    return `<article class="recap-slide recap-slide--track" data-kind="week-track">
      ${recapKicker(chapter)}
      <div class="recap-track-hero">
        <div class="recap-track-hero__cover">${recapCover(track, "recap-track-hero__img")}<span class="recap-track-hero__badge">01</span></div>
        <div class="recap-track-hero__copy">
          <p class="recap-track-hero__artist">${escapeHTML(track.artist || "Sin artista")}</p>
          <h2>${escapeHTML(track.title)}</h2>
          <div class="recap-track-hero__stats">
            <span><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong> reproducciones</span>
            <span><strong>${recapHoursText(data.ms)}</strong> escuchados</span>
          </div>
          ${recapRing(data.share, "de la semana", { className: "recap-ring--corner" })}
        </div>
      </div>
      <div class="recap-track-rest">${(data.rest || []).map((item, index) => `<div class="recap-track-rest__item" style="--d:${index * 70}ms">${recapCoverMini(item)}<div><strong>${escapeHTML(item.title)}</strong><small>${escapeHTML(item.artist || "")}</small></div></div>`).join("")}</div>
    </article>`;
  }

  if (chapter.kind === "week-top-tracks") {
    return `<article class="recap-slide recap-slide--list" data-kind="week-top-tracks">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.total)} escuchas</span>`)}
      ${recapRankRows(data.items, { covers: true })}
    </article>`;
  }

  if (chapter.kind === "week-artists") {
    return `<article class="recap-slide recap-slide--list" data-kind="week-artists">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.total)} artistas</span>`)}
      ${recapRankRows(data.items)}
    </article>`;
  }

  if (chapter.kind === "week-sound") {
    const bands = data.bands || [];
    const hasBpm = data.avgBpm >= 40;
    return `<article class="recap-slide recap-slide--sound recap-slide--week-sound" data-kind="week-sound">
      ${recapHead(chapter)}
      <div class="recap-sound">
        <div class="recap-sound__album">
          <div class="recap-sound__art">${data.album ? (data.album.topTrack ? recapCover(data.album.topTrack) : coverHTML({ title: data.album.name, name: data.album.name })) : `<span class="recap-sound__empty">—</span>`}</div>
          <span>Álbum de la semana</span>
          <strong>${escapeHTML(data.album?.name || "Sin álbum")}</strong>
          <small class="recap-sound__meta">${escapeHTML([data.album?.artist, data.album?.plays ? plural(data.album.plays, "reproducción", "reproducciones") : ""].filter(Boolean).join(" · "))}</small>
          ${data.album?.topTrack?.title ? `<small class="recap-sound__track">${icon("music")}${escapeHTML(data.album.topTrack.title)}</small>` : ""}
        </div>
        <div class="recap-sound__copy">
          <div class="recap-sound__row"><span>Género</span><strong>${escapeHTML(data.genre?.name || "Sin género")}</strong><small>${data.genre ? recapFmt(data.genre.share) + "% de la semana" : ""}</small></div>
          ${(data.genres || []).length > 1 ? `<div class="recap-sound__genres">${data.genres.slice(1).map((genre, index) => `<span style="--d:${index * 70}ms">${escapeHTML(genre.name)}<em>${recapFmt(genre.share)}%</em></span>`).join("")}</div>` : ""}
          <div class="recap-sound__bpm"><span>${hasBpm ? "Pulso promedio" : "Cadencia"}</span><strong>${hasBpm ? recapFmt(data.avgBpm) + "<small> BPM</small>" : recapFmt(data.cadence, 1) + "<small> canciones/h</small>"}</strong></div>
          ${hasBpm ? `<div class="recap-tempo__bands">${bands.map((band, index) => `<div class="recap-tempo__band" style="--d:${index * 80}ms"><div><strong>${escapeHTML(band.label)}</strong></div><span class="recap-tempo__value">${recapFmt(band.share)}%</span><span class="recap-tempo__track"><i style="--v:${recapPct(band.share)}"></i></span></div>`).join("")}</div>` : ""}
        </div>
      </div>
    </article>`;
  }

  if (chapter.kind === "week-days") {
    const days = data.days || [];
    const max = Math.max(1, ...days.map((day) => day.plays || 0));
    return `<article class="recap-slide recap-slide--calendar" data-kind="week-days">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.daysActive)} días con música</span>`)}
      <div class="recap-week-days" role="img" aria-label="Reproducciones por día de la semana">
        ${days.map((day, index) => `<div class="recap-week-day level-${day.level}${max > 1 && day.plays === max ? " is-peak" : ""}" style="--d:${index * 60}ms" title="${escapeHTML(day.dateLabel)} · ${plural(day.plays, "reproducción", "reproducciones")}"><span class="recap-week-day__value">${day.plays ? recapFmt(day.plays) : "·"}</span><span class="recap-week-day__bar"><i style="--v:${recapPct(((day.plays || 0) / max) * 100)}"></i></span><strong>${day.day}</strong><small>${escapeHTML(day.label)}</small></div>`).join("")}
      </div>
      <div class="recap-calendar__foot">
        <div><strong>${data.longestStreak ? recapFmt(data.longestStreak) : "—"}</strong><span>días seguidos</span></div>
        <div><strong>${data.peakDay ? escapeHTML(data.peakDay.label) : "—"}</strong><span>${data.peakDay ? plural(data.peakDay.plays, "reproducción", "reproducciones") : "Sin pico"}</span></div>
      </div>
    </article>`;
  }

  if (chapter.kind === "week-clock") {
    return `<article class="recap-slide recap-slide--clock" data-kind="week-clock">
      ${recapHead(chapter, `<span class="recap-chip">${escapeHTML(data.peakWeekday.label)} · ${plural(data.peakWeekday.plays, "reproducción", "reproducciones")}</span>`)}
      <div class="recap-clock">
        <div class="recap-clock__hero"><strong>${String(data.peakHour).padStart(2, "0")}<small>h</small></strong><span>tu hora más sonora</span>${data.block ? `<small>${recapFmt(data.block.share)}% ${escapeHTML(data.block.label.toLowerCase())}</small>` : ""}</div>
        <div class="recap-clock__chart">${recapHoursChart(data.hours)}</div>
      </div>
      <div class="recap-clock__bottom recap-clock__bottom--week">
        <div class="recap-clock__week">${recapWeekdaysChart(data.weekdays)}</div>
      </div>
    </article>`;
  }

  if (chapter.kind === "week-habits") {
    return `<article class="recap-slide recap-slide--completion" data-kind="week-habits">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.sessions)} sesiones</span>`)}
      <div class="recap-completion">
        ${recapRing(data.avgCompletion, "promedio escuchado", { className: "recap-ring--big" })}
        <div class="recap-completion__numbers">
          <div><strong data-count="${data.completed}">${recapFmt(data.completed)}</strong><span>completas</span></div>
          <div><strong data-count="${data.skipped}">${recapFmt(data.skipped)}</strong><span>saltadas</span></div>
          <div><strong>${recapHoursText(data.averageSessionMs)}</strong><span>por sesión</span></div>
          <div><strong>${recapHoursText(data.longestSessionMs)}</strong><span>la más larga</span></div>
        </div>
      </div>
      <div class="recap-completion__lists">
        <div><span>Modo de escucha</span><p><strong>Aleatorio</strong><small>${recapFmt(data.shuffleShare)}% de la semana</small></p><p><strong>Con tus me gusta</strong><small>${recapFmt(data.likedShare)}% de la semana</small></p></div>
        <div><span>Saltos</span><p><strong>${recapFmt(data.skipRate)}%</strong><small>de lo que empezó</small></p></div>
      </div>
    </article>`;
  }

  if (chapter.kind === "week-playlists") {
    const items = (data.items || []).map((item) => ({ ...item, artist: item.share ? item.share + "% de la semana" : "" }));
    return `<article class="recap-slide recap-slide--list" data-kind="week-playlists">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.fromPlaylists)}% desde playlists</span>`)}
      ${items.length ? recapRankRows(items) : `<p class="recap-empty">Esta semana no arrancaste desde playlists.</p>`}
    </article>`;
  }

  if (chapter.kind === "week-discovery") {
    return `<article class="recap-slide recap-slide--month-discovery" data-kind="week-discovery">
      ${recapHead(chapter, `<span class="recap-chip">${data.count > 0 ? recapFmt(data.count) + " artistas nuevos" : data.trackCount > 0 ? recapFmt(data.trackCount) + " canciones nuevas" : "Sin estrenos"}</span>`)}
      <div class="recap-month-discovery${data.count + (data.trackCount || 0) > 0 ? "" : " is-quiet"}">
        <div class="recap-month-discovery__artists">${(data.artists || []).map((artist, index) => `<div style="--d:${index * 80}ms"><span>Artista nuevo</span><strong>${escapeHTML(artist.name)}</strong><small>${plural(artist.plays, "reproducción", "reproducciones")}</small></div>`).join("") || `<div class="recap-month-discovery__quiet"><span>El artista de la semana</span><strong>${escapeHTML(data.topArtist || "Tu biblioteca")}</strong><small>${plural(data.topArtistPlays || 0, "reproducción", "reproducciones")}</small></div>`}</div>
        <div class="recap-month-discovery__tracks">${(data.tracks || []).map((track, index) => `<div style="--d:${index * 80}ms">${recapCoverMini(track)}<div><strong>${escapeHTML(track.title)}</strong><small>${escapeHTML(track.artist || "")}</small></div></div>`).join("") || `<div class="recap-month-discovery__quiet"><span>La canción de la semana</span><strong>${escapeHTML(data.topTrack?.title || "Sin canciones")}</strong><small>${escapeHTML(data.topTrack?.artist || "")} · ${plural(data.topTrackPlays || 0, "reproducción", "reproducciones")}</small></div>`}</div>
        <div class="recap-month-discovery__playlist">
          <span>${data.playlist ? "Desde dónde arrancó" : "El género que dominó"}</span>
          <strong>${escapeHTML(data.playlist?.name || data.topGenre?.name || "Sin datos")}</strong>
          <small>${data.playlist ? recapFmt(data.playlist.plays) + " reproducciones" : data.topGenre ? recapFmt(data.topGenre.share) + "% de la semana" : ""}</small>
        </div>
      </div>
    </article>`;
  }

  if (chapter.kind === "week-obsession") {
    const track = data.track;
    return `<article class="recap-slide recap-slide--track" data-kind="week-obsession">
      ${recapKicker(chapter)}
      ${track ? `<div class="recap-track-hero">
        <div class="recap-track-hero__cover">${recapCover(track, "recap-track-hero__img")}<span class="recap-track-hero__badge">01</span></div>
        <div class="recap-track-hero__copy">
          <p class="recap-track-hero__artist">${escapeHTML(track.artist || "Sin artista")}</p>
          <h2>${escapeHTML(track.title)}</h2>
          <div class="recap-track-hero__stats">
            <span><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong> en un día</span>
            <span>${escapeHTML(data.dayLabel)}</span>
          </div>
        </div>
      </div>` : `<p class="recap-empty">Ningún tema se repitió dos veces en un mismo día.</p>`}
    </article>`;
  }

  if (chapter.kind === "week-gems") {
    return `<article class="recap-slide recap-slide--gems" data-kind="week-gems">
      ${recapHead(chapter)}
      ${(data.items || []).length ? `<div class="recap-gems">${data.items.map(
          (item, index) => `<div class="recap-gem" style="--d:${index * 90}ms">
            <div class="recap-gem__art">${recapCover(item)}</div>
            <span class="recap-gem__pct">${recapFmt(item.completion)}% completa</span>
            <strong>${escapeHTML(item.title)}</strong>
            <small>${escapeHTML(item.artist || "")}</small>
            <div class="recap-gem__foot"><span>${recapFmt(item.plays)} ${item.plays === 1 ? "play" : "plays"}</span><span>${recapHoursText(item.ms)}</span></div>
          </div>`
        ).join("")}</div>` : `<p class="recap-empty">Sin joyas esta semana.</p>`}
    </article>`;
  }

  if (chapter.kind === "week-compare") {
    const items = data.weeks || [];
    const max = Math.max(1, ...items.map((item) => item.plays || 0));
    const previous = data.previous || null;
    return `<article class="recap-slide recap-slide--compare recap-slide--month-compare" data-kind="week-compare">
      ${recapHead(chapter, `<span class="recap-chip">${recapFmt(data.weekCount)} ${data.weekCount === 1 ? "semana anterior" : "semanas anteriores"}</span>`)}
      <div class="recap-compare recap-compare--months" style="--cols:${Math.max(2, items.length)}" role="img" aria-label="Reproducciones por semana">
        ${items.map((item, index) => `<div class="recap-compare__col ${item.current ? "is-current" : ""}" style="--d:${index * 100}ms" title="${escapeHTML(item.label)}: ${recapFmt(item.plays || 0)} reproducciones · ${recapHoursText(item.ms || 0)}${item.topArtist ? " · " + escapeHTML(item.topArtist) : ""}"><span>${escapeHTML(item.short)}</span><div class="recap-compare__bar" style="--v:${recapPct(((item.plays || 0) / max) * 100)}"></div><strong data-count="${item.plays || 0}">${recapFmt(item.plays || 0)}</strong><small>${recapHoursText(item.ms || 0)}</small></div>`).join("")}
      </div>
      <div class="recap-compare__delta">
        ${recapDelta(data.current?.ms || 0, previous?.ms || 0, "de música", "Sin semana anterior para comparar")}
        <span>${previous ? "Contra " + escapeHTML(previous.label) : "Sin semanas anteriores"}</span>
      </div>
    </article>`;
  }

  return `<article class="recap-slide recap-slide--finale recap-slide--month-finale" data-kind="week-finale">
    <div class="recap-finale">
      <p class="recap-chapter__kicker"><span>${String(chapter.no).padStart(2, "0")}</span>Cierre de la semana</p>
      <p class="recap-finale__label">${escapeHTML(data.label)} fue así</p>
      <h2>${escapeHTML(data.persona?.name || "Tu semana")}</h2>
      ${data.persona?.line ? `<p class="recap-finale__line">${escapeHTML(data.persona.line)}</p>` : ""}
      <div class="recap-finale__stats">
        <div><strong data-count="${data.plays}">${recapFmt(data.plays)}</strong><span>reproducciones</span></div>
        <div><strong>${recapHoursText(data.listenedMs)}</strong><span>de música</span></div>
        <div><strong data-count="${data.artistsPlayed}">${recapFmt(data.artistsPlayed)}</strong><span>artistas</span></div>
      </div>
      <p class="recap-finale__track">${data.topTrack ? `Sonó más: <strong>${escapeHTML(data.topTrack.title)}</strong>` : ""}</p>
      ${recapCoverStrip(data.covers)}
      <span class="recap-finale__year">${escapeHTML(data.shortLabel)}</span>
    </div>
  </article>`;
};

const recapSlideFor = (chapter) =>
  String(chapter.kind).startsWith("month-")
    ? recapMonthSlide(chapter)
    : String(chapter.kind).startsWith("week-")
      ? recapWeekSlide(chapter)
      : recapYearSlide(chapter);

const playlistLine = (playlist) =>
  [playlist.plays ? plural(playlist.plays, "reproducción", "reproducciones") : "", playlist.share ? playlist.share + "% del mes" : ""]
    .filter(Boolean)
    .join(" · ");

/* ------------------------------------------------------------
   Reproductor de diapositivas
   ------------------------------------------------------------ */

const recapAnimateCounts = (root, index) => {
  if (document.body.classList.contains("recap-still")) return;
  root.querySelectorAll("[data-count]").forEach((element) => {
    const target = Number(element.dataset.count) || 0;
    const decimals = Number(element.dataset.decimals) || 0;
    const final = recapFmt(target, decimals);
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
      element.textContent = final;
      return;
    }
    const duration = 1000;
    const delay = 380;
    const started = performance.now() + delay;
    element.textContent = recapFmt(0, decimals);
    const tick = (now) => {
      if (!element.isConnected || recapRuntime.deckIndex !== index) return;
      const progress = Math.min(1, Math.max(0, (now - started) / duration));
      const eased = 1 - Math.pow(1 - progress, 3);
      element.textContent = recapFmt(target * eased, decimals);
      if (progress < 1) window.requestAnimationFrame(tick);
      else element.textContent = final;
    };
    window.requestAnimationFrame(tick);
  });
};

const recapClearDeckReveals = () => {
  (recapRuntime.deckRevealTimers || []).forEach((timer) => window.clearTimeout(timer));
  recapRuntime.deckRevealTimers = [];
};

// El cierre tiene dos tiempos: primero "Eso es Todo" y, 1.5 s después,
// la invitación a volver en el tiempo. Los años aparecen al final.
const recapScheduleOutro = (stage, chapter) => {
  if (!stage || chapter?.kind !== "outro") return;
  const compare = stage.querySelector("[data-outro-compare]");
  const years = stage.querySelector("[data-outro-years]");
  const show = (element) => element?.classList.add("is-in");
  if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
    show(compare);
    show(years);
    return;
  }
  recapRuntime.deckRevealTimers.push(window.setTimeout(() => show(compare), 1500));
  if (years) recapRuntime.deckRevealTimers.push(window.setTimeout(() => show(years), 3000));
};

const recapDeckSegments = () => {
  const deck = recapRuntime.deck || [];
  if (!deck.length) return "";
  const counter =
    String(recapRuntime.deckIndex + 1).padStart(2, "0") +
    "/" +
    String(deck.length).padStart(2, "0");
  // En pantallas táctiles la barra vive a la derecha y el contador la acompaña.
  return (
    deck
      .map(
        (chapter, index) => `<button class="recap-progress__segment ${index < recapRuntime.deckIndex ? "is-done" : ""} ${index === recapRuntime.deckIndex ? "is-current" : ""}" type="button" data-recap="jump" data-index="${index}" aria-label="Capítulo ${index + 1}: ${escapeHTML(chapter.title)}"><span></span></button>`
      )
      .join("") +
    `<span class="recap-progress__counter" aria-hidden="true">${counter}</span>`
  );
};

const recapDeckChrome = () => {
  const deck = recapRuntime.deck || [];
  const root = document.querySelector("[data-recap-deck]");
  if (!root || !deck.length) return;
  const current = deck[recapRuntime.deckIndex];
  const counter = root.querySelector("[data-recap-counter]");
  if (counter) counter.textContent = String(recapRuntime.deckIndex + 1).padStart(2, "0") + " / " + String(deck.length).padStart(2, "0");
  const progress = root.querySelector("[data-recap-progress]");
  if (progress) progress.innerHTML = recapDeckSegments();
  const prev = root.querySelector(`[data-recap="prev"]`);
  const next = root.querySelector(`[data-recap="next"]`);
  if (prev) prev.disabled = recapRuntime.deckIndex === 0;
  if (next) next.disabled = recapRuntime.deckIndex >= deck.length - 1;
  const label = root.querySelector("[data-recap-chapter]");
  if (label) label.textContent = String(current.no).padStart(2, "0") + " · " + current.eyebrow;
  root.classList.toggle("is-first", recapRuntime.deckIndex === 0);
  root.classList.toggle("is-last", recapRuntime.deckIndex >= deck.length - 1);
};

const recapStopDeckTimer = () => {
  window.clearTimeout(recapRuntime.deckTimer);
  recapRuntime.deckTimer = 0;
};

const recapScheduleDeck = () => {
  recapStopDeckTimer();
  if (!recapRuntime.deckPlaying || !recapRuntime.deck) return;
  recapRuntime.deckTimer = window.setTimeout(() => {
    if (recapRuntime.deckIndex >= recapRuntime.deck.length - 1) {
      recapRuntime.deckPlaying = false;
      document.querySelector("[data-recap-deck]")?.classList.add("is-finished");
      recapSyncDeckPlayButton();
      return;
    }
    recapDeckGo(1);
  }, RECAP_SLIDE_MS);
};

const recapSyncDeckPlayButton = () => {
  const button = document.querySelector(`[data-recap="play"]`);
  if (!button) return;
  button.innerHTML = recapRuntime.deckPlaying ? icon("pause", "icon--fill") : icon("play", "icon--fill");
  button.setAttribute("aria-label", recapRuntime.deckPlaying ? "Pausar" : "Reproducir");
  document.querySelector("[data-recap-deck]")?.classList.toggle("is-paused", !recapRuntime.deckPlaying);
};

const recapRenderDeckSlide = () => {
  const root = document.querySelector("[data-recap-deck]");
  const stage = root?.querySelector("[data-recap-stage]");
  const deck = recapRuntime.deck;
  if (!root || !stage || !deck) return;
  const chapter = deck[recapRuntime.deckIndex];
  if (recapRuntime.deckDir) stage.dataset.dir = recapRuntime.deckDir > 0 ? "next" : "prev";
  else delete stage.dataset.dir;
  recapRuntime.deckDir = 0;
  recapClearDeckReveals();
  stage.innerHTML = recapSlideFor(chapter);
  stage.scrollTop = 0;
  root.classList.remove("is-finished");
  recapDeckChrome();
  recapSyncDeckPlayButton();
  const index = recapRuntime.deckIndex;
  recapAnimateCounts(stage, index);
  recapScheduleOutro(stage, chapter);
  recapScheduleDeck();
};

const recapDeckGo = (delta, absolute = null) => {
  if (!recapRuntime.deck) return;
  const max = recapRuntime.deck.length - 1;
  const from = recapRuntime.deckIndex;
  const next = absolute === null ? from + delta : absolute;
  if (next < 0 || next > max) return;
  recapRuntime.deckDir = next === from ? 0 : next > from ? 1 : -1;
  recapRuntime.deckIndex = next;
  recapRuntime.deckPlaying = true;
  document.querySelector("[data-recap-deck]")?.classList.remove("is-finished");
  recapRenderDeckSlide();
};

const recapToggleDeck = () => {
  if (!recapRuntime.deck) return;
  recapRuntime.deckPlaying = !recapRuntime.deckPlaying;
  if (recapRuntime.deckPlaying) {
    document.querySelector("[data-recap-deck]")?.classList.remove("is-finished");
    recapRenderDeckSlide();
  } else {
    recapStopDeckTimer();
    recapSyncDeckPlayButton();
  }
};

const recapCloseDeck = () => {
  const root = document.querySelector("[data-recap-deck]");
  if (!root) return;
  recapStopDeckTimer();
  recapClearDeckReveals();
  recapRuntime.deckPlaying = false;
  recapRuntime.deck = null;
  if (recapRuntime.deckKeyHandler) {
    document.removeEventListener("keydown", recapRuntime.deckKeyHandler, true);
    recapRuntime.deckKeyHandler = null;
  }
  root.classList.add("is-closing");
  document.body.classList.remove("recap-open");
  window.setTimeout(() => root.remove(), 220);
  recapRuntime.deckPreviousFocus?.focus?.({ preventScroll: true });
  recapRuntime.deckPreviousFocus = null;
};

const recapDeckKeydown = (event) => {
  if (!recapRuntime.deck) return;
  if (event.key === "Escape") {
    event.preventDefault();
    event.stopPropagation();
    recapCloseDeck();
    return;
  }
  if (event.key === "ArrowRight" || event.key === "PageDown" || event.key === " ") {
    event.preventDefault();
    event.stopPropagation();
    recapDeckGo(1);
    return;
  }
  if (event.key === "ArrowLeft" || event.key === "PageUp") {
    event.preventDefault();
    event.stopPropagation();
    recapDeckGo(-1);
    return;
  }
  if (event.key.toLowerCase() === "p") {
    event.preventDefault();
    event.stopPropagation();
    recapToggleDeck();
  }
};

const recapOpenDeck = (options = {}) => {
  const kind = options.kind === "month" ? "month" : options.kind === "week" ? "week" : "year";
  const now = Number(options.now) || Date.now();
  const year = Number(options.year) || new Date(now).getFullYear();
  const month = Math.max(0, Math.min(11, Number(options.month) || 0));
  const weekStart = recapWeekStart(Number(options.weekStart ?? options.week) || now);
  if (!options.force) {
    if (kind === "year" && !recapYearReady(year, now)) return;
    if (kind === "month" && !recapMonthReady(year, month, now)) return;
    if (kind === "week" && !recapWeekReady(weekStart, now)) return;
  }
  recapImportHistory();
  const deck = recapDeckFor(recapLog(), { kind, year, month, weekStart, now });
  if (!deck.length) return;
  if (!options.force && !(deck[0].data.plays > 0)) return;

  recapCloseDeck();
  recapRuntime.deck = deck;
  recapRuntime.deckKind = kind;
  recapRuntime.deckYear = year;
  recapRuntime.deckMonth = month;
  recapRuntime.deckWeekStart = weekStart;
  recapRuntime.deckIndex = Math.max(0, Math.min(deck.length - 1, Number(options.index) || 0));
  recapRuntime.deckPlaying = !document.body.classList.contains("recap-still") && !window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  recapRuntime.deckPreviousFocus = document.activeElement;

  if (kind === "year") recapMarkSeen(String(year));
  else if (kind === "week") recapMarkSeen("week-" + recapDayKey(weekStart));
  else recapMarkSeen(year + "-" + month);

  const label =
    kind === "week"
      ? "Recap semanal del " + recapWeekLabel(weekStart)
      : kind === "month"
        ? recapMonthLabel(month) + " de " + year
        : "Recap " + year;
  const root = document.createElement("div");
  root.className = "recap-deck";
  root.dataset.recapDeck = "true";
  root.innerHTML = `
    <div class="recap-deck__scrim"></div>
    <div class="recap-deck__frame" role="dialog" aria-modal="true" aria-label="${escapeHTML(label)}">
      <header class="recap-deck__top">
        <div class="recap-deck__brand"><span class="recap-brand-dot"></span><span>Recap</span><strong>${kind === "week" ? escapeHTML(recapWeekShortLabel(weekStart)) : kind === "year" ? year : escapeHTML(recapMonthLabel(month))}</strong></div>
        <span class="recap-deck__chapter-label" data-recap-chapter></span>
        <button class="recap-deck__close" type="button" data-recap="close" aria-label="Cerrar recap">${icon("x")}</button>
      </header>
      <div class="recap-deck__progress" data-recap-progress role="group" aria-label="Capítulos"></div>
      <div class="recap-deck__stage" data-recap-stage></div>
      <footer class="recap-deck__bottom">
        <div class="recap-deck__controls">
          <button class="recap-deck__arrow" type="button" data-recap="prev" aria-label="Anterior">${icon("chevron-left")}</button>
          <button class="recap-deck__play" type="button" data-recap="play" aria-label="Pausar">${icon("pause", "icon--fill")}</button>
          <button class="recap-deck__arrow" type="button" data-recap="next" aria-label="Siguiente">${icon("chevron-right")}</button>
        </div>
        <span class="recap-deck__counter" data-recap-counter></span>
        <span class="recap-deck__hint">${icon("chevron-left")} deslizá o usá las flechas ${icon("chevron-right")}</span>
      </footer>
    </div>`;
  document.body.appendChild(root);
  document.body.classList.add("recap-open");
  recapRuntime.deckKeyHandler = recapDeckKeydown;
  document.addEventListener("keydown", recapRuntime.deckKeyHandler, true);

  root.addEventListener("click", (event) => {
    const target = event.target.closest("[data-recap]");
    if (target) {
      const action = target.dataset.recap;
      if (action === "close") recapCloseDeck();
      else if (action === "prev") recapDeckGo(-1);
      else if (action === "next") recapDeckGo(1);
      else if (action === "play") recapToggleDeck();
      else if (action === "jump") recapDeckGo(0, Number(target.dataset.index) || 0);
      return;
    }
    if (event.target.closest("[data-recap-stage]") && !event.target.closest("button, a")) {
      // Un deslizamiento no es un toque: no debe avanzar dos veces ni
      // cambiar de capítulo cuando el gesto era para scrollear.
      if (Date.now() - recapRuntime.deckSwipeAt < 500) return;
      if (recapRuntime.deckIndex >= (recapRuntime.deck?.length || 0) - 1) return;
      recapDeckGo(1);
    }
  });

  let touchX = 0;
  let touchY = 0;
  let touchAtTop = true;
  let touchAtBottom = true;
  root.addEventListener("touchstart", (event) => {
    const touch = event.changedTouches?.[0];
    if (!touch) return;
    touchX = touch.clientX;
    touchY = touch.clientY;
    // El borde se decide al empezar el gesto: si el capítulo todavía puede
    // scrollear, ese deslizamiento es para leer y no para cambiar de slide.
    const stage = root.querySelector("[data-recap-stage]");
    const edge = 24;
    touchAtTop = !stage || stage.scrollTop <= edge;
    touchAtBottom = !stage || stage.scrollTop + stage.clientHeight >= stage.scrollHeight - edge;
  }, { passive: true });
  root.addEventListener("touchend", (event) => {
    const touch = event.changedTouches?.[0];
    if (!touch) return;
    const dx = touch.clientX - touchX;
    const dy = touch.clientY - touchY;
    if (Math.abs(dx) >= 12 || Math.abs(dy) >= 12) recapRuntime.deckSwipeAt = Date.now();
    const vertical = window.matchMedia("(max-width: 760px)").matches;
    if (vertical) {
      if (Math.abs(dy) < 45 || Math.abs(dy) < Math.abs(dx)) return;
      if (dy > 0 && !touchAtTop) return;
      if (dy < 0 && !touchAtBottom) return;
      recapDeckGo(dy < 0 ? 1 : -1);
      return;
    }
    if (Math.abs(dx) < 45 || Math.abs(dx) < Math.abs(dy)) return;
    recapDeckGo(dx < 0 ? 1 : -1);
  }, { passive: true });

  recapRenderDeckSlide();
  window.requestAnimationFrame(() => root.classList.add("is-live"));
  window.setTimeout(() => root.querySelector(`[data-recap="close"]`)?.focus({ preventScroll: true }), 40);
};

const recapOpenYear = (year, options = {}) =>
  recapOpenDeck({ ...options, kind: "year", year: Number(year) });

const recapOpenMonth = (year, month, options = {}) =>
  recapOpenDeck({ ...options, kind: "month", year: Number(year), month: Number(month) });

const recapOpenWeek = (weekStart, options = {}) =>
  recapOpenDeck({ ...options, kind: "week", weekStart: Number(weekStart) || recapWeekStart() });

/* ------------------------------------------------------------
   Entrada y API pública
   ------------------------------------------------------------ */

const recapHubClick = (event) => {
  const trigger = event.target.closest?.("[data-recap-open]");
  if (!trigger || trigger.disabled) return;
  const kind = trigger.dataset.recapOpen;
  const year = Number(trigger.dataset.year);
  if (kind !== "week" && !year) return;
  if (kind === "week" && !Number(trigger.dataset.weekStart)) return;
  event.preventDefault();
  if (kind === "week") recapOpenWeek(Number(trigger.dataset.weekStart));
  else if (kind === "month") recapOpenMonth(year, Number(trigger.dataset.month));
  else recapOpenYear(year);
};

// Recaps que ya se pueden abrir, con lo necesario para anunciarlos.
const recapAvailability = (now = Date.now()) => {
  recapImportHistory();
  const overview = recapYearOverview(recapLog(), now);
  const months = [];
  const years = [];

  overview.forEach((entry) => {
    entry.months.forEach((month) => {
      if (!month.ready || !month.hasData) return;
      const key = entry.year + "-" + month.index;
      months.push({
        key,
        year: entry.year,
        month: month.index,
        label: recapMonthLabel(month.index),
        plays: month.plays,
        listenedMs: month.listenedMs,
        topArtist: month.topArtist || "",
        topTrack: month.topTrack || null,
        seen: recapRuntime.seen.has(key)
      });
    });

    if (entry.ready && entry.hasData) {
      const key = String(entry.year);
      years.push({
        key,
        year: entry.year,
        plays: entry.plays,
        listenedMs: entry.listenedMs,
        topArtist: entry.topArtist || "",
        topTrack: entry.topTrack || null,
        seen: recapRuntime.seen.has(key)
      });
    }
  });

  const weeks = recapWeekOverview(recapLog(), now)
    .filter((entry) => entry.ready && entry.hasData)
    .map((entry) => ({
      key: "week-" + entry.key,
      year: entry.year,
      weekStart: entry.start,
      start: entry.start,
      end: entry.end,
      label: entry.label,
      short: entry.short,
      plays: entry.plays,
      listenedMs: entry.listenedMs,
      topArtist: entry.topArtist || "",
      topTrack: entry.topTrack || null,
      seen: recapRuntime.seen.has("week-" + entry.key)
    }));

  return { months, years, weeks };
};

const recapInit = () => {
  if (recapRuntime.initialized) {
    if (state.user && !recapRuntime.userId) recapAttachUser(state.user);
    return;
  }
  recapRuntime.initialized = true;
  document.addEventListener("click", recapHubClick);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") recapPersist();
  });
  window.addEventListener("pagehide", () => {
    recapFinish("stop");
    recapPersist();
  });
  if (state.user) recapAttachUser(state.user);
};

window.WNRecap = {
  init: recapInit,
  attachUser: recapAttachUser,
  detachUser: recapDetachUser,
  begin: recapBegin,
  finish: recapFinish,
  abandon: recapAbandon,
  view: recapView,
  availability: recapAvailability,
  openYear: recapOpenYear,
  openMonth: recapOpenMonth,
  openWeek: recapOpenWeek,
  close: recapCloseDeck,
  preview: (options = {}) => recapOpenDeck({ ...options, force: true })
};
