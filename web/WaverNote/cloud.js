/* ============================================================
   WaverNote · sincronización de cuenta
   Todo lo que el usuario hace en un dispositivo viaja a su
   cuenta Surface: cola, posición, volumen, historial, conteos
   de reproducción y preferencias de la interfaz.
   ============================================================ */

const WA_CLOUD_SYNC_DELAY = 700;
const WA_CLOUD_RETRY_MAX = 30000;
const WA_CLOUD_PLAY_BATCH = 60;

const waCloud = {
  stateReady: false,
  playsReady: false,
  hydrated: false,
  restore: null,
  restoreRoute: null,
  remoteMissing: new Set(),
  dirty: new Set(),
  timers: new Map(),
  retryDelay: 1500,
  sendingState: false,
  sendingPlays: false,
  pendingPlayTracks: new Set(),
  playTimer: 0,
  retryPlayTimer: 0
};

const cloudStorageKey = () => {
  const userId = Number(state.user?.id) || 0;
  return userId ? `${STORAGE.cloudPrefix}${userId}` : "";
};

/* ------------------------------------------------------------
   Instantáneas de la cuenta
   ------------------------------------------------------------ */

const cloudSettingsSnapshot = () => ({
  volume: clamp(Number(state.volume) || 0, 0, 1),
  muted: Boolean(state.muted),
  fadeTracks: Boolean(state.fadeTracks),
  normalize: Boolean(state.normalize),
  offlineWifiOnly: Boolean(state.offlineWifiOnly),
  shuffle: Boolean(state.shuffle),
  repeat: ["off", "all", "one"].includes(state.repeat) ? state.repeat : "off",
  libraryTab: ["songs", "most-played", "albums", "playlists", "pending"].includes(
    state.libraryTab
  )
    ? state.libraryTab
    : "songs",
  catalogTab: state.catalogTab === "genre" ? "genre" : "artist",
  npTab: ["now", "queue", "lyrics"].includes(state.npTab) ? state.npTab : "now",
  nextCardTiming: normalizeNextCardTiming(state.nextCardTiming),
  seekStep: normalizeSeekStep(state.seekStep),
  openNowPlayingOnSelect: Boolean(state.openNowPlayingOnSelect),
  audioOutput: normalizeAudioOutput(state.audioOutput),
  theme: normalizeTheme(state.theme),
  trendSets: typeof trendSetsSnapshot === "function" ? trendSetsSnapshot() : [],
  trendActiveSet: typeof trendActiveSetId === "function" ? trendActiveSetId() : "all",
  autoQueue: normalizeAutoQueue(state.autoQueue),
  librarySort: normalizeLibrarySort(state.librarySort),
  randomExcluded: [...state.randomExcluded],
  route: { ...state.route }
});

const cloudPlaybackSnapshot = () => ({
  queue: state.queue.map(Number).filter(Number.isFinite).slice(0, 5000),
  queueIndex: Number.isInteger(state.queueIndex) ? state.queueIndex : -1,
  currentTrackId: Number(state.currentTrackId) || null,
  currentTime: Math.max(0, Number(state.currentTime) || 0),
  baseQueue: Array.isArray(state.baseQueue)
    ? state.baseQueue.map(Number).filter(Number.isFinite).slice(0, 5000)
    : null,
  savedAt: Date.now()
});

const cloudRecentSnapshot = () => state.recent.map(Number).filter(Number.isFinite).slice(0, 24);

const readCloudLocal = () => {
  const key = cloudStorageKey();
  if (!key) return null;
  const saved = readJSON(key, null);
  return saved && typeof saved === "object" && !Array.isArray(saved) ? saved : null;
};

const persistCloudLocal = () => {
  const key = cloudStorageKey();
  if (!key) return;
  writeJSON(key, {
    settings: cloudSettingsSnapshot(),
    playback: cloudPlaybackSnapshot(),
    recent: cloudRecentSnapshot()
  });
};

// Guardado local frecuente mientras suena la música. Se escribe solo el
// playback y se conserva el resto del caché para que un cierre forzado (sin
// pagehide) no pierda la posición ni la cola de los últimos segundos.
const persistPlaybackLocal = () => {
  if (!state.user?.id || !waCloud.hydrated) return;
  const key = cloudStorageKey();
  if (!key) return;

  const saved = readCloudLocal() || {};
  writeJSON(key, {
    settings:
      saved.settings && typeof saved.settings === "object" && !Array.isArray(saved.settings)
        ? saved.settings
        : cloudSettingsSnapshot(),
    playback: cloudPlaybackSnapshot(),
    recent: Array.isArray(saved.recent) ? saved.recent : cloudRecentSnapshot()
  });
};

// La posición va en una clave aparte y muy chica: se puede guardar cada
// segundo sin reescribir toda la cola ni depender de que el sistema avise
// que la app se está cerrando.
const cloudPositionStorageKey = () => {
  const userId = Number(state.user?.id) || 0;
  return userId ? `${STORAGE.positionPrefix}${userId}` : "";
};

const persistPlaybackPosition = () => {
  if (!state.user?.id || !waCloud.hydrated) return;
  const key = cloudPositionStorageKey();
  if (!key) return;
  writeJSON(key, {
    trackId: Number(state.currentTrackId) || null,
    queueIndex: Number.isInteger(state.queueIndex) ? state.queueIndex : -1,
    currentTime: Math.max(0, Number(state.currentTime) || 0),
    savedAt: Date.now()
  });
};

const readCloudPosition = () => {
  const key = cloudPositionStorageKey();
  if (!key) return null;
  const saved = readJSON(key, null);
  return saved && typeof saved === "object" && !Array.isArray(saved) ? saved : null;
};

/* ------------------------------------------------------------
   Guardado del estado (secciones independientes)
   ------------------------------------------------------------ */

const scheduleCloudSync = (section, delay = WA_CLOUD_SYNC_DELAY) => {
  if (!state.user?.id || !waCloud.stateReady) return;
  if (!["settings", "playback", "recent"].includes(section)) return;

  waCloud.dirty.add(section);

  const pending = waCloud.timers.get(section);
  if (pending) window.clearTimeout(pending);

  const timer = window.setTimeout(() => {
    waCloud.timers.delete(section);
    flushCloudSync();
  }, Math.max(0, Number(delay) || 0));

  waCloud.timers.set(section, timer);
};

const cloudSectionsPayload = (sections) => {
  const payload = {};
  sections.forEach((section) => {
    if (section === "settings") payload.settings = cloudSettingsSnapshot();
    if (section === "playback") payload.playback = cloudPlaybackSnapshot();
    if (section === "recent") payload.recent = cloudRecentSnapshot();
  });
  return payload;
};

const flushCloudSync = async ({ keepalive = false } = {}) => {
  persistCloudLocal();

  if (!state.user?.id || !waCloud.stateReady || waCloud.sendingState) return;

  const sections = Array.from(waCloud.dirty);
  if (!sections.length) return;

  const payload = cloudSectionsPayload(sections);
  if (!Object.keys(payload).length) {
    waCloud.dirty.clear();
    return;
  }

  waCloud.sendingState = true;
  let failed = false;

  try {
    await api("/wavernote/state", {
      method: "PUT",
      body: { state: payload },
      keepalive
    });
    sections.forEach((section) => waCloud.dirty.delete(section));
    waCloud.retryDelay = 1500;
  } catch (err) {
    failed = true;

    if (err.status === 404) {
      // Backend viejo: la app sigue funcionando con el caché local.
      waCloud.stateReady = false;
      return;
    }

    if (err.status === 401 || navigator.onLine === false) return;

    waCloud.retryDelay = Math.min(WA_CLOUD_RETRY_MAX, waCloud.retryDelay * 1.7);
    const retry = window.setTimeout(() => flushCloudSync(), waCloud.retryDelay);
    waCloud.timers.set("retry-state", retry);
  } finally {
    waCloud.sendingState = false;

    if (!failed && waCloud.dirty.size && !keepalive) {
      const timer = window.setTimeout(() => flushCloudSync(), 260);
      waCloud.timers.set("flush-state", timer);
    }
  }
};

/* ------------------------------------------------------------
   Reproducciones: fusión sin duplicados
   ------------------------------------------------------------ */

const cloudPlayEvents = (stats) =>
  Array.isArray(stats?.events) ? stats.events.map(cleanPlayEvent).filter(Boolean) : [];

const cloudPlayTime = (value) => {
  const time = value ? new Date(value).getTime() : 0;
  return Number.isFinite(time) && time > 0 ? time : 0;
};

const mergeCloudPlayStats = (a, b) => {
  const events = Array.from(new Set([...cloudPlayEvents(a), ...cloudPlayEvents(b)]))
    .sort((x, y) => x - y)
    .slice(-PLAY_EVENTS_LIMIT);

  const firstTimes = [
    cloudPlayTime(a?.firstPlayedAt),
    cloudPlayTime(b?.firstPlayedAt),
    events[0] || 0
  ].filter(Boolean);

  const lastTimes = [
    cloudPlayTime(a?.lastPlayedAt),
    cloudPlayTime(b?.lastPlayedAt),
    events[events.length - 1] || 0
  ].filter(Boolean);

  return {
    count: Math.max(Number(a?.count) || 0, Number(b?.count) || 0, events.length),
    firstPlayedAt: firstTimes.length ? new Date(Math.min(...firstTimes)).toISOString() : null,
    lastPlayedAt: lastTimes.length ? new Date(Math.max(...lastTimes)).toISOString() : null,
    events
  };
};

const cloudPlayHasPending = (localStats, remoteStats) => {
  const remoteEvents = new Set(cloudPlayEvents(remoteStats));
  if (cloudPlayEvents(localStats).some((time) => !remoteEvents.has(time))) return true;
  return (Number(localStats?.count) || 0) > (Number(remoteStats?.count) || 0);
};

const schedulePlaySync = (delay = 900) => {
  if (!waCloud.playsReady) return;
  if (waCloud.playTimer) window.clearTimeout(waCloud.playTimer);
  waCloud.playTimer = window.setTimeout(() => {
    waCloud.playTimer = 0;
    flushPlaySync();
  }, Math.max(0, Number(delay) || 0));
};

const queuePlaySync = (id) => {
  if (!waCloud.playsReady) return;
  const trackId = Number(id);
  if (!Number.isFinite(trackId)) return;
  waCloud.pendingPlayTracks.add(trackId);
  schedulePlaySync();
};

const flushPlaySync = async ({ keepalive = false } = {}) => {
  if (!state.user?.id || !waCloud.playsReady || !waCloud.pendingPlayTracks.size) return;
  if (waCloud.sendingPlays) {
    schedulePlaySync(400);
    return;
  }

  const ids = Array.from(waCloud.pendingPlayTracks).slice(0, WA_CLOUD_PLAY_BATCH);
  const plays = {};

  ids.forEach((id) => {
    const stats = state.plays?.[String(id)];
    if (stats) plays[id] = stats;
  });

  if (!Object.keys(plays).length) {
    ids.forEach((id) => waCloud.pendingPlayTracks.delete(id));
    return;
  }

  waCloud.sendingPlays = true;
  let failed = false;

  try {
    await api("/wavernote/plays", {
      method: "PUT",
      body: { plays },
      keepalive
    });
    ids.forEach((id) => waCloud.pendingPlayTracks.delete(id));
    if (waCloud.pendingPlayTracks.size) schedulePlaySync(220);
  } catch (err) {
    failed = true;

    if (err.status === 404) {
      waCloud.playsReady = false;
      return;
    }

    if (err.status === 401 || navigator.onLine === false) return;

    if (waCloud.retryPlayTimer) window.clearTimeout(waCloud.retryPlayTimer);
    waCloud.retryPlayTimer = window.setTimeout(() => flushPlaySync(), 5000);
  } finally {
    waCloud.sendingPlays = false;
  }

  // Si durante el envío entró otra reproducción, el temporizador la recoge.
  if (!failed && waCloud.pendingPlayTracks.size) schedulePlaySync(220);
};

/* ------------------------------------------------------------
   Restauración de la cuenta
   ------------------------------------------------------------ */

const normalizeCloudRoute = (raw) => {
  if (!raw || typeof raw !== "object") return null;

  const view = String(raw.view || "");
  if (view === "home") return { view: "home" };
  if (["trends", "recommendations", "catalog", "library", "settings"].includes(view)) return { view };

  if (view === "search") {
    const q = String(raw.q || "").slice(0, 160);
    return q ? { view: "search", q } : null;
  }

  if (view === "album") {
    const id = String(raw.id || "");
    return id && allAlbums().some((album) => album.id === id) ? { view, id } : null;
  }

  if (view === "playlist") {
    const id = String(raw.id || "");
    return id && playlistById(id) ? { view, id } : null;
  }

  return null;
};

const readLocalCloudSnapshot = () => {
  const local = readCloudLocal() || {};
  const localSettings =
    local.settings && typeof local.settings === "object" && !Array.isArray(local.settings)
      ? local.settings
      : { ...cloudSettingsSnapshot(), route: { view: "home" } };
  const localPlayback =
    local.playback && typeof local.playback === "object" && !Array.isArray(local.playback)
      ? local.playback
      : null;
  const localRecent = Array.isArray(local.recent)
    ? local.recent.map(Number).filter(Number.isFinite)
    : state.recent.slice();

  return { local, localSettings, localPlayback, localRecent };
};

// Antes de tocar la red: la sesión, la cola y las preferencias guardadas en
// este dispositivo ya alcanzan para pintar la app.
const applyCloudLocal = () => {
  const { localSettings, localPlayback, localRecent } = readLocalCloudSnapshot();
  waCloud.restore = {
    settings: localSettings,
    playback: localPlayback,
    recent: localRecent
  };
  waCloud.restoreRoute = normalizeCloudRoute(localSettings?.route);
  return waCloud.restore;
};

const loadCloudData = async () => {
  if (!state.user?.id || waCloud.hydrated) return;

  const { localSettings, localPlayback, localRecent } = readLocalCloudSnapshot();

  const [stateResult, playsResult] = await Promise.allSettled([
    api("/wavernote/state"),
    api("/wavernote/plays")
  ]);

  let remoteState = null;
  let stateError = null;
  if (stateResult.status === "fulfilled") {
    const data = stateResult.value?.state;
    remoteState = data && typeof data === "object" && !Array.isArray(data) ? data : null;
  } else {
    stateError = stateResult.reason;
  }

  let remotePlays = null;
  if (playsResult.status === "fulfilled") {
    const data = playsResult.value?.plays;
    remotePlays = data && typeof data === "object" && !Array.isArray(data) ? data : {};
  }

  // Reproducciones: gana la unión de ambos historiales. Lo que quedó solo
  // en este dispositivo se empuja al servidor en segundo plano.
  if (remotePlays) {
    const merged = {};
    const keys = new Set([...Object.keys(remotePlays), ...Object.keys(state.plays || {})]);

    keys.forEach((key) => {
      const trackId = Number(key);
      if (!state.trackById.has(trackId)) return;

      const remoteStats = remotePlays[key] || null;
      const localStats = state.plays?.[key] || null;
      const stats = mergeCloudPlayStats(remoteStats, localStats);
      if (!stats.count && !stats.events.length) return;

      merged[key] = stats;
      if (localStats && cloudPlayHasPending(localStats, remoteStats)) {
        waCloud.pendingPlayTracks.add(trackId);
      }
    });

    state.plays = merged;
    writeJSON(playsStorageKey(), merged);
    waCloud.playsReady = true;
    // Lo que llegó de otros dispositivos también puede cambiar el primer
    // puesto de un sector de tendencias.
    window.WaverNoteNotifications?.checkTrends?.();
  }

  const remoteSettings =
    remoteState?.settings && typeof remoteState.settings === "object" && !Array.isArray(remoteState.settings)
      ? remoteState.settings
      : null;
  const remotePlayback =
    remoteState?.playback && typeof remoteState.playback === "object" && !Array.isArray(remoteState.playback)
      ? remoteState.playback
      : null;
  const remoteRecent = Array.isArray(remoteState?.recent) ? remoteState.recent : null;

  // El servidor puede haberse quedado atrás si la app se cerró de golpe:
  // se usa la copia más reciente entre el caché local y la cuenta.
  const localPlaybackAt = Math.max(0, Number(localPlayback?.savedAt) || 0);
  const remotePlaybackAt = Math.max(0, Number(remotePlayback?.savedAt) || 0);
  const useLocalPlayback = Boolean(
    localPlayback && (!remotePlayback || localPlaybackAt > remotePlaybackAt)
  );

  waCloud.restore = {
    settings: remoteSettings || localSettings,
    playback: useLocalPlayback ? localPlayback : remotePlayback,
    recent: remoteRecent || localRecent
  };
  waCloud.restoreRoute = normalizeCloudRoute(
    remoteSettings?.route || localSettings?.route
  );

  waCloud.remoteMissing.clear();
  if (!remoteSettings) waCloud.remoteMissing.add("settings");
  if (useLocalPlayback) waCloud.remoteMissing.add("playback");
  if (!remoteRecent && localRecent.length) waCloud.remoteMissing.add("recent");

  // Si la consulta falló por red, se conserva el caché local y no se
  // intenta pisar el servidor hasta la próxima apertura.
  waCloud.stateReady = !stateError;
  waCloud.hydrated = true;

  if (waCloud.pendingPlayTracks.size) schedulePlaySync(1200);
};

const applyCloudRestore = () => {
  const restore = waCloud.restore;
  if (!restore) return false;

  const settings =
    restore.settings && typeof restore.settings === "object" && !Array.isArray(restore.settings)
      ? restore.settings
      : {};

  const volume = Number(settings.volume);
  if (Number.isFinite(volume)) state.volume = clamp(volume, 0, 1);
  if (typeof settings.muted === "boolean") state.muted = settings.muted;
  if (typeof settings.fadeTracks === "boolean") {
    state.fadeTracks = settings.fadeTracks;
    writeJSON(STORAGE.fadeTracks, state.fadeTracks);
  }
  if (typeof settings.normalize === "boolean") {
    state.normalize = settings.normalize;
    writeJSON(STORAGE.normalize, state.normalize);
  }
  if (typeof settings.offlineWifiOnly === "boolean") {
    state.offlineWifiOnly = settings.offlineWifiOnly;
    writeJSON(STORAGE.offlineWifiOnly, state.offlineWifiOnly);
  }
  if (typeof settings.shuffle === "boolean") state.shuffle = settings.shuffle;
  if (["off", "all", "one"].includes(settings.repeat)) state.repeat = settings.repeat;
  if (["songs", "most-played", "albums", "playlists", "pending"].includes(settings.libraryTab)) {
    state.libraryTab = settings.libraryTab;
  }
  if (["artist", "genre"].includes(settings.catalogTab)) state.catalogTab = settings.catalogTab;
  if (["now", "queue", "lyrics"].includes(settings.npTab)) state.npTab = settings.npTab;
  if (typeof settings.nextCardTiming === "string") {
    state.nextCardTiming = normalizeNextCardTiming(settings.nextCardTiming);
    writeJSON(STORAGE.nextCard, state.nextCardTiming);
  }
  if (typeof settings.seekStep === "string" || typeof settings.seekStep === "number") {
    state.seekStep = normalizeSeekStep(settings.seekStep);
    writeJSON(STORAGE.seekStep, state.seekStep);
  }
  if (typeof settings.openNowPlayingOnSelect === "boolean") {
    state.openNowPlayingOnSelect = settings.openNowPlayingOnSelect;
    writeJSON(STORAGE.openNowOnSelect, state.openNowPlayingOnSelect);
  }
  if (typeof settings.audioOutput === "string") {
    state.audioOutput = normalizeAudioOutput(settings.audioOutput);
    writeJSON(STORAGE.audioOutput, state.audioOutput);
  }
  if (typeof settings.theme === "string") {
    state.theme = normalizeTheme(settings.theme);
    writeJSON(STORAGE.theme, state.theme);
    applyTheme();
  }
  if (typeof settings.autoQueue === "string") {
    state.autoQueue = normalizeAutoQueue(settings.autoQueue);
    writeJSON(STORAGE.autoQueue, state.autoQueue);
  }
  if (typeof settings.librarySort === "string") {
    state.librarySort = normalizeLibrarySort(settings.librarySort);
    writeJSON(STORAGE.librarySort, state.librarySort);
  }
  if (Array.isArray(settings.randomExcluded)) {
    state.randomExcluded = new Set(normalizeRandomExcluded(settings.randomExcluded));
    writeJSON(STORAGE.randomExcluded, [...state.randomExcluded]);
  }
  if (typeof applyTrendSettings === "function") applyTrendSettings(settings);

  const playback =
    restore.playback && typeof restore.playback === "object" && !Array.isArray(restore.playback)
      ? restore.playback
      : null;

  if (playback) {
    const queue = Array.isArray(playback.queue)
      ? playback.queue.map(Number).filter((id) => state.trackById.has(id))
      : [];

    if (queue.length) {
      let index = Number(playback.queueIndex);
      if (!Number.isInteger(index) || index < 0 || index >= queue.length) index = 0;

      let currentId = Number(playback.currentTrackId);
      if (!state.trackById.has(currentId)) currentId = queue[index] || null;

      const currentIndex = currentId ? queue.indexOf(currentId) : -1;
      if (currentIndex >= 0) index = currentIndex;

      state.queue = queue;
      state.queueIndex = index;
      state.currentTrackId = currentId;

      const track = trackById(currentId);
      state.duration = Number(track?.duration) || 0;

      const position = Math.max(0, Number(playback.currentTime) || 0);
      state.currentTime =
        state.duration > 0 ? clamp(position, 0, state.duration) : position;

      // El guardado de posición es más frecuente que el de la cola: si es
      // más nuevo y corresponde a la misma canción, se retoma ese punto.
      const localPosition = readCloudPosition();
      const localPositionAt = Math.max(0, Number(localPosition?.savedAt) || 0);
      if (
        localPositionAt > Math.max(0, Number(playback.savedAt) || 0) &&
        Number(localPosition.trackId) === Number(state.currentTrackId) &&
        Number(localPosition.queueIndex) === Number(state.queueIndex)
      ) {
        const precise = Math.max(0, Number(localPosition.currentTime) || 0);
        state.currentTime =
          state.duration > 0 ? clamp(precise, 0, state.duration) : precise;
      }

      state.baseQueue = Array.isArray(playback.baseQueue)
        ? playback.baseQueue.map(Number).filter((id) => state.trackById.has(id))
        : null;
      state.isPlaying = false;
    }
  }

  const recent = Array.isArray(restore.recent)
    ? restore.recent.map(Number).filter((id) => state.trackById.has(id)).slice(0, 24)
    : null;

  if (recent) {
    state.recent = recent;
    const userId = Number(state.user?.id) || 0;
    if (userId) writeJSON(`${STORAGE.recentPrefix}${userId}`, state.recent);
  }

  if (waCloud.restoreRoute) {
    state.route = waCloud.restoreRoute;
    state.history = [waCloud.restoreRoute];
    state.historyIndex = 0;

    if (waCloud.restoreRoute.view === "search") {
      state.search = waCloud.restoreRoute.q || "";
      const input = $("#searchInput");
      if (input) input.value = state.search;
      updateSearchChrome();
    }
  }

  // Deja el caché local alineado con la sesión restaurada, para que un
  // siguiente cierre forzado no vuelva a una copia vieja.
  if (playback) {
    persistCloudLocal();
    persistPlaybackPosition();
  }

  return true;
};

const pushCloudFallbacks = () => {
  if (!waCloud.stateReady || !waCloud.remoteMissing.size) return;
  waCloud.remoteMissing.forEach((section) => scheduleCloudSync(section, 0));
  waCloud.remoteMissing.clear();
};

const resetCloudSync = () => {
  waCloud.timers.forEach((timer) => window.clearTimeout(timer));
  waCloud.timers.clear();
  if (waCloud.playTimer) window.clearTimeout(waCloud.playTimer);
  if (waCloud.retryPlayTimer) window.clearTimeout(waCloud.retryPlayTimer);

  waCloud.stateReady = false;
  waCloud.playsReady = false;
  waCloud.hydrated = false;
  waCloud.restore = null;
  waCloud.restoreRoute = null;
  waCloud.remoteMissing.clear();
  waCloud.dirty.clear();
  waCloud.pendingPlayTracks.clear();
  waCloud.sendingState = false;
  waCloud.sendingPlays = false;
  waCloud.playTimer = 0;
  waCloud.retryPlayTimer = 0;
  waCloud.retryDelay = 1500;
};

/* ------------------------------------------------------------
   Cambios sin conexión
   ------------------------------------------------------------ */

const pendingMutationKey = () => `wavernote.pending.v1.${Number(state.user?.id) || 0}`;

const readPendingMutations = () => {
  const list = readJSON(pendingMutationKey(), []);
  return Array.isArray(list) ? list.filter((item) => item && item.type) : [];
};

const writePendingMutations = (list) => {
  writeJSON(pendingMutationKey(), list.slice(-500));
  updateMutationBadge();
};

let mutationBadgeToken = 0;

const updateMutationBadge = () => {
  const badge = $("#syncBadge");
  if (!badge) return;

  const token = ++mutationBadgeToken;
  const count = readPendingMutations().length;
  const uploads =
    typeof waOffline?.pendingUploadCount === "function"
      ? waOffline.pendingUploadCount()
      : Promise.resolve(0);

  Promise.resolve(uploads)
    .catch(() => 0)
    .then((pendingUploads) => {
      if (token !== mutationBadgeToken) return;
      const total = count + Number(pendingUploads || 0);
      badge.hidden = total === 0;
      const label = $("#syncCount");
      if (label) label.textContent = String(total);
      badge.title = total
        ? `${total} ${total === 1 ? "cambio guardado" : "cambios guardados"} en este dispositivo. Tocá para verlos.`
        : "";
    });
};

const mergePendingMutation = (list, mutation) => {
  const next = list.filter((item) => {
    if (["like", "unlike"].includes(mutation.type) && ["like", "unlike"].includes(item.type)) {
      return Number(item.trackId) !== Number(mutation.trackId);
    }
    if (
      ["playlist-add", "playlist-remove"].includes(mutation.type) &&
      ["playlist-add", "playlist-remove"].includes(item.type)
    ) {
      return !(
        Number(item.playlistId) === Number(mutation.playlistId) &&
        Number(item.trackId) === Number(mutation.trackId)
      );
    }
    if (mutation.type === "playlist-order" && item.type === "playlist-order") {
      return Number(item.playlistId) !== Number(mutation.playlistId);
    }
    if (mutation.type === "track-update" && item.type === "track-update") {
      return Number(item.trackId) !== Number(mutation.trackId);
    }
    if (mutation.type === "album-update" && item.type === "album-update") {
      return (
        item.currentAlbum !== mutation.currentAlbum ||
        String(item.currentAlbumArtist || "") !== String(mutation.currentAlbumArtist || "")
      );
    }
    return true;
  });

  // Ediciones sucesivas del mismo elemento se combinan en una sola.
  if (mutation.type === "track-update") {
    const previous = list.find(
      (item) => item.type === "track-update" && Number(item.trackId) === Number(mutation.trackId)
    );
    if (previous) mutation = { ...previous, ...mutation, fields: { ...previous.fields, ...mutation.fields } };
  }
  if (mutation.type === "album-update") {
    const previous = list.find(
      (item) =>
        item.type === "album-update" &&
        item.currentAlbum === mutation.currentAlbum &&
        String(item.currentAlbumArtist || "") === String(mutation.currentAlbumArtist || "")
    );
    if (previous) mutation = { ...previous, ...mutation, fields: { ...previous.fields, ...mutation.fields } };
  }

  next.push({ ...mutation, at: Date.now() });
  return next;
};

const queueMutation = (mutation) => {
  if (!mutation?.type) return;
  const list = readPendingMutations();
  writePendingMutations(mergePendingMutation(list, mutation));
  invalidateLibraryEtag();
  if (typeof persistLibraryCache === "function") persistLibraryCache();
  if (navigator.onLine !== false) window.setTimeout(() => void replayMutations(), 1500);
};

const sendPendingMutation = async (mutation) => {
  switch (mutation.type) {
    case "like":
      await api(`/wavernote/tracks/${mutation.trackId}/like`, { method: "POST" });
      break;
    case "unlike":
      await api(`/wavernote/tracks/${mutation.trackId}/like`, { method: "DELETE" });
      break;
    case "playlist-add":
      await api(`/wavernote/playlists/${mutation.playlistId}/tracks`, {
        method: "POST",
        body: { trackId: Number(mutation.trackId) }
      });
      break;
    case "playlist-remove":
      await api(`/wavernote/playlists/${mutation.playlistId}/tracks/${mutation.trackId}`, {
        method: "DELETE"
      });
      break;
    case "playlist-order":
      await api(`/wavernote/playlists/${mutation.playlistId}/order`, {
        method: "PUT",
        body: { trackIds: mutation.trackIds.map(Number) }
      });
      break;
    case "track-update":
      await api(`/wavernote/tracks/${mutation.trackId}`, {
        method: "PATCH",
        body: mutation.fields
      });
      break;
    case "album-update":
      await api("/wavernote/albums", { method: "PATCH", body: mutation.fields });
      break;
    default:
      break;
  }
};

let mutationReplay = null;

const replayMutations = async ({ quiet = false } = {}) => {
  if (mutationReplay) return mutationReplay;
  if (!navigator.onLine) {
    updateMutationBadge();
    return null;
  }

  const snapshot = readPendingMutations();
  if (!snapshot.length) {
    updateMutationBadge();
    return null;
  }

  mutationReplay = (async () => {
    let remaining = snapshot.slice();
    let completed = 0;
    let dropped = 0;

    for (const mutation of snapshot) {
      try {
        await sendPendingMutation(mutation);
        completed += 1;
      } catch (err) {
        if (isOfflineError(err)) break;
        // Un 4xx ya no se puede resolver reintentando (canción borrada,
        // playlist eliminada): se descarta para no trabar el resto.
        dropped += 1;
      }
      remaining = remaining.filter((item) => item !== mutation);
      writePendingMutations(remaining);
    }

    updateMutationBadge();

    if (completed) {
      invalidateLibraryEtag();
      try {
        await refreshLibrary({ silent: true, retry: true });
      } catch (err) {
        /* al volver la conexión se reintenta */
      }
      renderSidebarPlaylists();
      renderView({ resetScroll: false });
      updateNowPlaying();
      updateHighlights();
      if (typeof scheduleCloudSync === "function") {
        scheduleCloudSync("settings");
        scheduleCloudSync("playback");
      }
      if (!quiet) {
        toast(`${completed} ${completed === 1 ? "cambio subido" : "cambios subidos"}.`);
      }
    }

    if (dropped && !quiet) {
      toast(`${dropped} ${dropped === 1 ? "cambio" : "cambios"} no se pudo aplicar y se descartó.`, "error");
    }

    return { completed, dropped, remaining: remaining.length };
  })();

  try {
    return await mutationReplay;
  } finally {
    mutationReplay = null;
    updateMutationBadge();
  }
};

/* ------------------------------------------------------------
   Cierre de la app y reconexión
   ------------------------------------------------------------ */

const flushCloudNow = () => {
  persistCloudLocal();
  if (waCloud.stateReady) flushCloudSync({ keepalive: true });
  if (waCloud.playsReady) flushPlaySync({ keepalive: true });
};

window.addEventListener("pagehide", flushCloudNow);
window.addEventListener("beforeunload", flushCloudNow);
window.addEventListener("online", () => {
  flushCloudSync();
  flushPlaySync();
  window.setTimeout(async () => {
    await replayMutations({ quiet: true });
    if (typeof replayPendingUploads === "function") await replayPendingUploads({ quiet: true });
  }, 1200);
});
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden") flushCloudNow();
});
