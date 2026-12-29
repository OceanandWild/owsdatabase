/* ============================================================
   WaverNote · interacción
   Sesión Surface, subidas, playlists, modales y arranque real.
   ============================================================ */

const searchInput = $("#searchInput");
const scrim = $("#scrim");
const authGate = $("#authGate");
const bootGate = $("#bootGate");
const bootTitleEl = $("#bootTitle");
const bootHintEl = $("#bootHint");
const authForm = $("#authForm");
const authErrorEl = $("#authError");
const authSubmit = $("#authSubmit");
const modal = $("#modal");
const modalBody = $("#modalBody");
const modalTitle = $("#modalTitle");
const modalEyebrow = $("#modalEyebrow");

let authMode = "login";
let pendingFiles = [];
let uploadPrefill = null;

// El loader de arranque se queda visible hasta que la sesión anterior termina
// de resolverse. El mínimo evita que aparezca y desaparezca en un parpadeo.
const BOOT_MIN_MS = 900;
const bootStartedAt = performance.now();

const SCAN_CONSENT_KEY = "wavernote.scanConsent.v1";
const SCAN_FILE_LIMIT = 400;
// En Android el WebView no entiende `webkitdirectory` ni tiene File System
// Access: el selector se abría y no devolvía nada. Ahí se eligen canciones
// con el selector del sistema (SAF), que no pide permisos y presta solo los
// archivos elegidos.
const IS_ANDROID = /Android/i.test(navigator.userAgent || "");
const AUDIO_ACCEPT = "audio/*,.mp3,.wav,.ogg,.m4a,.aac,.flac,.opus,.webm";
const VIDEO_ACCEPT = "video/mp4,video/quicktime,video/webm,.mp4,.m4v,.mov,.webm";
const MAX_AUDIO_BYTES = 50 * 1024 * 1024;

let uploadMode = "manual";
let scanItems = [];
let scanPhase = "gate";
let scanFolder = "";
let scanTruncated = false;
let scanRunId = 0;
let scanCoverUrls = [];
let pendingCoverPreviewUrl = "";
// Imagen elegida para la portada de la subida manual. Se guarda aparte del
// input para que también funcione al arrastrarla desde el explorador.
let pendingUploadCoverFile = null;
let pendingVideoCover = null;
let pendingVideoCoverUrl = "";
let pendingVideoCoverKey = "";
let pendingVideoCoverLoading = false;
let pendingVideoCoverSource = "";
let pendingVideoMeta = null;
let pendingVideoAutoFields = {};
let videoCoverRunId = 0;
let scanConsent = readJSON(SCAN_CONSENT_KEY, null);

// Canciones que había en la biblioteca antes de la última subida: sirve para
// saber cuáles son las nuevas al refrescar la biblioteca.
let uploadBaselineIds = new Set();
// Canciones agregadas en la última subida, para el modal de "¿las reproduzco?".
let addedTrackIds = [];

// Cuántas portadas se muestran en el modal de canciones agregadas. Si hay
// más, se agrega una miniatura en silueta con el resto.
const ADDED_PREVIEW_LIMIT = 3;

const isOverlay = () => window.matchMedia("(max-width: 1279px)").matches;

const friendlyError = (err) => {
  const message = String(err?.message || "").trim();
  if (!message || /failed to fetch|networkerror|load failed/i.test(message)) {
    return "No se pudo conectar con el servidor. Revisá tu conexión.";
  }
  return message;
};

/* ------------------------------------------------------------
   Sesión y datos de usuario
   ------------------------------------------------------------ */

const renderUserUI = () => {
  const user = state.user;
  const username = user?.username || "Tu cuenta";
  const initial = username.charAt(0).toUpperCase() || "W";

  const sideAvatar = $("#sideAvatar");
  const topAvatar = $("#topAvatar");
  const sideUsername = $("#sideUsername");
  const topUsername = $("#topUsername");
  const sideUserSub = $("#sideUserSub");

  if (sideAvatar) sideAvatar.textContent = initial;
  if (topAvatar) topAvatar.textContent = initial;
  if (sideUsername) sideUsername.textContent = username;
  if (topUsername) topUsername.textContent = user ? `@${username}` : username;
  if (sideUserSub) sideUserSub.textContent = user ? "Cuenta Surface" : "Sin sesión";
};

// El cartel de la cabecera aparece cuando la app está usando la copia
// guardada (no hay red o el servidor no respondió). El texto distingue los
// dos casos: «Sin conexión» a secas se confundía con no tener internet.
const updateOfflineUI = () => {
  const offline = Boolean(state.offline);
  const noNetwork = offline && navigator.onLine === false;
  const badge = $("#offlineBadge");

  if (badge) {
    badge.hidden = !offline;
    badge.dataset.mode = noNetwork ? "network" : "cache";
    const label = badge.querySelector("span");
    if (label) label.textContent = noNetwork ? "Sin internet" : "Copia guardada";
    badge.title = noNetwork
      ? "No hay conexión a internet: estás escuchando la copia guardada en este dispositivo."
      : "Tu internet funciona, pero no se pudo conectar con el servidor de WaverNote. Estás viendo la copia guardada; se actualiza sola al reconectar.";
  }

  document.documentElement.classList.toggle("is-offline", offline);
  return offline;
};

const formatDataSize = (bytes) => {
  const value = Math.max(0, Number(bytes) || 0);
  if (value < 1024 * 1024) return `${Math.round(value / 1024)} KB`;
  if (value < 1024 * 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GB`;
};

const renderSidebarPlaylists = () => {
  const nav = $("#playlistNav");
  if (!nav) return;

  if (!state.playlists.length) {
    nav.innerHTML = `<p class="side-empty">Todavía no hay playlists.</p>`;
    return;
  }

  nav.innerHTML = state.playlists
    .map(
      (playlist) => `<button class="side-playlist" data-action="open-playlist" data-id="${playlist.id}" title="${escapeHTML(playlist.name)}">
        <span class="side-playlist__art">${coverHTML(playlistCover(playlist))}</span>
        <span class="side-playlist__name">${escapeHTML(playlist.name)}</span>
      </button>`
    )
    .join("");
};

const setBootMessage = (title, hint = "") => {
  if (bootTitleEl) bootTitleEl.textContent = title;
  if (bootHintEl) bootHintEl.textContent = hint;
};

const bootWait = (ms) => new Promise((resolve) => window.setTimeout(resolve, ms));

let bootHidePromise = null;
let bootHideResolve = null;
let bootHideTimer = 0;

const finishBootHide = () => {
  window.clearTimeout(bootHideTimer);
  if (bootGate) bootGate.hidden = true;
  if (bootHideResolve) {
    bootHideResolve();
    bootHideResolve = null;
  }
};

const hideBoot = (immediate = false) => {
  if (!bootGate || bootGate.hidden) return Promise.resolve();

  bootGate.setAttribute("aria-busy", "false");
  bootGate.setAttribute("aria-hidden", "true");
  bootGate.classList.add("is-done");

  // Al entrar desde el formulario, el loader ya cumplió su función: se retira
  // en el acto para que su mensaje no quede flotando sobre la app.
  if (immediate) {
    finishBootHide();
    bootHidePromise = Promise.resolve();
    return bootHidePromise;
  }

  if (bootHidePromise) return bootHidePromise;

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  bootHidePromise = new Promise((resolve) => {
    bootHideResolve = resolve;
    bootHideTimer = window.setTimeout(finishBootHide, reduced ? 0 : 380);
  });
  return bootHidePromise;
};

// Si la sesión se resuelve muy rápido, el loader se queda un instante para que
// el cambio no parezca un error de carga.
const settleBoot = async () => {
  if (!bootGate || bootGate.hidden || bootGate.classList.contains("is-done")) return;
  const remaining = BOOT_MIN_MS - (performance.now() - bootStartedAt);
  if (remaining > 0) await bootWait(remaining);
};

const showAuth = (mode = "login") => {
  hideBoot();
  window.WaverNoteWatched?.stop();
  window.WaverNoteNotifications?.stop();
  setAuthMode(mode);
  authGate.hidden = false;
  authGate.removeAttribute("aria-hidden");
  $("#app")?.setAttribute("aria-hidden", "true");
  requestAnimationFrame(() => $("#authUser")?.focus({ preventScroll: true }));
};

const hideAuth = () => {
  const fromForm = !authGate.hidden;
  authGate.hidden = true;
  authGate.setAttribute("aria-hidden", "true");
  $("#app")?.removeAttribute("aria-hidden");
  hideBoot(fromForm);
};

const setAuthError = (message) => {
  if (!authErrorEl) return;
  authErrorEl.textContent = message || "";
  authErrorEl.classList.toggle("is-visible", Boolean(message));
};

const setAuthMode = (mode) => {
  authMode = mode === "register" ? "register" : "login";
  const isRegister = authMode === "register";

  $$(".auth__tab").forEach((tab) => {
    const active = tab.dataset.authTab === authMode;
    tab.classList.toggle("is-active", active);
    tab.setAttribute("aria-selected", String(active));
  });

  if (authSubmit) {
    const label = authSubmit.querySelector("span");
    if (label) label.textContent = isRegister ? "Crear cuenta" : "Entrar";
    authSubmit.disabled = false;
  }

  const pass = $("#authPass");
  if (pass) pass.setAttribute("autocomplete", isRegister ? "new-password" : "current-password");

  const hint = $("#authHint");
  if (hint) {
    hint.textContent = isRegister
      ? "Se crea una cuenta nueva en Surface. Si ya tenés una, entrá desde la pestaña de al lado."
      : "Usá tu cuenta de Surface. Si todavía no tenés una, creala desde la pestaña de al lado.";
  }

  setAuthError("");
};

const setAuthBusy = (busy, label = "Conectando…") => {
  if (!authSubmit) return;
  authSubmit.disabled = busy;
  const span = authSubmit.querySelector("span");
  if (span) span.textContent = busy ? label : authMode === "register" ? "Crear cuenta" : "Entrar";
};

const enterApp = async (user) => {
  // saveSession completa el id desde el token si la API no lo devuelve.
  state.user = saveSession(getToken(), user || getStoredUser());

  // Descargas y copia de la biblioteca del usuario. Se cargan antes de
  // pedir datos para que el primer render ya sepa qué está disponible.
  await waOffline.init(state.user?.id);

  // Primer render con lo que ya está en el dispositivo: la red se consulta
  // después, sin dejar la pantalla de carga esperando al servidor.
  const cachedLibrary = await waOffline.readLibrary(state.user?.id);
  if (cachedLibrary) applyLibraryPayload(cachedLibrary);
  updateMutationBadge();
  applyCloudLocal();
  if (cachedLibrary && !navigator.onLine) state.offline = true;

  await settleBoot();
  state.ready = true;
  window.WNRecap?.attachUser(state.user);
  window.WaverNoteNotifications?.start(state.user);
  hideAuth();
  window.WaverNoteWatched?.start();
  renderUserUI();
  renderSidebarPlaylists();
  updateOfflineUI();
  resetNavigation();
  applyCloudRestore();
  setNpTab(state.npTab, { persist: false });

  engine.setVolume(state.volume);
  engine.setMuted(state.muted);
  engine.setOutputMode(state.audioOutput);
  updateSleepUI();

  pushCloudFallbacks();
  renderView();
  updateNowPlaying();
  updateVolumeUI();
  updateNavUI();
  setupMediaSession();
  startUiLoop();

  // La app ya está lista: el loader termina de irse antes de abrir avisos que
  // tapan la pantalla.
  await hideBoot();
  window.WaverNoteNotifications?.checkRecaps({ toast: true });
  void syncAfterBoot();
  // Si hay una actualización pendiente, su changelog se muestra solo una vez
  // por arranque: al entrar puede ser el momento de verlo.
  window.WaverNoteUpdater?.maybeShowChangelogModal();
  // Aviso semanal de artistas: se abre una sola vez y solo si hay vencidos.
  window.WaverNoteArtistReminder?.maybeShow();
  // Aviso semanal de canciones que hace tiempo no suenan.
  window.WaverNoteListenReminder?.maybeShow();
};

// Revalida la biblioteca y la cuenta sin bloquear el arranque. Si el usuario
// ya se movió de la pantalla inicial, no se le cambia la ruta ni la cola.
let uploadReplay = null;

const replayPendingUploads = async ({ refresh = true, quiet = false } = {}) => {
  if (uploadReplay) return uploadReplay;
  if (!navigator.onLine) return null;
  if (offlineWifiOnlyBlocked()) return null;

  uploadReplay = (async () => {
    const items = await waOffline.pendingUploads();
    let done = 0;
    let failed = 0;

    for (const item of items) {
      try {
        await uploadTrackFile({ file: item.file, cover: item.cover, fields: item.fields || {} });
        await waOffline.deleteUpload(item.id);
        done += 1;
      } catch (err) {
        if (isOfflineError(err)) break;
        await waOffline.deleteUpload(item.id).catch(() => {});
        failed += 1;
      }
    }

    if (done && refresh) {
      try {
        invalidateLibraryEtag();
        await refreshLibrary({ silent: true, retry: true });
        renderSidebarPlaylists();
        renderView({ resetScroll: false });
        updateNowPlaying();
      } catch (err) {
        /* se reintenta en el próximo arranque */
      }
    }

    if (!quiet) {
      if (done) toast(`${plural(done, "canción subida", "canciones subidas")}.`);
      if (failed) toast(`${plural(failed, "archivo no se pudo subir", "archivos no se pudieron subir")}.`, "error");
    }

    return { done, failed };
  })().finally(() => {
    uploadReplay = null;
    updateMutationBadge();
  });

  return uploadReplay;
};

const syncAfterBoot = async () => {
  const initialRoute = state.route.view;
  const initialTrackId = state.currentTrackId;
  let failed = false;

  // Primero se suben los cambios hechos sin conexión; después se revalida la
  // biblioteca para que la copia local y el servidor queden iguales.
  try {
    await replayMutations({ quiet: true });
    await replayPendingUploads({ quiet: true, refresh: false });
  } catch (err) {
    /* se reintenta al volver la conexión */
  }

  try {
    await refreshLibrary();
  } catch (err) {
    if (err.status === 401) {
      clearSession();
      state.ready = false;
      window.WaverNoteWatched?.stop();
      engine.pause();
      showAuth("login");
      setAuthError("Tu sesión expiró. Entrá de nuevo con tu cuenta Surface.");
      return;
    }
    failed = true;
    state.offline = isOfflineError(err) || state.offline;
    if (!state.tracks.length) toast(friendlyError(err), "error");
  }

  try {
    await loadCloudData();
  } catch (err) {
    /* la copia local ya está aplicada */
  }

  window.WaverNoteNotifications?.checkRecaps({ toast: true });

  const stillAtStart =
    initialRoute === "home" &&
    state.route.view === "home" &&
    state.historyIndex === 0 &&
    !initialTrackId &&
    !state.currentTrackId;
  if (stillAtStart) {
    applyCloudRestore();
    setNpTab(state.npTab, { persist: false });
    engine.setVolume(state.volume);
    engine.setMuted(state.muted);
    engine.setOutputMode(state.audioOutput);
    updateVolumeUI();
  }

  if (failed && !state.offline) state.offline = true;
  renderSidebarPlaylists();
  updateOfflineUI();
  renderView({ resetScroll: false });
  updateNowPlaying();
  updateNavUI();
};

const bootAuth = async () => {
  const token = getToken();
  if (!token) {
    setBootMessage("No hay una sesión guardada", "Te llevamos al acceso.");
    await bootWait(900);
    showAuth("login");
    return;
  }

  const stored = getStoredUser();
  // El id también puede venir en el token aunque el usuario guardado sea viejo
  // (sesiones creadas antes de 1.2.5), así no se pierden las descargas.
  const storedUser = {
    id: resolveUserId(stored, token),
    username: stored?.username || ""
  };

  setBootMessage(
    "Recuperando tu sesión",
    storedUser.username
      ? `Buscando la cuenta @${storedUser.username}.`
      : "Buscando tu cuenta de Surface."
  );

  // Arranque optimista: con una sesión guardada y vigente no se espera la
  // red para entrar. El servidor puede estar dormido (Render) y tardar
  // minutos en despertar, y ese tiempo no debería quedar en la pantalla
  // de carga: enterApp abre con la biblioteca guardada y syncAfterBoot
  // revalida en segundo plano. La sesión se valida igual, sin bloquear.
  const storedSessionUsable =
    storedUser.id && (typeof tokenHasExpired !== "function" || !tokenHasExpired(token));
  if (storedSessionUsable) {
    try {
      await enterApp(storedUser);
    } catch (err) {
      // La apertura local falló: se sigue por la validación normal de abajo.
    }
    if (state.ready) {
      void validateSurfaceSession({ timeoutMs: 20000 })
        .then((session) => {
          if (!state.ready || !state.user) return;
          const checked = saveSession(session.token, session.user);
          if (Number(checked.id) !== Number(state.user.id)) return;
          state.user = checked;
          renderUserUI();
        })
        .catch((err) => {
          // Un 401 real sí cierra la sesión; un fallo de red no: la app ya
          // está abierta con la copia local y syncAfterBoot reintenta.
          if (err?.status !== 401 || !state.ready) return;
          clearSession();
          state.ready = false;
          window.WaverNoteWatched?.stop();
          engine.pause();
          showAuth("login");
          setAuthError("Tu sesión expiró. Entrá de nuevo con tu cuenta Surface.");
        });
      return;
    }
  }

  try {
    const session = await validateSurfaceSession();
    saveSession(session.token, session.user);
    setBootMessage("Recuperando tu sesión", "Cargando tu biblioteca y tus preferencias.");
    await enterApp(session.user);
  } catch (err) {
    // Si falla la red pero hay una sesión guardada, se entra igual con la
    // copia local. Un 401 real sí cierra la sesión.
    if (isOfflineError(err) && storedUser.id) {
      setBootMessage(
        "Entrando con tu copia guardada",
        "El servidor no respondió; tu biblioteca está en este dispositivo."
      );
      await enterApp(storedUser);
      if (state.ready) {
        toast("No pudimos conectar con el servidor: entraste con tu biblioteca guardada.");
      }
      return;
    }

    clearSession();
    if (err.status === 401) {
      setBootMessage("Tu sesión expiró", "Te llevamos al acceso para que entres de nuevo.");
      await bootWait(1200);
      showAuth("login");
      setAuthError("Tu sesión expiró. Entrá de nuevo con tu cuenta Surface.");
      return;
    }

    setBootMessage("No pudimos abrir tu sesión", "Revisá tu conexión e intentá de nuevo.");
    await bootWait(1000);
    showAuth("login");
    setAuthError(friendlyError(err));
  }
};

const doLogout = () => {
window.WNRecap?.detachUser();
  engine.stop();
  flushCloudNow();
  resetCloudSync();
  closeModal(true);
  closePanel();
  clearSession();
  waOffline.reset();

  state.user = null;
  state.ready = false;
  state.offline = false;
  state.tracks = [];
  state.playlists = [];
  state.liked = new Set();
  state.recent = [];
  state.plays = {};
  state.recommendations = null;
  state.queue = [];
  state.queueIndex = -1;
  state.currentTrackId = null;
  state.duration = 0;
  state.currentTime = 0;
  state.isPlaying = false;
  state.shuffle = false;
  state.repeat = "off";
  state.panelOpen = false;
  rebuildIndexes();

  authForm?.reset();
  renderUserUI();
  renderSidebarPlaylists();
  updateOfflineUI();
  resetNavigation();
  renderView();
  updateNowPlaying();
  updateVolumeUI();
  updateNavUI();
  showAuth("login");
  toast("Sesión cerrada");
};

/* ------------------------------------------------------------
   Modales
   ------------------------------------------------------------ */

const closeModal = (force = false) => {
  if (state.uploading && !force) {
    toast("Esperá a que terminen las subidas.");
    return;
  }
  if (state.savingOffline && !force) {
    toast("Esperá a que terminen las copias sin conexión.");
    return;
  }
  window.WaverNoteShuffleGuard?.dismiss();
  scanRunId += 1;
  releaseScanArtwork();
  modal.classList.remove("is-open");
  modal.setAttribute("aria-hidden", "true");
  document.body.classList.remove("modal-open");
  modalBody.innerHTML = "";
  const panel = modal.querySelector(".modal__panel");
  panel?.classList.remove("modal__panel--upload");
  // Si la hoja venía cerrándose con un gesto, el desplazamiento se limpia
  // cuando termina el fundido: si no, volvería a su lugar a mitad del cierre.
  window.setTimeout(() => {
    if (modal.classList.contains("is-open")) return;
    panel?.style.removeProperty("transform");
    panel?.style.removeProperty("transition");
  }, 240);

  // Si un aviso semanal quedó esperando detrás de otro modal, este es el
  // momento de mostrarlo.
  window.WaverNoteArtistReminder?.maybeShow();
  window.WaverNoteListenReminder?.maybeShow();
};

const openModal = ({ title, eyebrow = "WaverNote", body, focus = true }) => {
  modalTitle.textContent = title;
  modalEyebrow.textContent = eyebrow;
  modalBody.innerHTML = body;
  modal.classList.add("is-open");
  modal.setAttribute("aria-hidden", "false");
  document.body.classList.add("modal-open");
  modal.querySelector(".modal__panel")?.style.removeProperty("transform");

  if (!focus) return;

  requestAnimationFrame(() => {
    const target =
      modalBody.querySelector("[data-autofocus]") ||
      modalBody.querySelector("input:not([type='file']), button, select, textarea");
    target?.focus({ preventScroll: true });
  });
};

/* ------------------------------------------------------------
   Subida de música
   ------------------------------------------------------------ */

const formatBytes = (bytes) => {
  const size = Number(bytes) || 0;
  if (size <= 0) return "";
  if (size < 1024 * 1024) return `${Math.max(1, Math.round(size / 1024))} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
};

const releaseVideoCover = () => {
  videoCoverRunId += 1;
  pendingVideoCover = null;
  pendingVideoCoverSource = "";
  pendingVideoMeta = null;
  pendingVideoCoverKey = "";
  pendingVideoCoverLoading = false;

  if (pendingVideoCoverUrl) {
    try {
      URL.revokeObjectURL(pendingVideoCoverUrl);
    } catch (err) {
      /* noop */
    }
    pendingVideoCoverUrl = "";
  }
};

const VIDEO_FORM_FIELDS = [
  ["title", "#uploadTitle"],
  ["artist", "#uploadArtist"],
  ["album", "#uploadAlbum"],
  ["genre", "#uploadGenre"]
];

// Borra solo los valores que puso la app al leer el video. Si el usuario
// escribió encima, ese texto se queda.
const clearAutoFilledVideoFields = () => {
  VIDEO_FORM_FIELDS.forEach(([key, selector]) => {
    const input = $(selector);
    if (!input) return;
    if (pendingVideoAutoFields[key] && input.value === pendingVideoAutoFields[key]) {
      input.value = "";
    }
  });
  pendingVideoAutoFields = {};
};

const applyVideoMetadataToForm = (metadata) => {
  if (!metadata) return;

  VIDEO_FORM_FIELDS.forEach(([key, selector]) => {
    const input = $(selector);
    if (!input) return;

    const value = String(metadata[key] || "").trim();
    if (!value || input.value.trim()) return;

    input.value = value;
    pendingVideoAutoFields[key] = value;
  });
};

const releaseScanArtwork = () => {
  pendingUploadCoverFile = null;
  scanCoverUrls.forEach((url) => {
    try {
      URL.revokeObjectURL(url);
    } catch (err) {
      /* noop */
    }
  });
  scanCoverUrls = [];

  if (pendingCoverPreviewUrl) {
    try {
      URL.revokeObjectURL(pendingCoverPreviewUrl);
    } catch (err) {
      /* noop */
    }
    pendingCoverPreviewUrl = "";
  }

  releaseVideoCover();
};

// Zona de portada que acepta una imagen arrastrada desde el explorador. El
// contador evita que el borde parpadee al pasar sobre los hijos del bloque.
const bindCoverDropZone = (zone, onFile) => {
  if (!zone) return;

  const hasFiles = (event) => Array.from(event.dataTransfer?.types || []).includes("Files");

  zone.addEventListener("dragenter", (event) => {
    if (!hasFiles(event)) return;
    event.preventDefault();
    event.stopPropagation();
    zone.classList.add("is-dragging");
  });

  zone.addEventListener("dragover", (event) => {
    if (!hasFiles(event)) return;
    event.preventDefault();
    event.stopPropagation();
    zone.classList.add("is-dragging");
  });

  zone.addEventListener("dragleave", (event) => {
    // Al pasar sobre la portada o el selector la salida es hacia un hijo:
    // el resaltado tiene que seguir puesto.
    if (event.relatedTarget && zone.contains(event.relatedTarget)) return;
    zone.classList.remove("is-dragging");
  });

  zone.addEventListener("drop", (event) => {
    event.preventDefault();
    event.stopPropagation();
    zone.classList.remove("is-dragging");
    const file = event.dataTransfer?.files?.[0] || null;
    if (file) onFile(file);
  });
};

const scanConsentNote = () => {
  if (scanConsent?.grantedAt) {
    return `Ya nos diste permiso el ${dateLabel(scanConsent.grantedAt)}. Te lo volvemos a pedir por las dudas; si tu dispositivo ya lo recordaba, no va a repetir su propio aviso.`;
  }
  return "Te lo pedimos siempre, incluso si el sistema dice que no hace falta. Si el dispositivo muestra su propio aviso de Permitir, respondelo una vez y no vuelve a aparecer.";
};

const autoPaneHTML = () => {
  const gate = IS_ANDROID
    ? {
        title: "Elegir canciones para escanear",
        lead:
          "En Android elegís los archivos con el selector del sistema y WaverNote lee sus etiquetas sola: " +
          "título, artista, álbum, portada y duración. No modificamos ni borramos nada.",
        items: [
          "Tocá <strong>Elegir canciones</strong> y marcá todo lo que quieras agregar. Para elegir varias, mantené presionada una canción y sumá el resto.",
          "No hace falta dar permiso de almacenamiento: el selector presta solo los archivos que elegís.",
          "Las canciones se acumulan: podés repetir la selección y al final subir todo de una sola vez."
        ],
        action: `
          <label class="btn btn--primary scan-gate__btn scan-gate__btn--picker">
            <input type="file" id="androidScanInput" class="scan-gate__input" accept="audio/*" multiple />
            ${icon("search")} <span>Elegir canciones</span>
          </label>`,
        note:
          "Android no permite leer la carpeta Música completa desde la app. Elegí una tanda y después sumá " +
          "las que falten con <strong>Agregar más canciones</strong>."
      }
    : {
        title: "Permiso para escanear tu música",
        lead:
          "Para armar la biblioteca sola necesitamos leer los archivos de audio de tu carpeta <strong>Música</strong>. " +
          "Solo miramos títulos, artistas, portadas y duración: no modificamos ni borramos nada.",
        items: [
          "Elegís la carpeta <strong>Música</strong> del dispositivo.",
          "Si el sistema muestra su propio aviso de <strong>Permitir</strong>, respondelo una vez.",
          "Después te mostramos lo encontrado y elegís qué canciones subir."
        ],
        action: `
          <button type="button" class="btn btn--primary scan-gate__btn" data-scan-action="grant">
            ${icon("search")} <span>Permitir y escanear</span>
          </button>`,
        note: scanConsentNote()
      };

  const secondaryLabel = IS_ANDROID ? "Elegir otras canciones" : "Elegir otra carpeta";

  return `
  <div class="scan-gate" id="scanGate">
    <div class="scan-gate__head">
      <span class="scan-gate__icon">${icon("lock")}</span>
      <div>
        <h3>${gate.title}</h3>
        <p>${gate.lead}</p>
      </div>
    </div>

    <ul class="scan-gate__list">
      ${gate.items.map((item) => `<li>${item}</li>`).join("")}
    </ul>

    ${gate.action}
    <p class="scan-gate__note" id="scanGateNote">${gate.note}</p>
  </div>

  <div class="scan-loading" id="scanLoading" hidden>
    <div class="scan-loading__head">
      <span class="scan-loading__spinner" aria-hidden="true"></span>
      <div class="scan-loading__copy">
        <strong>Escaneando tu Música…</strong>
        <small id="scanLoadingLabel">Preparando la lectura de archivos…</small>
      </div>
    </div>
    <div class="scan-progress"><span class="scan-progress__bar" id="scanProgressBar"></span></div>
  </div>

  <div class="scan-error" id="scanError" hidden>
    <span class="scan-error__icon">${icon("x")}</span>
    <div class="scan-error__copy">
      <strong>No pudimos escanear</strong>
      <p id="scanErrorText"></p>
    </div>
    <button type="button" class="btn btn--soft btn--small" data-scan-action="rescan">Reintentar</button>
  </div>

  <div class="scan-results" id="scanResults" hidden>
    <div class="scan-results__head">
      <div>
        <strong id="scanSummaryTitle"></strong>
        <span id="scanSummaryMeta"></span>
      </div>
      <div class="scan-results__bulk">
        <button type="button" class="link-btn" data-scan-action="all">Todas</button>
        <button type="button" class="link-btn" data-scan-action="none">Ninguna</button>
      </div>
    </div>
    <div class="scan-list" id="scanList"></div>
    <p class="scan-limit" id="scanLimitNote" hidden>
      ${IS_ANDROID
        ? "Llegaste al límite de 400 canciones por carga: subí estas y después agregá el resto."
        : "Mostramos las primeras 400 canciones. Si falta alguna, elegí una carpeta más específica."}
    </p>
    ${IS_ANDROID
      ? `<div class="scan-results__actions">
          <label class="btn btn--primary btn--small scan-gate__btn--picker">
            <input type="file" id="androidScanMoreInput" class="scan-gate__input" accept="audio/*" multiple />
            ${icon("plus")} <span>Agregar más canciones</span>
          </label>
          <button type="button" class="btn btn--ghost btn--small" data-scan-action="reset">
            ${icon("folder")} <span>Empezar de nuevo</span>
          </button>
        </div>
        <p class="scan-gate__note">Las que ya elegiste quedan marcadas: sumá todas las tandas que quieras y subilas juntas.</p>`
      : `<button type="button" class="btn btn--ghost btn--small scan-rescan" data-scan-action="rescan">
          ${icon("folder")} <span>${secondaryLabel}</span>
        </button>`}
  </div>

  <div class="scan-empty" id="scanEmpty" hidden>
    <span class="scan-empty__icon">${icon("music")}</span>
    <strong>${IS_ANDROID ? "No encontramos audio en lo que elegiste" : "No encontramos audio en esa carpeta"}</strong>
    <p>${
      IS_ANDROID
        ? "Probá de nuevo eligiendo canciones con el selector. Formatos: MP3, WAV, OGG, M4A, AAC, FLAC, OPUS o WEBM."
        : "Probá con la carpeta Música o con otra que tenga tus archivos. Formatos: MP3, WAV, OGG, M4A, AAC, FLAC, OPUS o WEBM."
    }</p>
    <button type="button" class="btn btn--soft btn--small" data-scan-action="rescan">
      ${icon("folder")} <span>${secondaryLabel}</span>
    </button>
  </div>
`;
};

const uploadModalHTML = () => `
  <form class="form upload-form" id="uploadForm" novalidate>
    <div class="upload-mode" role="tablist" aria-label="Cómo agregar música">
      <button type="button" class="upload-mode__btn is-active" data-upload-mode="manual" role="tab" aria-selected="true">
        <span class="upload-mode__icon">${icon("edit")}</span>
        <span class="upload-mode__copy">
          <strong>Manual</strong>
          <small>Elegís archivo, portada y datos</small>
        </span>
      </button>
      <button type="button" class="upload-mode__btn" data-upload-mode="auto" role="tab" aria-selected="false">
        <span class="upload-mode__icon">${icon("sparkles")}</span>
        <span class="upload-mode__copy">
          <strong>Automático</strong>
          <small>Escanea Música y detecta todo</small>
        </span>
      </button>
    </div>

    <section class="upload-pane" id="manualPane" aria-label="Carga manual">
      <label class="dropzone" id="dropzone" tabindex="0">
        <input id="uploadFiles" type="file" accept="${AUDIO_ACCEPT},${VIDEO_ACCEPT}" multiple hidden />
        <span class="dropzone__icon">${icon("upload")}</span>
        <strong>Elegí archivos o arrastralos acá</strong>
        <span class="dropzone__hint">MP3, WAV, OGG, M4A, AAC, FLAC u OPUS · videos MP4, MOV o WEBM · audio hasta 50 MB, video hasta 150 MB</span>
      </label>

      <div class="upload-list" id="uploadList" hidden></div>

      <div class="upload-video-note" id="uploadVideoNote" hidden>
        ${icon("video")}
        <p>
          <strong>El video se convierte a MP3 de 320 kbps en tu dispositivo.</strong>
          La conversión puede demorar varios minutos. Subir el audio usa datos de tu conexión
          y, en redes móviles, puede generar cargos según tu plan. Duración máxima: 10 minutos.
        </p>
      </div>

      <div class="form-grid upload-fields">
        <label class="field">
          <span>Título</span>
          <input id="uploadTitle" name="title" maxlength="160" placeholder="Sale del nombre si lo dejás vacío" />
        </label>
        <label class="field">
          <span>Artista</span>
          <input id="uploadArtist" name="artist" maxlength="120" placeholder="Opcional" />
        </label>
        <label class="field">
          <span>Álbum</span>
          <input id="uploadAlbum" name="album" maxlength="120" placeholder="Opcional" />
        </label>
        <label class="field">
          <span>Género</span>
          <input id="uploadGenre" name="genre" maxlength="60" placeholder="Opcional" />
        </label>
        <div class="upload-cover" id="uploadCoverDrop">
          <label class="field">
            <span>Miniatura / portada</span>
            <input id="uploadCover" type="file" accept="image/jpeg,image/png,image/webp" />
            <small class="field__hint" id="uploadCoverHint">JPG, PNG o WEBP · arrastrá una imagen o elegí un archivo.</small>
          </label>
          <div class="cover-preview" id="uploadCoverPreview" hidden>
            <img alt="Vista previa de la portada" />
            <span>Así se va a ver.</span>
          </div>
        </div>
      </div>

      <label class="field lyrics-field">
        <span>Letra</span>
        <textarea id="uploadLyrics" name="lyrics" rows="8" maxlength="20000" placeholder="Opcional · pegá la letra" disabled></textarea>
      </label>

      <p class="form__hint">
        En manual elegís todo: archivo, miniatura, artista, álbum y género. Si no escribís el título,
        se toma de las etiquetas del archivo o del nombre («Artista - Título» se separa solo).
      </p>
    </section>

    <section class="upload-pane" id="autoPane" aria-label="Carga automática" hidden>
      ${autoPaneHTML()}
    </section>

    <div class="upload-progress" id="uploadProgress" hidden>
      <div class="upload-progress__track"><span class="upload-progress__bar"></span></div>
      <span class="upload-progress__label"></span>
    </div>

    <div class="modal__actions">
      <button type="button" class="btn btn--ghost" data-action="close-modal">Cancelar</button>
      <button type="submit" class="btn btn--primary" id="uploadSubmit" disabled>
        ${icon("upload")} <span>Subir</span>
      </button>
    </div>
  </form>`;

const setPendingFiles = (files) => {
  const all = Array.from(files || []);
  const incoming = all.filter(
    (file) => WNMetadata.isAudioFile(file) || WNVideo.isVideoFile(file)
  );
  const limitOf = (file) => (WNVideo.isVideoFile(file) ? WNVideo.MAX_VIDEO_BYTES : MAX_AUDIO_BYTES);
  const tooBig = incoming.filter((file) => file.size > limitOf(file));
  const accepted = incoming.filter((file) => file.size <= limitOf(file));

  if (all.length && !incoming.length) {
    toast("Elegí canciones o videos para subir.", "error");
    return;
  }

  if (tooBig.length) {
    const everyVideo = tooBig.every((file) => WNVideo.isVideoFile(file));
    const everyAudio = tooBig.every((file) => !WNVideo.isVideoFile(file));
    const limit = everyVideo ? "150 MB para video" : everyAudio ? "50 MB" : "el límite permitido";
    toast(
      `${plural(tooBig.length, "archivo supera", "archivos superan")} ${limit}.`,
      "error"
    );
  }
  pendingFiles = accepted.slice(0, 30);
  if (accepted.length > 30) toast("Se agregaron los primeros 30 archivos.");

  renderPendingFiles();
};

const updateUploadSubmitState = () => {
  const submit = $("#uploadSubmit");
  if (!submit) return;

  if (state.uploading) {
    submit.disabled = true;
    return;
  }

  const label = submit.querySelector("span");

  if (uploadMode === "auto") {
    const selected = scanItems.filter((item) => item.selected && !item.duplicate).length;
    submit.disabled = scanPhase !== "results" || selected === 0;
    if (label) {
      label.textContent =
        selected === 0
          ? "Agregar a mi biblioteca"
          : selected === 1
            ? "Agregar canción"
            : `Agregar ${selected} canciones`;
    }
    return;
  }

  const count = pendingFiles.length;
  const hasVideo = pendingFiles.some((file) => WNVideo.isVideoFile(file));

  submit.disabled = !count;
  if (label) {
    if (!count) {
      label.textContent = "Subir";
    } else if (hasVideo) {
      label.textContent = count === 1 ? "Convertir y subir" : `Convertir y subir ${count}`;
    } else {
      label.textContent = count === 1 ? "Subir canción" : `Subir ${count} canciones`;
    }
  }
};

const selectedUploadCover = () => {
  const input = $("#uploadCover");
  return pendingUploadCoverFile || input?.files?.[0] || null;
};

// Valida y deja lista la imagen de portada. La usan tanto el selector como
// el arrastre sobre el campo.
const applyUploadCoverFile = (file) => {
  if (!file) {
    pendingUploadCoverFile = null;
    const input = $("#uploadCover");
    if (input) input.value = "";
    updateUploadCoverHint();
    updateCoverPreview();
    return false;
  }

  if (pendingFiles.length !== 1) {
    toast("La miniatura se aplica a una canción a la vez.", "error");
    return false;
  }

  if (file.size > 25 * 1024 * 1024) {
    toast("La imagen es demasiado grande. Probá con una de menos de 25 MB.", "error");
    return false;
  }

  if (
    !/^image\//i.test(String(file.type || "")) &&
    !/\.(jpe?g|png|webp)$/i.test(file.name || "")
  ) {
    toast("La miniatura tiene que ser una imagen JPG, PNG o WEBP.", "error");
    return false;
  }

  pendingUploadCoverFile = file;
  const input = $("#uploadCover");
  if (input) input.value = "";
  updateUploadCoverHint();
  updateCoverPreview();
  return true;
};

const updateUploadCoverHint = () => {
  const hint = $("#uploadCoverHint");
  if (!hint) return;

  const single = pendingFiles.length === 1;

  if (!single) {
    hint.textContent = pendingFiles.length
      ? "Solo para una canción a la vez."
      : "JPG, PNG o WEBP · una canción a la vez.";
    return;
  }

  const file = pendingFiles[0];
  const hasCoverFile = Boolean(selectedUploadCover());

  if (hasCoverFile) {
    hint.textContent = "Se va a usar esta imagen.";
    return;
  }

  if (pendingVideoCover) {
    hint.textContent =
      pendingVideoCoverSource === "embedded"
        ? "Portada incluida en el video. Arrastrá otra imagen para cambiarla."
        : "Miniatura tomada del video. Arrastrá otra imagen para cambiarla.";
    return;
  }

  if (WNVideo.isVideoFile(file)) {
    hint.textContent = pendingVideoCoverLoading
      ? "Tomando la miniatura del video…"
      : "Video sin miniatura · arrastrá una imagen JPG, PNG o WEBP.";
    return;
  }

  if (uploadPrefill?.coverUrl) {
    hint.textContent = "Se usa la portada importada. Arrastrá una imagen para cambiarla.";
    return;
  }

  hint.textContent = "JPG, PNG o WEBP · arrastrá una imagen o elegí un archivo.";
};

const syncPendingVideo = () => {
  const video =
    pendingFiles.length === 1 && WNVideo.isVideoFile(pendingFiles[0]) ? pendingFiles[0] : null;
  const key = video ? `${video.name}|${video.size}|${video.lastModified}` : "";

  if (key === pendingVideoCoverKey) {
    updateUploadCoverHint();
    updateCoverPreview();
    return;
  }

  releaseVideoCover();
  clearAutoFilledVideoFields();
  pendingVideoCoverKey = key;

  if (!video) {
    updateUploadCoverHint();
    updateCoverPreview();
    return;
  }

  const runId = ++videoCoverRunId;
  pendingVideoCoverLoading = true;
  updateUploadCoverHint();
  updateCoverPreview();

  // Las etiquetas y la miniatura se leen una sola vez, en paralelo. Si el
  // video trae portada embebida se usa esa; si no, queda el fotograma.
  Promise.all([
    WNMetadata.readTrackMetadata(video).catch(() => null),
    WNVideo.extractThumbnail(video).catch(() => null)
  ])
    .then(async ([metadata, frame]) => {
      if (runId !== videoCoverRunId) return;

      pendingVideoMeta = metadata;
      applyVideoMetadataToForm(metadata);

      let cover = null;
      let source = "";
      if (metadata?.coverBlob) {
        try {
          cover = await WNMetadata.prepareCoverForUpload(metadata.coverBlob, video.name);
          if (cover) source = "embedded";
        } catch (err) {
          cover = null;
        }
      }
      if (!cover) {
        cover = frame;
        source = cover ? "frame" : "";
      }

      if (runId !== videoCoverRunId) return;
      pendingVideoCoverLoading = false;

      if (cover) {
        pendingVideoCover = cover;
        pendingVideoCoverSource = source;
        pendingVideoCoverUrl = URL.createObjectURL(cover);
      }

      updateUploadCoverHint();
      updateCoverPreview();
    })
    .catch(() => {
      if (runId !== videoCoverRunId) return;
      pendingVideoCoverLoading = false;
      updateUploadCoverHint();
      updateCoverPreview();
    });
};

const renderPendingFiles = () => {
  const list = $("#uploadList");
  const input = $("#uploadFiles");
  const cover = $("#uploadCover");
  const title = $("#uploadTitle");
  const lyrics = $("#uploadLyrics");
  const preview = $("#uploadCoverPreview");

  if (input) input.value = "";
  // Al cambiar la selección de audio se empieza de cero con la miniatura.
  pendingUploadCoverFile = null;

  if (list) {
    list.hidden = !pendingFiles.length;
    list.innerHTML = pendingFiles
      .map((file, index) => {
        const video = WNVideo.isVideoFile(file);
        return `<div class="upload-file">
          <span class="upload-file__icon${video ? " is-video" : ""}">${icon(video ? "video" : "music")}</span>
          <span class="upload-file__meta">
            <strong>${escapeHTML(file.name)}</strong>
            <small>${formatBytes(file.size)}${video ? " · Se convierte a MP3" : ""}</small>
          </span>
          <button class="icon-btn icon-btn--tiny" type="button" data-remove-file="${index}" aria-label="Quitar ${escapeHTML(file.name)}">${icon("x")}</button>
        </div>`;
      })
      .join("");
  }

  const note = $("#uploadVideoNote");
  if (note) note.hidden = !pendingFiles.some((file) => WNVideo.isVideoFile(file));

  const single = pendingFiles.length === 1;

  if (cover) {
    cover.disabled = !single;
    if (!single && cover.value) cover.value = "";
  }
  if (title) title.disabled = pendingFiles.length > 1;
  if (lyrics) {
    lyrics.disabled = !single;
    if (!single && lyrics.value) lyrics.value = "";
  }
  if (preview && !single) preview.hidden = true;

  syncPendingVideo();

  updateUploadSubmitState();

  const zone = $("#dropzone");
  if (zone) zone.classList.toggle("has-files", pendingFiles.length > 0);
};

const updateCoverPreview = () => {
  const preview = $("#uploadCoverPreview");

  if (pendingCoverPreviewUrl) {
    try {
      URL.revokeObjectURL(pendingCoverPreviewUrl);
    } catch (err) {
      /* noop */
    }
    pendingCoverPreviewUrl = "";
  }

  if (!preview) return;

  const file = selectedUploadCover();
  const single = pendingFiles.length === 1;
  let src = "";

  if (single && file) {
    pendingCoverPreviewUrl = URL.createObjectURL(file);
    src = pendingCoverPreviewUrl;
  } else if (single && pendingVideoCoverUrl) {
    src = pendingVideoCoverUrl;
  } else if (single) {
    src = uploadPrefill?.coverUrl || "";
  }

  if (!src) {
    preview.hidden = true;
    const oldImage = preview.querySelector("img");
    if (oldImage) oldImage.removeAttribute("src");
    return;
  }

  const image = preview.querySelector("img");
  if (image) image.src = src;

  const caption = preview.querySelector("span");
  if (caption) {
    caption.textContent = !file && pendingVideoCover ? "Del video" : "Así se va a ver.";
  }

  preview.hidden = false;
};

const SCAN_PHASES = {
  gate: "scanGate",
  scanning: "scanLoading",
  results: "scanResults",
  empty: "scanEmpty",
  error: "scanError"
};

const setAutoPhase = (phase) => {
  scanPhase = SCAN_PHASES[phase] ? phase : "gate";

  Object.entries(SCAN_PHASES).forEach(([key, id]) => {
    const node = document.getElementById(id);
    if (node) node.hidden = key !== scanPhase;
  });

  updateUploadSubmitState();
};

const setScanError = (message) => {
  const text = $("#scanErrorText");
  if (text) text.textContent = message || "Probá de nuevo en unos segundos.";
  setAutoPhase("error");
};

const updateScanProgress = (ratio, label) => {
  const bar = $("#scanProgressBar");
  const text = $("#scanLoadingLabel");
  if (bar) bar.style.width = `${Math.round(clamp(ratio, 0, 1) * 100)}%`;
  if (text) text.textContent = label || "Preparando la lectura de archivos…";
};

const setUploadMode = (mode) => {
  uploadMode = mode === "auto" ? "auto" : "manual";

  $$("[data-upload-mode]", modalBody).forEach((button) => {
    const active = button.dataset.uploadMode === uploadMode;
    button.classList.toggle("is-active", active);
    button.setAttribute("aria-selected", String(active));
    button.tabIndex = active ? 0 : -1;
  });

  const manualPane = $("#manualPane");
  const autoPane = $("#autoPane");
  if (manualPane) manualPane.hidden = uploadMode !== "manual";
  if (autoPane) autoPane.hidden = uploadMode !== "auto";

  setAutoPhase(scanPhase);
  updateUploadSubmitState();
};

const setUploadModeLocked = (locked) => {
  $$("[data-upload-mode]", modalBody).forEach((button) => {
    button.disabled = locked;
  });
};

const setUploadProgress = (ratio, label) => {
  const wrap = $("#uploadProgress");
  if (!wrap) return;
  wrap.hidden = false;
  const bar = wrap.querySelector(".upload-progress__bar");
  const text = wrap.querySelector(".upload-progress__label");
  if (bar) bar.style.width = `${Math.round(clamp(ratio, 0, 1) * 100)}%`;
  if (text) text.textContent = label || `${Math.round(clamp(ratio, 0, 1) * 100)}%`;
};

const scanItemById = (id) => scanItems.find((item) => item.id === id) || null;

const isTrackAlreadyInLibrary = (item) => {
  const title = normalize(item.title);
  const artist = normalize(item.artist);

  return state.tracks.some((track) => {
    if (normalize(track.title) !== title) return false;
    if (normalize(track.artist || "") !== artist) return false;
    const duration = Number(track.duration) || 0;
    return !item.duration || !duration || Math.abs(duration - item.duration) <= 3;
  });
};

const scanTrackHTML = (item) => `
  <label class="scan-track${item.selected ? " is-selected" : ""}${item.duplicate ? " is-duplicate" : ""}" data-scan-id="${item.id}">
    <input
      type="checkbox"
      data-scan-select="${item.id}"
      ${item.selected ? "checked" : ""}
      ${item.duplicate ? "disabled" : ""}
      aria-label="Agregar ${escapeHTML(item.title)}"
    />
    <span class="scan-track__art">${coverHTML({ title: item.title, coverUrl: item.coverUrl })}</span>
    <span class="scan-track__info">
      <strong title="${escapeHTML(item.title)}">${escapeHTML(item.title)}</strong>
      <small>${escapeHTML(item.artist || "Artista desconocido")}${item.album ? ` · ${escapeHTML(item.album)}` : ""}</small>
      <span class="scan-track__tags">
        <em class="${item.hasTags ? "tag--ok" : ""}">${item.hasTags ? "Etiquetas" : "Nombre del archivo"}</em>
        ${item.duration ? `<em>${formatTime(item.duration)}</em>` : ""}
        <em>${formatBytes(item.file.size)}</em>
        ${item.duplicate ? `<em class="tag--warn">Ya en tu biblioteca</em>` : ""}
      </span>
    </span>
  </label>`;

const applyScanArtFallback = (image) => {
  const art = image.closest(".scan-track__art");
  if (!art) return;
  const row = art.closest(".scan-track");
  const item = row ? scanItemById(row.dataset.scanId) : null;
  art.innerHTML = coverHTML({ title: item?.title || "WaverNote" });
};

const updateScanSummary = () => {
  const title = $("#scanSummaryTitle");
  const meta = $("#scanSummaryMeta");
  const total = scanItems.length;
  const selected = scanItems.filter((item) => item.selected && !item.duplicate).length;
  const duplicates = scanItems.filter((item) => item.duplicate).length;

  if (title) {
    const found = plural(total, "canción encontrada", "canciones encontradas");
    title.textContent = scanFolder ? `${found} en ${scanFolder}` : found;
  }
  if (meta) {
    const parts = [plural(selected, "seleccionada", "seleccionadas")];
    if (duplicates) parts.push(`${plural(duplicates, "ya estaba", "ya estaban")} en tu biblioteca`);
    meta.textContent = parts.join(" · ");
  }

  updateUploadSubmitState();
};

const renderScanResults = () => {
  const list = $("#scanList");
  if (!list) return;
  list.innerHTML = scanItems.map(scanTrackHTML).join("");
  const limit = $("#scanLimitNote");
  if (limit) limit.hidden = !scanTruncated;
  updateScanSummary();
};

const collectMusicFiles = async (directory, output, depth = 0) => {
  if (output.length >= SCAN_FILE_LIMIT) return true;
  if (depth > 8) return false;

  for await (const entry of directory.values()) {
    if (output.length >= SCAN_FILE_LIMIT) return true;
    if (String(entry.name || "").startsWith(".")) continue;

    if (entry.kind === "file") {
      if (!WNMetadata.isAudioFile(entry.name)) continue;
      try {
        const file = await entry.getFile();
        // .mp4 y .webm también pueden ser video. El escaneo de Música es
        // solo para audio: los videos se agregan desde la carga manual,
        // donde se convierten a MP3 y se les toma la miniatura.
        if (WNVideo.isVideoFile(file)) continue;
        output.push(file);
      } catch (err) {
        /* archivo ilegible, seguimos con el resto */
      }
    } else if (entry.kind === "directory") {
      if (await collectMusicFiles(entry, output, depth + 1)) return true;
    }
  }

  return false;
};

const pickFolderWithInput = () =>
  new Promise((resolve) => {
    const input = document.createElement("input");
    input.type = "file";
    input.multiple = true;
    // Android ignora `webkitdirectory` y con el atributo puesto el selector
    // no devolvía nada. Ahí se usa el picker normal (SAF) con varias
    // canciones; en escritorio se mantiene la carpeta completa.
    input.accept = IS_ANDROID ? "audio/*" : AUDIO_ACCEPT;
    if (!IS_ANDROID) {
      input.setAttribute("webkitdirectory", "");
      input.setAttribute("directory", "");
    }
    input.tabIndex = -1;
    input.style.position = "fixed";
    input.style.left = "-9999px";
    input.style.opacity = "0";

    let settled = false;
    let focusTimer = 0;

    const cleanup = () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener("focus", handleFocus);
      input.remove();
    };

    const finish = (files, canceled = false) => {
      if (settled) return;
      settled = true;

      const audio = Array.from(files || []).filter(
        (file) => WNMetadata.isAudioFile(file) && !WNVideo.isVideoFile(file)
      );
      const first = audio[0];
      const relative = first?.webkitRelativePath || "";
      cleanup();
      resolve({
        files: audio,
        folderName: relative ? relative.split("/")[0] : "",
        canceled: canceled && !audio.length,
        truncated: audio.length > SCAN_FILE_LIMIT
      });
    };

    const handleFocus = () => {
      window.clearTimeout(focusTimer);
      focusTimer = window.setTimeout(() => {
        if (settled) return;
        const files = input.files;
        finish(files, !files?.length);
      }, 1200);
    };

    input.addEventListener("change", () => finish(input.files), { once: true });
    input.addEventListener("cancel", () => finish([], true), { once: true });

    document.body.appendChild(input);
    window.addEventListener("focus", handleFocus);
    input.click();
  });

const openDirectoryHandle = async () => {
  try {
    return await window.showDirectoryPicker({ id: "wavernote-music", mode: "read", startIn: "music" });
  } catch (err) {
    if (err?.name === "AbortError") throw err;
    if (err?.name === "TypeError") return window.showDirectoryPicker({ mode: "read" });
    throw err;
  }
};

const chooseMusicFolder = async () => {
  const supportsPicker =
    !IS_ANDROID && typeof window.showDirectoryPicker === "function" && window.isSecureContext;

  if (supportsPicker) {
    try {
      const directory = await openDirectoryHandle();
      const files = [];
      const truncated = await collectMusicFiles(directory, files);
      return { files, folderName: directory.name || "", canceled: false, truncated };
    } catch (err) {
      if (err?.name === "AbortError") throw err;
      console.warn("WaverNote: el selector de carpetas no respondió, probando el selector clásico.", err);
    }
  }

  return pickFolderWithInput();
};

const scanFileKey = (file) => `${file.name}|${file.size}|${file.lastModified}`;

const startScan = async (preselectedFiles = null, options = {}) => {
  if (state.uploading) return;

  // En Android las canciones se acumulan: si ya hay resultados, elegir otra
  // tanda las suma en vez de reemplazarlas (permite subir todo de una vez).
  const append = Boolean(options.append) && IS_ANDROID && scanItems.length > 0;
  const runId = ++scanRunId;

  setAutoPhase("scanning");
  updateScanProgress(
    0,
    append ? "Sumando canciones…" : IS_ANDROID ? "Leyendo tus canciones…" : "Abriendo la carpeta Música…"
  );

  let picked;

  if (Array.isArray(preselectedFiles)) {
    // Android: los archivos llegan directo del selector del sistema.
    picked = {
      files: preselectedFiles,
      folderName: "",
      canceled: preselectedFiles.length === 0,
      truncated: preselectedFiles.length > SCAN_FILE_LIMIT
    };
  } else {
    try {
      picked = await chooseMusicFolder();
    } catch (err) {
      if (runId !== scanRunId) return;
      if (err?.name === "AbortError") {
        setAutoPhase(append ? "results" : "gate");
        return;
      }
      setScanError(friendlyError(err));
      return;
    }
  }

  if (runId !== scanRunId) return;

  if (picked.canceled) {
    // Si estaba sumando, cancelar no debe borrar lo que ya había.
    setAutoPhase(append ? "results" : "gate");
    return;
  }

  const previous = append ? scanItems.slice() : [];
  const seen = new Set(previous.map((item) => scanFileKey(item.file)));
  const incoming = (picked.files || []).filter(
    (file) => WNMetadata.isAudioFile(file) && !WNVideo.isVideoFile(file)
  );
  const fresh = [];
  let repeated = 0;
  let overflow = false;

  for (const file of incoming) {
    const key = scanFileKey(file);
    if (seen.has(key)) {
      repeated += 1;
      continue;
    }
    if (previous.length + fresh.length >= SCAN_FILE_LIMIT) {
      overflow = true;
      break;
    }
    seen.add(key);
    fresh.push(file);
  }

  if (!append) {
    releaseScanArtwork();
    scanItems = [];
    scanFolder = picked.folderName || "";
    scanTruncated = Boolean(picked.truncated) || overflow;
  } else if (overflow) {
    scanTruncated = true;
  }

  scanConsent = { grantedAt: scanConsent?.grantedAt || new Date().toISOString(), folder: scanFolder };
  writeJSON(SCAN_CONSENT_KEY, scanConsent);
  const consentNote = $("#scanGateNote");
  if (consentNote) consentNote.textContent = scanConsentNote();

  if (!fresh.length) {
    if (append) {
      setAutoPhase("results");
      if (repeated) toast("Esas canciones ya estaban en la lista.");
      if (overflow) toast("Llegaste al límite de 400 canciones por carga.");
    } else {
      setAutoPhase("empty");
    }
    return;
  }

  const items = [];

  for (let index = 0; index < fresh.length; index += 1) {
    if (runId !== scanRunId) return;

    const file = fresh[index];
    const label = append ? "Sumando" : "Leyendo";
    updateScanProgress(index / fresh.length, `${label} ${index + 1} de ${fresh.length}: ${file.name}`);

    let metadata;
    try {
      metadata = await WNMetadata.readTrackMetadata(file);
    } catch (err) {
      metadata = WNMetadata.fallbackMetadata(file);
    }

    if (runId !== scanRunId) return;

    const item = {
      id: `scan-${Date.now()}-${index}`,
      file,
      title: metadata.title,
      artist: metadata.artist,
      albumArtist: metadata.albumArtist,
      album: metadata.album,
      genre: metadata.genre,
      year: metadata.year,
      trackNo: metadata.trackNo,
      discNo: metadata.discNo,
      gainDb: metadata.gainDb,
      duration: metadata.duration,
      hasTags: metadata.hasTags,
      coverBlob: metadata.coverBlob,
      coverUrl: "",
      duplicate: false,
      selected: true
    };

    if (metadata.coverBlob) {
      item.coverUrl = URL.createObjectURL(metadata.coverBlob);
      scanCoverUrls.push(item.coverUrl);
    }

    item.duplicate = isTrackAlreadyInLibrary(item);
    if (item.duplicate) item.selected = false;

    items.push(item);
  }

  if (runId !== scanRunId) return;

  scanItems = previous.concat(items);
  renderScanResults();
  setAutoPhase("results");

  if (append) {
    toast(`${plural(items.length, "canción sumada", "canciones sumadas")}.`);
    if (repeated) toast("Las repetidas no se agregaron otra vez.");
  }
};

const handleScanAction = (action) => {
  if (action === "grant" || action === "rescan") {
    startScan().catch((err) => {
      console.error(err);
      setScanError(friendlyError(err));
    });
    return;
  }

  if (action === "reset") {
    // Vuelve al inicio sin abrir el selector ni perder el modal abierto.
    scanRunId += 1;
    releaseScanArtwork();
    scanItems = [];
    scanTruncated = false;
    setAutoPhase("gate");
    return;
  }

  if (action === "all" || action === "none") {
    const select = action === "all";
    scanItems.forEach((item) => {
      if (!item.duplicate) item.selected = select;
    });

    $$("#scanList .scan-track").forEach((row) => {
      const item = scanItemById(row.dataset.scanId);
      if (!item) return;
      row.classList.toggle("is-selected", item.selected);
      const checkbox = row.querySelector("input[type='checkbox']");
      if (checkbox) checkbox.checked = item.selected;
    });

    updateScanSummary();
  }
};

const openUpload = (prefill = null) => {
  if (!state.user) {
    showAuth("login");
    return;
  }

  if (navigator.onLine === false) {
    toast("Sin conexión: para subir música necesitás internet.", "error");
    return;
  }

  pendingFiles = [];
  scanItems = [];
  scanFolder = "";
  scanTruncated = false;
  scanPhase = "gate";
  uploadMode = "manual";
  scanRunId += 1;
  uploadPrefill =
    prefill && (prefill.title || prefill.artist || prefill.album || prefill.genre || prefill.coverUrl)
      ? {
          pendingId: Number(prefill.pendingId) || 0,
          title: String(prefill.title || ""),
          artist: String(prefill.artist || ""),
          album: String(prefill.album || ""),
          genre: String(prefill.genre || ""),
          coverUrl: String(prefill.coverUrl || "")
        }
      : null;

  releaseScanArtwork();
  pendingVideoAutoFields = {};
  openModal({ title: "Agregar música", eyebrow: "Tu biblioteca", body: uploadModalHTML() });
  modal.querySelector(".modal__panel")?.classList.add("modal__panel--upload");

  const titleInput = $("#uploadTitle");
  const artistInput = $("#uploadArtist");
  const albumInput = $("#uploadAlbum");
  const genreInput = $("#uploadGenre");
  if (titleInput) titleInput.value = uploadPrefill?.title || "";
  if (artistInput) artistInput.value = uploadPrefill?.artist || "";
  if (albumInput) albumInput.value = uploadPrefill?.album || "";
  if (genreInput) genreInput.value = uploadPrefill?.genre || "";
  if (uploadPrefill) {
    const hint = $("#uploadCoverHint");
    if (hint) {
      hint.textContent = uploadPrefill.coverUrl
        ? "Se usa la portada importada. Arrastrá una imagen para cambiarla."
        : hint.textContent;
    }
  }
  updateCoverPreview();

  $$("[data-upload-mode]", modalBody).forEach((button) => {
    button.addEventListener("click", () => setUploadMode(button.dataset.uploadMode));
  });

  const input = $("#uploadFiles");
  const coverInput = $("#uploadCover");
  const dropzone = $("#dropzone");
  const form = $("#uploadForm");
  const list = $("#uploadList");

  input?.addEventListener("change", () => setPendingFiles(input.files));

  // Android: el selector del sistema entrega las canciones elegidas y el
  // escaneo sigue igual que con una carpeta.
  const androidScanInput = $("#androidScanInput");
  androidScanInput?.addEventListener("change", () => {
    const files = Array.from(androidScanInput.files || []);
    androidScanInput.value = "";
    if (!files.length) return;
    startScan(files).catch((err) => {
      console.error(err);
      setScanError(friendlyError(err));
    });
  });

  // Sumar otra tanda desde los resultados sin perder lo ya elegido.
  const androidScanMoreInput = $("#androidScanMoreInput");
  androidScanMoreInput?.addEventListener("change", () => {
    const files = Array.from(androidScanMoreInput.files || []);
    androidScanMoreInput.value = "";
    if (!files.length) {
      setAutoPhase("results");
      return;
    }
    startScan(files, { append: true }).catch((err) => {
      console.error(err);
      setScanError(friendlyError(err));
    });
  });

  ["dragenter", "dragover"].forEach((eventName) => {
    dropzone?.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropzone.classList.add("is-dragging");
    });
  });
  ["dragleave", "drop"].forEach((eventName) => {
    dropzone?.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropzone.classList.remove("is-dragging");
    });
  });
  dropzone?.addEventListener("drop", (event) => {
    if (event.dataTransfer?.files?.length) setPendingFiles(event.dataTransfer.files);
  });
  dropzone?.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      input?.click();
    }
  });

  list?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-remove-file]");
    if (!button) return;
    pendingFiles.splice(Number(button.dataset.removeFile), 1);
    renderPendingFiles();
  });

  coverInput?.addEventListener("change", () => {
    const file = coverInput.files?.[0] || null;
    if (file) {
      applyUploadCoverFile(file);
      return;
    }
    pendingUploadCoverFile = null;
    updateUploadCoverHint();
    updateCoverPreview();
  });

  // La portada también se puede soltar directamente sobre su campo, sin
  // abrir el selector del dispositivo.
  bindCoverDropZone($("#uploadCoverDrop"), applyUploadCoverFile);

  $("#autoPane")?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-scan-action]");
    if (!button) return;
    handleScanAction(button.dataset.scanAction);
  });

  $("#scanList")?.addEventListener("change", (event) => {
    const checkbox = event.target.closest("[data-scan-select]");
    if (!checkbox) return;
    const item = scanItemById(checkbox.dataset.scanSelect);
    if (!item || item.duplicate) return;
    item.selected = checkbox.checked;
    const row = checkbox.closest(".scan-track");
    if (row) row.classList.toggle("is-selected", item.selected);
    updateScanSummary();
  });

  $("#scanList")?.addEventListener(
    "error",
    (event) => {
      const image = event.target;
      if (image instanceof HTMLImageElement) applyScanArtFallback(image);
    },
    true
  );

  form?.addEventListener("submit", (event) => {
    event.preventDefault();
    runUpload();
  });

  setUploadMode("manual");
};

const openUploadForPending = (id) => {
  const pendingId = Number(id);
  const item = (state.pending || []).find((entry) => Number(entry.id) === pendingId);
  if (!item) return;
  openUpload({
    pendingId: pendingId,
    title: item.title,
    artist: item.artist,
    album: item.album,
    genre: item.genre,
    coverUrl: item.coverUrl
  });
};

const finishUpload = async ({ uploaded, failures, queued = 0 }) => {
  state.uploading = false;
  setUploadModeLocked(false);
  setUploadProgress(1, uploaded ? "Actualizando tu biblioteca…" : "Guardando para después…");

  let addedTracks = [];

  try {
    if (uploaded) {
      await refreshLibrary();
      renderSidebarPlaylists();
      renderView({ resetScroll: false });

    // Lo que no estaba antes de la subida es lo nuevo que entró.
    addedTracks = state.tracks
      .filter((track) => !uploadBaselineIds.has(Number(track.id)))
      .sort((a, b) => Number(a.id) - Number(b.id));

    if (!state.currentTrackId && state.tracks.length) {
      const first = state.tracks[state.tracks.length - 1];
      state.queue = state.tracks.map((track) => track.id);
      state.queueIndex = Math.max(0, state.queue.indexOf(first.id));
      state.currentTrackId = first.id;
      state.duration = Number(first.duration) || 0;
      state.currentTime = 0;
      state.isPlaying = false;
      updateNowPlaying();
      if (typeof scheduleCloudSync === "function") scheduleCloudSync("playback");
    }
    }
  } catch (err) {
    toast(`Las canciones se subieron, pero no se pudo refrescar la biblioteca: ${friendlyError(err)}`, "error");
  }

  closeModal(true);

  // Con varias canciones de golpe se pregunta si se reproducen ahora.
  if (addedTracks.length >= 2) {
    openAddedTracksModal(addedTracks);
  }

  if (queued && !uploaded && !failures.length) {
    toast(`${plural(queued, "canción queda", "canciones quedan")} en espera. Se suben al volver la conexión.`);
  } else if (uploaded && !failures.length) {
    if (addedTracks.length < 2) {
      toast(
        `${plural(uploaded, "canción agregada", "canciones agregadas")} a tu biblioteca.${
          queued ? ` ${queued} quedan en espera.` : ""
        }`
      );
    }
  } else if (uploaded && failures.length) {
    toast(`${uploaded} subieron; ${failures.length} fallaron. ${failures[0].name}: ${failures[0].message}`, "error");
  } else if (queued) {
    toast(`${plural(queued, "canción queda", "canciones quedan")} en espera. Se suben al volver la conexión.`);
  } else {
    toast(failures[0]?.message || "No se pudo subir ningún archivo.", "error");
  }
};

/* ------------------------------------------------------------
   Canciones agregadas
   ------------------------------------------------------------ */

// Al agregar varias canciones de golpe se muestra un modal con las
// portadas de las primeras y, si sobran, una silueta con el total de las
// que quedan. Abajo se pregunta si se reproducen ahora o más tarde.
const openAddedTracksModal = (tracks) => {
  const list = Array.isArray(tracks) ? tracks.filter(Boolean) : [];
  if (!list.length) return;

  const preview = list.slice(0, ADDED_PREVIEW_LIMIT);
  const extra = list.length - preview.length;
  addedTrackIds = list.map((track) => Number(track.id)).filter((id) => Number.isFinite(id));

  const tiles = preview
    .map(
      (track) => `
      <span class="added__art" title="${escapeHTML(track.title || "Canción")}">
        ${coverHTML({ title: track.title, coverUrl: track.coverUrl })}
      </span>`
    )
    .join("");

  // Silueta de las que quedan: la portada de la siguiente canción, apenas
  // insinuada, con el total de las que no se muestran.
  const more =
    extra > 0
      ? `
      <span class="added__art added__art--more" title="${extra} canciones más">
        <span class="added__ghost" aria-hidden="true">${coverHTML(
          { title: list[preview.length]?.title, coverUrl: list[preview.length]?.coverUrl },
          "cover--ghost"
        )}</span>
        <span class="added__count">+${extra}</span>
      </span>`
      : "";

  openModal({
    title: list.length === 1 ? "Canción agregada" : "Canciones agregadas",
    eyebrow: "Tu biblioteca",
    body: `
      <div class="added">
        <div class="added__covers">
          ${tiles}${more}
        </div>
        <p class="added__text">${escapeHTML(
          `${plural(list.length, "canción nueva", "canciones nuevas")} en tu biblioteca.`
        )}</p>
        <p class="added__question">¿Querés reproducirlas ahora mismo o más tarde?</p>
        <div class="modal__actions">
          <button class="btn btn--ghost" data-action="added-later">Más tarde</button>
          <button class="btn btn--primary" data-action="added-play-now">Reproducir ahora</button>
        </div>
      </div>`,
  });
};

const runAutoUpload = async () => {
  const items = scanItems.filter((item) => item.selected && !item.duplicate);

  if (!items.length) {
    toast("Elegí al menos una canción para agregar.", "error");
    return;
  }

  state.uploading = true;
  setUploadModeLocked(true);
  updateUploadSubmitState();
  setUploadProgress(0, "Preparando tus canciones…");

  // Se guarda qué había en la biblioteca para detectar las nuevas al terminar.
  uploadBaselineIds = new Set(state.trackById.keys());

  const submit = $("#uploadSubmit");
  const label = submit?.querySelector("span");
  if (label) label.textContent = "Subiendo…";

  let uploaded = 0;
  let queued = 0;
  const failures = [];

  for (let index = 0; index < items.length; index += 1) {
    const item = items[index];
    const isVideo = WNVideo.isVideoFile(item.file);
    setUploadProgress(index / items.length, `Preparando ${index + 1} de ${items.length}: ${item.title}`);

    let fileToUpload = item.file;
    let duration = item.duration;
    let cover = null;
    try {
      cover = await WNMetadata.prepareCoverForUpload(item.coverBlob, item.file.name);
    } catch (err) {
      cover = null;
    }

    // El escaneo automático ya deja los videos afuera. Si alguno llegara
    // igual, se convierte y se le toma la miniatura en vez de subirlo tal cual.
    if (isVideo) {
      try {
        if (!cover) cover = await WNVideo.extractThumbnail(item.file);
        const converted = await WNVideo.convertToMp3(item.file, {
          onProgress: (ratio) => {
            const total = (index + ratio * 0.7) / items.length;
            setUploadProgress(
              total,
              `Convirtiendo ${index + 1} de ${items.length}: ${item.title} · ${Math.round(ratio * 100)}%`
            );
          }
        });
        fileToUpload = converted.file;
        duration = converted.duration;
      } catch (err) {
        failures.push({ name: item.title, message: friendlyError(err) });
        continue;
      }
    } else if (!duration) {
      duration = await readAudioDuration(item.file);
    }

    // Si las etiquetas no traían ReplayGain, se mide una sola vez antes de
    // subir: después la canción ya viaja con su ajuste de volumen.
    let gainDb = item.gainDb ?? null;
    if (gainDb === null && typeof WNMetadata.measureGain === "function") {
      try {
        gainDb = await WNMetadata.measureGain(fileToUpload);
      } catch (err) {
        gainDb = null;
      }
    }

    const uploadFields = {
      title: item.title,
      artist: item.artist,
      albumArtist: item.albumArtist,
      album: item.album,
      genre: item.genre,
      trackNo: item.trackNo,
      discNo: item.discNo,
      year: item.year || "",
      gainDb,
      duration
    };

    try {
      await uploadTrackFile({
        file: fileToUpload,
        cover,
        fields: uploadFields,
        onProgress: (ratio) => {
          // En un video, la conversión ocupa el primer 70% de su tramo.
          const shared = isVideo ? 0.7 : 0;
          const span = isVideo ? 0.3 : 1;
          const total = (index + shared + ratio * span) / items.length;
          setUploadProgress(
            total,
            `Subiendo ${index + 1} de ${items.length}${isVideo ? " (MP3)" : ""}: ${item.title} · ${Math.round(ratio * 100)}%`
          );
        }
      });
      uploaded += 1;
    } catch (err) {
      if (isOfflineError(err)) {
        try {
          await waOffline.queueUpload({
            file: fileToUpload,
            cover,
            fields: uploadFields
          });
          queued += 1;
          continue;
        } catch (queueErr) {
          failures.push({ name: item.title, message: friendlyError(queueErr) });
          continue;
        }
      }
      failures.push({ name: item.title, message: friendlyError(err) });
    }
  }

  await finishUpload({ uploaded, failures, queued });
};

const runUpload = async () => {
  if (state.uploading) return;

  if (uploadMode === "auto") {
    await runAutoUpload();
    return;
  }

  const files = pendingFiles.slice();
  if (!files.length) {
    toast("Elegí al menos un archivo.", "error");
    return;
  }

  const title = files.length === 1 ? $("#uploadTitle")?.value.trim() || "" : "";
  const artist = $("#uploadArtist")?.value.trim() || "";
  const album = $("#uploadAlbum")?.value.trim() || "";
  const genre = $("#uploadGenre")?.value.trim() || "";
  const lyrics = files.length === 1 ? $("#uploadLyrics")?.value || "" : "";
  const cover = files.length === 1 ? selectedUploadCover() : null;
  const hasVideos = files.some((file) => WNVideo.isVideoFile(file));

  state.uploading = true;
  setUploadModeLocked(true);
  updateUploadSubmitState();
  const submit = $("#uploadSubmit");
  if (submit) {
    submit.disabled = true;
    const span = submit.querySelector("span");
    if (span) span.textContent = hasVideos ? "Convirtiendo…" : "Subiendo…";
  }

  // Se guarda qué había en la biblioteca para detectar las nuevas al terminar.
  uploadBaselineIds = new Set(state.trackById.keys());

  let uploaded = 0;
  let queued = 0;
  const failures = [];

  for (let index = 0; index < files.length; index += 1) {
    const file = files[index];
    const single = files.length === 1;
    const isVideo = WNVideo.isVideoFile(file);
    let fileToUpload = file;
    let duration = 0;
    let fileCover = single ? cover : null;
    let fieldsTitle = title;
    let fieldsArtist = artist;
    let fieldsAlbum = album;
    let fieldsGenre = genre;
    let fieldsAlbumArtist = "";
    let fieldsTrackNo = 0;
    let fieldsDiscNo = 0;
    let fieldsYear = null;
    let fieldsGainDb = null;

    if (isVideo) {
      // Los tags del video mandan cuando el usuario no escribió nada. Se
      // leen antes de convertir para que el MP3 no pierda título ni artista.
      let metadata = single ? pendingVideoMeta : null;
      if (!metadata) {
        try {
          metadata = await WNMetadata.readTrackMetadata(file);
        } catch (err) {
          metadata = null;
        }
      }

      if (!fieldsTitle && metadata?.title) fieldsTitle = metadata.title;
      if (!fieldsArtist && metadata?.artist) fieldsArtist = metadata.artist;
      if (!fieldsAlbum && metadata?.album) fieldsAlbum = metadata.album;
      if (!fieldsGenre && metadata?.genre) fieldsGenre = metadata.genre;
      fieldsAlbumArtist = metadata?.albumArtist || fieldsArtist;
      fieldsTrackNo = Number(metadata?.trackNo) || 0;
      fieldsDiscNo = Number(metadata?.discNo) || 0;
      fieldsYear = Number(metadata?.year) || null;
      fieldsGainDb = metadata?.gainDb ?? null;

      // La miniatura ya se tomó al elegir el video. En una tanda, cada
      // video trae la suya.
      if (single && !fileCover && pendingVideoCover) fileCover = pendingVideoCover;

      try {
        if (!fileCover && metadata?.coverBlob) {
          try {
            fileCover = await WNMetadata.prepareCoverForUpload(metadata.coverBlob, file.name);
          } catch (err) {
            fileCover = null;
          }
        }

        if (!fileCover) {
          setUploadProgress(
            index / files.length,
            files.length > 1
              ? `Tomando la miniatura ${index + 1} de ${files.length}…`
              : "Tomando la miniatura del video…"
          );
          fileCover = await WNVideo.extractThumbnail(file);
        }

        const converted = await WNVideo.convertToMp3(file, {
          onProgress: (ratio) => {
            const total = (index + ratio * 0.7) / files.length;
            const label =
              files.length === 1
                ? `Convirtiendo el video a MP3 · ${Math.round(ratio * 100)}%`
                : `Convirtiendo ${index + 1} de ${files.length}: ${file.name} · ${Math.round(ratio * 100)}%`;
            setUploadProgress(total, label);
          }
        });

        fileToUpload = converted.file;
        duration = converted.duration;
        if (fieldsGainDb === null && typeof WNMetadata.measureGain === "function") {
          try {
            fieldsGainDb = await WNMetadata.measureGain(fileToUpload);
          } catch (err) {
            fieldsGainDb = null;
          }
        }
      } catch (err) {
        failures.push({ name: file.name, message: friendlyError(err) });
        setUploadProgress((index + 1) / files.length, "Seguimos con el resto…");
        continue;
      }
    } else {
      setUploadProgress(index / files.length, `Preparando ${index + 1} de ${files.length}…`);
      duration = await readAudioDuration(file);

      // En una tanda cada archivo trae sus propios tags: no se pisan entre sí.
      let metadata = null;
      try {
        metadata = await WNMetadata.readTrackMetadata(file);
      } catch (err) {
        metadata = null;
      }
      if (metadata) {
        if (!fieldsTitle && metadata.title) fieldsTitle = metadata.title;
        if (!fieldsArtist && metadata.artist) fieldsArtist = metadata.artist;
        if (!fieldsAlbum && metadata.album) fieldsAlbum = metadata.album;
        if (!fieldsGenre && metadata.genre) fieldsGenre = metadata.genre;
        fieldsAlbumArtist = metadata.albumArtist || fieldsArtist;
        fieldsTrackNo = Number(metadata.trackNo) || 0;
        fieldsDiscNo = Number(metadata.discNo) || 0;
        fieldsYear = Number(metadata.year) || null;
        fieldsGainDb = metadata.gainDb ?? null;

        if (!fileCover && metadata.coverBlob) {
          try {
            fileCover = await WNMetadata.prepareCoverForUpload(metadata.coverBlob, file.name);
          } catch (err) {
            fileCover = null;
          }
        }
      }

      if (fieldsGainDb === null && typeof WNMetadata.measureGain === "function") {
        try {
          fieldsGainDb = await WNMetadata.measureGain(file);
        } catch (err) {
          fieldsGainDb = null;
        }
      }
    }

    const uploadFields = {
      pendingId: single ? uploadPrefill?.pendingId || "" : "",
      title: fieldsTitle,
      artist: fieldsArtist,
      album: fieldsAlbum,
      albumArtist: fieldsAlbumArtist,
      genre: fieldsGenre,
      trackNo: fieldsTrackNo,
      discNo: fieldsDiscNo,
      year: fieldsYear || "",
      gainDb: fieldsGainDb,
      lyrics: single ? lyrics : "",
      duration
    };

    try {
      await uploadTrackFile({
        file: fileToUpload,
        cover: fileCover,
        fields: uploadFields,
        onProgress: (ratio) => {
          // En un video, la conversión ocupa el primer 70% de su tramo.
          const shared = isVideo ? 0.7 : 0;
          const span = isVideo ? 0.3 : 1;
          const total = (index + shared + ratio * span) / files.length;
          const label =
            files.length === 1
              ? `${isVideo ? "Subiendo el MP3" : "Subiendo"} · ${Math.round(ratio * 100)}%`
              : `Subiendo ${index + 1} de ${files.length}${isVideo ? " (MP3)" : ""} · ${Math.round(ratio * 100)}%`;
          setUploadProgress(total, label);
        }
      });
      uploaded += 1;
    } catch (err) {
      if (isOfflineError(err)) {
        try {
          await waOffline.queueUpload({ file: fileToUpload, cover: fileCover, fields: uploadFields });
          queued += 1;
          continue;
        } catch (queueErr) {
          failures.push({ name: file.name, message: friendlyError(queueErr) });
          continue;
        }
      }
      failures.push({ name: file.name, message: friendlyError(err) });
    }
  }

  await finishUpload({ uploaded, failures, queued });
};

/* ------------------------------------------------------------
   Menú y edición de canciones
   ------------------------------------------------------------ */

const openTrackMenu = (trackId, playlistId = "") => {
  const track = trackById(trackId);
  if (!track) return;

  const liked = isLiked(track.id);
  const downloaded = waOffline.has(track.id);
  openModal({
    title: track.title,
    eyebrow: `${track.artist || "Artista desconocido"} · ${albumNameOf(track)}`,
    body: `
      <div class="menu-list">
        <button class="menu-item" data-action="menu-play" data-id="${track.id}">
          ${icon("play")} <span>Reproducir</span>
        </button>
        <button class="menu-item" data-action="menu-play-next" data-id="${track.id}">
          ${icon("next")} <span>Reproducir a continuación</span>
        </button>
        <button class="menu-item" data-action="menu-queue" data-id="${track.id}">
          ${icon("plus")} <span>Agregar a la cola</span>
        </button>
        <button class="menu-item" data-action="${downloaded ? "menu-offline-remove" : "menu-offline-save"}" data-id="${track.id}">
          ${icon(downloaded ? "check" : "download")}
          <span>${downloaded ? "Quitar copia sin conexión" : "Guardar copia sin conexión"}</span>
        </button>
        <button class="menu-item" data-action="menu-like" data-id="${track.id}">
          ${icon("heart")} <span>${liked ? "Quitar de Me gusta" : "Agregar a Me gusta"}</span>
        </button>
        <button class="menu-item" data-action="menu-add-playlist" data-id="${track.id}">
          ${icon("library")} <span>Agregar a una playlist</span>
        </button>
        ${playlistId
          ? `<button class="menu-item" data-action="menu-remove-playlist" data-id="${track.id}" data-playlist="${playlistId}">
              ${icon("x")} <span>Quitar de esta playlist</span>
            </button>`
          : ""}
        <button class="menu-item" data-action="menu-lyrics" data-id="${track.id}">
          ${icon("lyrics")} <span>${track.hasLyrics || String(track.lyrics || "").trim() ? "Editar letra" : "Agregar letra"}</span>
        </button>
        <button class="menu-item" data-action="menu-edit" data-id="${track.id}">
          ${icon("edit")} <span>Editar detalles</span>
        </button>
        <button class="menu-item menu-item--danger" data-action="menu-delete" data-id="${track.id}">
          ${icon("trash")} <span>Eliminar de mi biblioteca</span>
        </button>
      </div>`
  });
};

/* ------------------------------------------------------------
   Agregar canciones a la cola sin salir del reproductor
   ------------------------------------------------------------ */

const QUEUE_PICK_LIMIT = 60;
const QUEUE_PICK_FILTERS = [
  ["recent", "Recientes"],
  ["unplayed", "Sin escuchar"],
  ["liked", "Favoritas"],
  ["az", "A-Z"]
];

let queueAddQuery = "";
let queueAddFilter = "recent";
let queuePickIntent = "add";

const queuePickIsNextMode = () => queuePickIntent === "next";

const queuePickOption = (value, label) => {
  const active = value === queueAddFilter;
  return `<button class="queue-pick-filter${active ? " is-active" : ""}" type="button" role="tab" aria-selected="${active}" data-action="queue-pick-filter" data-filter="${value}">
    ${escapeHTML(label)}
  </button>`;
};

const queuePickPool = () => {
  const query = normalize(queueAddQuery);
  const queued = new Set(state.queue.filter((id) => isQueuedTrack(id)).map(Number));
  const recentIndex = new Map(state.recent.map((id, index) => [Number(id), index]));

  let tracks = state.tracks.filter((track) => {
    if (!query) return true;
    return normalize([track.title, track.artist, track.album, track.genre].join(" ")).includes(query);
  });

  if (queueAddFilter === "unplayed") {
    tracks = tracks.filter((track) => playStatsOf(track).count === 0);
  } else if (queueAddFilter === "liked") {
    tracks = tracks.filter((track) => isLiked(track.id));
  }

  const lastPlayedOf = (track) => {
    const time = new Date(playStatsOf(track).lastPlayedAt || 0).getTime();
    return Number.isFinite(time) ? time : 0;
  };
  const addedOf = (track) => {
    const time = new Date(track.createdAt || 0).getTime();
    return Number.isFinite(time) ? time : 0;
  };

  return tracks.sort((a, b) => {
    const queuedA = queued.has(Number(a.id)) ? 1 : 0;
    const queuedB = queued.has(Number(b.id)) ? 1 : 0;
    if (queuedA !== queuedB) return queuedA - queuedB;

    if (queueAddFilter === "az") return String(a.title).localeCompare(String(b.title), "es");
    if (queueAddFilter === "unplayed") return addedOf(b) - addedOf(a) || b.id - a.id;

    const playedA = lastPlayedOf(a);
    const playedB = lastPlayedOf(b);
    if (playedA !== playedB) return playedB - playedA;

    const recentA = recentIndex.has(Number(a.id)) ? recentIndex.get(Number(a.id)) : 9999;
    const recentB = recentIndex.has(Number(b.id)) ? recentIndex.get(Number(b.id)) : 9999;
    if (recentA !== recentB) return recentA - recentB;

    return addedOf(b) - addedOf(a) || a.id - b.id;
  });
};

const queuePickStateHTML = (queued, isNext = false) => {
  if (queuePickIsNextMode()) {
    return `${isNext ? icon("check") : icon("next")}<span>${isNext ? "Próxima" : "Elegir"}</span>`;
  }
  return `${queued ? icon("check") : icon("plus")}<span>${queued ? "En la cola" : "Agregar"}</span>`;
};

const queuePickRow = (track) => {
  const queued = isQueuedTrack(track.id);
  const isNext = Number(state.queue[state.queueIndex + 1]) === Number(track.id);
  const isCurrent = Number(state.currentTrackId) === Number(track.id);

  if (queuePickIsNextMode()) {
    return `<li class="queue-pick${isNext ? " is-queued" : ""}" data-queue-pick="${track.id}">
      <button class="queue-pick__row" type="button" data-action="next-pick-set" data-id="${track.id}" ${isCurrent ? "disabled" : ""} aria-label="${isCurrent ? `«${escapeHTML(track.title)}» ya está sonando` : `Elegir «${escapeHTML(track.title)}» como próxima canción`}">
        <span class="queue-pick__art">${coverHTML(track)}</span>
        <span class="queue-pick__info">
          <strong>${escapeHTML(track.title)}</strong>
          <small>${escapeHTML(track.artist || "Artista desconocido")} · ${formatTime(track.duration)}</small>
        </span>
        <span class="queue-pick__state">${isCurrent ? `${icon("wave")}<span>Sonando</span>` : queuePickStateHTML(false, isNext)}</span>
      </button>
      <button class="queue-pick__play" type="button" data-action="queue-pick-play" data-id="${track.id}" aria-label="Reproducir «${escapeHTML(track.title)}» ahora" title="Reproducir ahora">
        ${icon("play", "icon--fill")}
      </button>
    </li>`;
  }

  return `<li class="queue-pick${queued ? " is-queued" : ""}" data-queue-pick="${track.id}">
    <button class="queue-pick__row" type="button" data-action="queue-pick-add" data-id="${track.id}" ${queued ? "disabled" : ""} aria-label="${queued ? `«${escapeHTML(track.title)}» ya está en la cola` : `Agregar «${escapeHTML(track.title)}» a la cola`}">
      <span class="queue-pick__art">${coverHTML(track)}</span>
      <span class="queue-pick__info">
        <strong>${escapeHTML(track.title)}</strong>
        <small>${escapeHTML(track.artist || "Artista desconocido")} · ${formatTime(track.duration)}</small>
      </span>
      <span class="queue-pick__state">${queuePickStateHTML(queued)}</span>
    </button>
    <button class="queue-pick__play" type="button" data-action="queue-pick-play" data-id="${track.id}" aria-label="Reproducir «${escapeHTML(track.title)}» ahora" title="Reproducir ahora">
      ${icon("play", "icon--fill")}
    </button>
  </li>`;
};

const queuePickerSummary = () => {
  const summary = $("#queuePickerSummary");
  if (!summary) return;
  if (queuePickIsNextMode()) {
    summary.textContent = nextUpTrack()
      ? `Ahora sigue «${nextUpTrack().title}»`
      : "Elegí la canción que suene después";
    return;
  }
  const pending = queueUpcomingCount();
  summary.textContent = !state.queue.length
    ? "La cola está vacía"
    : pending
      ? `${plural(pending, "canción en espera", "canciones en espera")}`
      : "No hay canciones en espera";
};

const renderQueuePickerList = () => {
  const list = $("#queuePickerList");
  if (!list) return;

  const pool = queuePickPool();
  const shown = pool.slice(0, QUEUE_PICK_LIMIT);
  list.innerHTML = shown.length
    ? shown.map(queuePickRow).join("")
    : `<li class="queue-pick-empty">${icon("search")} <span>No hay canciones con ese filtro. Probá con otra búsqueda.</span></li>`;

  const meta = $("#queuePickerMeta");
  if (meta) {
    meta.textContent = pool.length
      ? `${plural(pool.length, "coincidencia", "coincidencias")}${
          pool.length > QUEUE_PICK_LIMIT ? ` · mostrando ${QUEUE_PICK_LIMIT}` : ""
        }`
      : "Sin coincidencias";
  }

  $$(".queue-pick-filter", modalBody).forEach((button) => {
    const active = button.dataset.filter === queueAddFilter;
    button.classList.toggle("is-active", active);
    button.setAttribute("aria-selected", String(active));
  });

  const addAll = modalBody.querySelector('[data-action="queue-pick-add-all"]');
  if (addAll) addAll.disabled = !pool.some((track) => !isQueuedTrack(track.id));
  queuePickerSummary();
};

const markQueuePickQueued = (trackId) => {
  const row = modalBody.querySelector(`[data-queue-pick="${Number(trackId)}"]`);
  if (!row) return;
  row.classList.add("is-queued");
  const button = row.querySelector(".queue-pick__row");
  if (button) {
    button.disabled = true;
    button.setAttribute("aria-label", "En la cola");
  }
  const status = row.querySelector(".queue-pick__state");
  if (status) status.innerHTML = queuePickStateHTML(true);
  const addAll = modalBody.querySelector('[data-action="queue-pick-add-all"]');
  if (addAll) addAll.disabled = !queuePickPool().some((track) => !isQueuedTrack(track.id));
  queuePickerSummary();
};

const addQueuePick = (trackId) => {
  const result = addToQueue(trackId, { silent: true });
  if (result === "added" || result === "started") {
    haptic(9);
    markQueuePickQueued(trackId);
    return result;
  }
  if (result === "duplicate") toast("Esa canción ya está en la cola");
  return result;
};

const openQueueAdd = (intent = "add") => {
  queuePickIntent = intent === "next" ? "next" : "add";
  const pickingNext = queuePickIsNextMode();

  if (!state.tracks.length) {
    openModal({
      title: pickingNext ? "Elegir la próxima" : "Agregar a la cola",
      eyebrow: "Tu música",
      body: `
        <p class="modal__text">Todavía no hay canciones en tu biblioteca. Subí tu música y después armá la cola desde acá.</p>
        <div class="modal__actions">
          <button class="btn btn--ghost" data-action="close-modal">Cerrar</button>
          <button class="btn btn--primary" data-action="open-upload">${icon("upload")} Subir música</button>
        </div>`
    });
    return;
  }

  queueAddQuery = "";
  queueAddFilter = "recent";

  openModal({
    title: pickingNext ? "Elegir la próxima" : "Agregar a la cola",
    eyebrow: pickingNext ? "A continuación" : "Cola de reproducción",
    focus: !isMobilePlayer(),
    body: `
      <div class="queue-picker">
        <label class="queue-picker__search">
          ${icon("search")}
          <input id="queuePickerSearch" type="search" placeholder="Buscar canción, artista o álbum…" autocomplete="off" spellcheck="false" aria-label="${pickingNext ? "Buscar la próxima canción" : "Buscar canciones para agregar a la cola"}" />
          <button class="queue-picker__clear" type="button" data-action="queue-pick-clear" aria-label="Limpiar búsqueda">${icon("x")}</button>
        </label>
        <div class="queue-picker__filters" role="tablist" aria-label="Filtrar canciones">
          ${QUEUE_PICK_FILTERS.map(([value, label]) => queuePickOption(value, label)).join("")}
        </div>
        <p class="queue-picker__meta" id="queuePickerMeta"></p>
        <ul class="queue-picker__list" id="queuePickerList"></ul>
        <div class="queue-picker__foot">
          <span class="queue-picker__summary" id="queuePickerSummary" aria-live="polite"></span>
          <div class="queue-picker__foot-actions">
            <button class="btn btn--ghost btn--small" data-action="close-modal">Listo</button>
            ${
              pickingNext
                ? ""
                : `<button class="btn btn--soft btn--small" data-action="queue-pick-add-all">${icon("queue-add")} Agregar todas</button>`
            }
          </div>
        </div>
      </div>`
  });

  const input = $("#queuePickerSearch");
  input?.addEventListener("input", () => {
    queueAddQuery = input.value;
    renderQueuePickerList();
  });
  input?.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    if (pickingNext) {
      const first = queuePickPool().find((track) => Number(track.id) !== Number(state.currentTrackId));
      if (first && setNextTrack(first.id)) {
        closeModal(true);
        haptic([8, 20, 8]);
        toast(`«${first.title}» suena a continuación`);
        highlightNextInQueue({ silent: true });
      }
      return;
    }
    const first = queuePickPool().find((track) => !isQueuedTrack(track.id));
    if (first) addQueuePick(first.id);
  });

  renderQueuePickerList();
};

const RANDOM_EXCLUDE_LIMIT = 80;
let randomExcludeQuery = "";

const randomExcludeMatches = () => {
  const term = normalize(randomExcludeQuery);
  return state.tracks.filter((track) => {
    if (!term) return true;
    const haystack = normalize(
      `${track.title || ""} ${track.artist || ""} ${track.album || ""} ${track.genre || ""}`
    );
    return haystack.includes(term);
  });
};

const randomExcludeRow = (track) => {
  const excluded = isRandomExcluded(track.id);
  const label = `Incluir «${track.title}» en el aleatorio`;

  return `<li class="queue-pick random-pick${excluded ? " is-excluded" : ""}" data-random-pick="${track.id}">
    <button class="queue-pick__row" type="button" role="switch" aria-checked="${!excluded}" data-action="random-exclude-toggle" data-id="${track.id}" aria-label="${escapeHTML(label)}">
      <span class="queue-pick__art">${coverHTML(track)}</span>
      <span class="queue-pick__info">
        <strong>${escapeHTML(track.title)}</strong>
        <small>${escapeHTML(track.artist || "Artista desconocido")}</small>
      </span>
      <span class="switch random-pick__switch" aria-hidden="true"><span class="switch__thumb"></span></span>
    </button>
  </li>`;
};

const syncRandomExcludedSettings = () => {
  const node = $("#randomExcludedSummary");
  if (!node) return;
  const count = randomExcludedCount();
  node.textContent = count
    ? `${plural(count, "canción fuera", "canciones fuera")} del aleatorio.`
    : "Toda tu biblioteca entra en el aleatorio.";
};

const renderRandomExclusions = () => {
  const list = $("#randomExcludeList");
  if (!list) return;

  const matches = randomExcludeMatches();
  const excluded = matches.filter((track) => isRandomExcluded(track.id));
  const included = matches.filter((track) => !isRandomExcluded(track.id));
  const shown = [...excluded, ...included].slice(0, RANDOM_EXCLUDE_LIMIT);

  list.innerHTML = shown.length
    ? shown.map(randomExcludeRow).join("")
    : `<li class="queue-pick-empty">${icon("search")} <span>No hay canciones con esa búsqueda.</span></li>`;

  const meta = $("#randomExcludeMeta");
  if (meta) {
    meta.textContent = matches.length
      ? `${plural(matches.length, "coincidencia", "coincidencias")}${
          matches.length > RANDOM_EXCLUDE_LIMIT ? ` · mostrando ${RANDOM_EXCLUDE_LIMIT}` : ""
        }`
      : "Sin coincidencias";
  }

  const count = randomExcludedCount();
  const total = state.tracks.length;
  const summary = $("#randomExcludeSummary");
  if (summary) {
    summary.textContent = total
      ? `${Math.max(0, total - count)} de ${total} canciones entran en el aleatorio`
      : "Todavía no hay canciones en tu biblioteca";
  }

  const clearAll = modalBody.querySelector('[data-action="random-exclude-clear-all"]');
  if (clearAll) clearAll.disabled = count === 0;
};

const openRandomExclusions = () => {
  randomExcludeQuery = "";

  openModal({
    title: "Canciones fuera del aleatorio",
    eyebrow: "Configuración",
    body: `
      <div class="queue-picker">
        <label class="queue-picker__search">
          ${icon("search")}
          <input id="randomExcludeSearch" type="search" placeholder="Buscar en tu biblioteca…" autocomplete="off" spellcheck="false" aria-label="Buscar canciones para el aleatorio" data-autofocus />
          <button class="queue-picker__clear" type="button" data-action="random-exclude-search-clear" aria-label="Limpiar búsqueda">${icon("x")}</button>
        </label>
        <p class="queue-picker__meta" id="randomExcludeMeta"></p>
        <ul class="queue-picker__list" id="randomExcludeList"></ul>
        <div class="queue-picker__foot">
          <span class="queue-picker__summary" id="randomExcludeSummary" aria-live="polite"></span>
          <div class="queue-picker__foot-actions">
            <button class="btn btn--ghost btn--small" type="button" data-action="random-exclude-clear-all">Incluir todas</button>
            <button class="btn btn--primary btn--small" type="button" data-action="close-modal">Listo</button>
          </div>
        </div>
      </div>`
  });

  const input = $("#randomExcludeSearch");
  input?.addEventListener("input", () => {
    randomExcludeQuery = input.value;
    renderRandomExclusions();
  });
  renderRandomExclusions();
};

/* ------------------------------------------------------------
   Menú contextual de tarjetas
   ------------------------------------------------------------ */

let cardMenuEl = null;
let cardMenuOpenedAt = 0;

const cardMenuItem = ({ action, iconName, label, danger = false, data = {} }) => {
  const attrs = Object.entries(data)
    .map(([key, value]) => `data-${key}="${escapeHTML(value)}"`)
    .join(" ");
  return `<button type="button" class="menu-item${danger ? " menu-item--danger" : ""}" role="menuitem" data-action="${action}" ${attrs}>
    ${icon(iconName)} <span>${escapeHTML(label)}</span>
  </button>`;
};

const cardMenuData = (card) => {
  const type = card.dataset.card;

  if (type === "album") {
    const album = allAlbums().find((item) => item.id === card.dataset.id);
    if (!album) return null;
    return {
      art: coverHTML(album),
      title: album.title,
      eyebrow: `Álbum · ${plural(album.tracks.length, "pista", "pistas")}`,
      items: [
        cardMenuItem({ action: "play-album", iconName: "play", label: "Reproducir", data: { id: album.id } }),
        cardMenuItem({
          action: "shuffle-album",
          iconName: "shuffle",
          label: "Reproducir aleatorio",
          data: { id: album.id }
        }),
        cardMenuItem({
          action: "queue-album",
          iconName: "queue-add",
          label: "Agregar a continuación",
          data: { id: album.id }
        }),
        cardMenuItem({ action: "open-album", iconName: "disc", label: "Abrir álbum", data: { id: album.id } })
      ]
    };
  }

  if (type === "playlist") {
    const playlist = playlistById(card.dataset.id);
    if (!playlist) return null;
    return {
      art: coverHTML(playlistCover(playlist)),
      title: playlist.name,
      eyebrow: `Playlist · ${plural(playlist.trackIds.length, "pista", "pistas")}`,
      items: [
        cardMenuItem({
          action: "play-playlist",
          iconName: "play",
          label: "Reproducir",
          data: { id: playlist.id }
        }),
        cardMenuItem({
          action: "shuffle-playlist",
          iconName: "shuffle",
          label: "Reproducir aleatorio",
          data: { id: playlist.id }
        }),
        cardMenuItem({
          action: "queue-playlist",
          iconName: "queue-add",
          label: "Agregar a continuación",
          data: { id: playlist.id }
        }),
        cardMenuItem({
          action: "open-playlist",
          iconName: "list",
          label: "Abrir playlist",
          data: { id: playlist.id }
        }),
        cardMenuItem({ action: "playlist-edit", iconName: "edit", label: "Editar playlist", data: { id: playlist.id } }),
        cardMenuItem({
          action: "playlist-delete",
          iconName: "trash",
          label: "Eliminar playlist",
          danger: true,
          data: { id: playlist.id }
        })
      ]
    };
  }

  if (type === "catalog") {
    const kind = card.dataset.kind === "genre" ? "genre" : "artist";
    const group = catalogGroup(kind, card.dataset.name);
    if (!group) return null;
    const kindLabel = kind === "genre" ? "Género" : "Artista";
    return {
      art: catalogArt(group),
      title: group.name,
      eyebrow: `${kindLabel} · ${plural(group.count, "canción", "canciones")}`,
      items: [
        cardMenuItem({
          action: "catalog-play",
          iconName: "play",
          label: "Reproducir",
          data: { kind, name: group.name }
        }),
        cardMenuItem({
          action: "shuffle-catalog",
          iconName: "shuffle",
          label: "Reproducir aleatorio",
          data: { kind, name: group.name }
        }),
        cardMenuItem({
          action: "queue-catalog",
          iconName: "queue-add",
          label: "Agregar a continuación",
          data: { kind, name: group.name }
        }),
        cardMenuItem({
          action: "catalog-edit",
          iconName: "edit",
          label: kind === "genre" ? "Editar género" : "Editar artista",
          data: { kind, name: group.name }
        })
      ]
    };
  }

  return null;
};

const closeCardMenu = () => {
  if (!cardMenuEl) return false;
  cardMenuEl.remove();
  cardMenuEl = null;
  return true;
};

// El navegador puede emitir un scroll justo después de abrir el menú (por
// ejemplo, al llevar la tarjeta a la vista). Ese primer impulso no lo cierra.
const closeCardMenuOnScroll = () => {
  if (!cardMenuEl) return;
  if (performance.now() - cardMenuOpenedAt < 320) return;
  closeCardMenu();
};

const openCardMenu = (card, x, y) => {
  closeCardMenu();
  const data = cardMenuData(card);
  if (!data) return;

  const menu = document.createElement("div");
  menu.className = "context-menu";
  menu.setAttribute("role", "menu");
  menu.setAttribute("aria-label", `Acciones para ${data.title}`);
  menu.tabIndex = -1;
  menu.innerHTML = `
    <div class="context-menu__head">
      <span class="context-menu__art">${data.art}</span>
      <span class="context-menu__meta">
        <strong>${escapeHTML(data.title)}</strong>
        <small>${data.eyebrow}</small>
      </span>
    </div>
    <div class="context-menu__list">${data.items.join("")}</div>`;
  menu.addEventListener("click", closeCardMenu);

  document.body.appendChild(menu);
  cardMenuEl = menu;
  cardMenuOpenedAt = performance.now();

  const margin = 10;
  const rect = menu.getBoundingClientRect();
  let left = x;
  let top = y;
  if (left + rect.width + margin > window.innerWidth) {
    left = Math.max(margin, window.innerWidth - rect.width - margin);
  }
  if (top + rect.height + margin > window.innerHeight) {
    top = Math.max(margin, y - rect.height);
  }
  top = Math.max(margin, Math.min(top, window.innerHeight - rect.height - margin));
  left = Math.max(margin, left);
  menu.style.left = `${Math.round(left)}px`;
  menu.style.top = `${Math.round(top)}px`;
  menu.classList.add("is-open");
  menu.focus({ preventScroll: true });
};

const openTrackEdit = async (trackId, { focusLyrics = false } = {}) => {
  const track = trackById(trackId);
  if (!track) return;

  // La letra ya no viaja con la biblioteca: se pide antes de abrir para no
  // guardar un formulario vacío encima del texto que ya existía.
  if (track.lyrics === undefined && track.hasLyrics) {
    try {
      await ensureTrackLyrics(track);
    } catch (err) {
      toast("No se pudo cargar la letra. Probá de nuevo.", "error");
      return;
    }
  }
  if (track.lyrics === undefined) track.lyrics = "";

  const originalCoverUrl = String(track.coverUrl || "");
  let editCoverFile = null;
  let editCoverPreview = "";
  let editCoverRemoved = false;

  const coverArtHTML = (coverUrl) =>
    coverHTML({ title: track.title, coverUrl: String(coverUrl || "") });

  openModal({
    title: "Editar canción",
    eyebrow: "Detalles",
    body: `
      <form class="form" id="editForm">
        <div class="catalog-edit" id="editCoverDrop">
          <div class="catalog-edit__art" id="editTrackArt">${coverArtHTML(originalCoverUrl)}</div>
          <div class="catalog-edit__fields">
            <p class="catalog-edit__hint"><strong>Miniatura</strong></p>
            <div class="catalog-edit__actions">
              <label class="btn btn--soft btn--small catalog-edit__pick">
                <input type="file" id="editCoverInput" accept="image/jpeg,image/png,image/webp" class="catalog-edit__input" />
                ${icon("upload")} <span>Cambiar imagen</span>
              </label>
              <button type="button" class="btn btn--ghost btn--small" id="editCoverClear" ${originalCoverUrl ? "" : "hidden"}>Quitar</button>
            </div>
            <p class="catalog-edit__note">Arrastrá una imagen sobre la portada o elegí un archivo. JPG, PNG o WEBP.</p>
          </div>
        </div>
        <label class="field">
          <span>Título</span>
          <input name="title" maxlength="160" value="${escapeHTML(track.title)}" required ${focusLyrics ? "" : "data-autofocus"} />
        </label>
        <div class="form-grid">
          <label class="field">
            <span>Artista</span>
            <input name="artist" maxlength="120" value="${escapeHTML(track.artist)}" />
          </label>
          <label class="field">
            <span>Álbum</span>
            <input name="album" maxlength="120" value="${escapeHTML(track.album)}" />
          </label>
          <label class="field">
            <span>Género</span>
            <input name="genre" maxlength="60" value="${escapeHTML(track.genre)}" />
          </label>
          <label class="field">
            <span>Artista del álbum</span>
            <input name="albumArtist" maxlength="120" value="${escapeHTML(track.albumArtist || "")}" />
          </label>
          <label class="field">
            <span>Año</span>
            <input name="year" type="number" inputmode="numeric" min="1000" max="2999" placeholder="1969" value="${track.year || ""}" />
          </label>
          <label class="field">
            <span>Pista</span>
            <input name="trackNo" type="number" inputmode="numeric" min="0" max="999" placeholder="1" value="${track.trackNo || ""}" />
          </label>
          <label class="field">
            <span>Disco</span>
            <input name="discNo" type="number" inputmode="numeric" min="0" max="99" placeholder="1" value="${track.discNo || ""}" />
          </label>
        </div>
        <label class="field lyrics-field">
          <span>Letra</span>
          <textarea name="lyrics" rows="10" maxlength="20000" placeholder="Pegá la letra de la canción" ${focusLyrics ? "data-autofocus" : ""}>${escapeHTML(track.lyrics || "")}</textarea>
        </label>
        <div class="modal__actions">
          <button type="button" class="btn btn--ghost" data-action="close-modal">Cancelar</button>
          <button type="submit" class="btn btn--primary">${icon("check")} Guardar</button>
        </div>
      </form>`
  });

  // Al entrar desde «Agregar letra», la letra queda a la vista y no al final
  // de un formulario largo.
  if (focusLyrics) {
    requestAnimationFrame(() => {
      $("#editForm")?.querySelector('[name="lyrics"]')?.scrollIntoView({
        block: "center",
        behavior: "smooth"
      });
    });
  }

  const form = $("#editForm");
  const coverInput = $("#editCoverInput");
  const coverClear = $("#editCoverClear");
  const art = $("#editTrackArt");

  const refreshCoverArt = () => {
    if (!art) return;
    if (editCoverPreview) {
      art.innerHTML = `<img class="cover cover--photo" src="${escapeHTML(editCoverPreview)}" alt="" />`;
      return;
    }
    art.innerHTML = coverArtHTML(editCoverRemoved ? "" : originalCoverUrl);
  };

  const refreshCoverClear = () => {
    if (!coverClear) return;
    coverClear.hidden = !(editCoverFile || (originalCoverUrl && !editCoverRemoved));
  };

  // La imagen queda lista apenas se elige o se suelta. La vista previa puede
  // tardar unos milisegundos y no debe decidir si la miniatura se guarda o no.
  const applyEditCoverFile = (file) => {
    if (!file) return false;
    if (file.size > 25 * 1024 * 1024) {
      toast("La imagen es demasiado grande. Probá con una de menos de 25 MB.", "error");
      if (coverInput) coverInput.value = "";
      return false;
    }
    if (!/^image\//i.test(String(file.type || "")) && !/\.(jpe?g|png|webp)$/i.test(file.name || "")) {
      toast("La miniatura tiene que ser una imagen JPG, PNG o WEBP.", "error");
      if (coverInput) coverInput.value = "";
      return false;
    }

    editCoverFile = file;
    editCoverRemoved = false;
    refreshCoverClear();

    const reader = new FileReader();
    reader.onload = () => {
      if (editCoverFile !== file) return;
      editCoverPreview = String(reader.result || "");
      refreshCoverArt();
    };
    reader.onerror = () => {
      if (editCoverFile !== file) return;
      editCoverFile = null;
      editCoverPreview = "";
      if (coverInput) coverInput.value = "";
      refreshCoverArt();
      refreshCoverClear();
      toast("No se pudo leer la imagen. Probá con otra.", "error");
    };
    reader.readAsDataURL(file);
    return true;
  };

  coverInput?.addEventListener("change", () => {
    applyEditCoverFile(coverInput.files?.[0] || null);
  });

  // Soltar una imagen sobre la portada evita abrir el selector del sistema.
  bindCoverDropZone($("#editCoverDrop"), applyEditCoverFile);

  coverClear?.addEventListener("click", () => {
    editCoverFile = null;
    editCoverPreview = "";
    editCoverRemoved = true;
    if (coverInput) coverInput.value = "";
    refreshCoverArt();
    refreshCoverClear();
  });

  form?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const title = form.title.value.trim();
    if (!title) {
      toast("La canción necesita un título.", "error");
      return;
    }

    const submit = form.querySelector('button[type="submit"]');
    if (submit) submit.disabled = true;

    try {
      const cover = editCoverFile
        ? await WNMetadata.prepareCoverForUpload(editCoverFile, title)
        : null;
      if (editCoverFile && !cover) {
        throw new Error("La miniatura tiene que ser una imagen JPG, PNG o WEBP.");
      }

      const result = await updateTrackDetails({
        trackId: track.id,
        fields: {
          title,
          artist: form.artist.value.trim(),
          album: form.album.value.trim(),
          albumArtist: form.albumArtist.value.trim(),
          genre: form.genre.value.trim(),
          trackNo: Number(form.trackNo.value) || 0,
          discNo: Number(form.discNo.value) || 0,
          year: form.year.value.trim(),
          lyrics: form.lyrics.value
        },
        cover,
        removeCover: editCoverRemoved
      });

      // Sin una URL nueva no hay miniatura que mostrar: mejor avisar que
      // cerrar el formulario con un éxito que no ocurrió.
      if (cover && (!result?.track?.coverUrl || result.track.coverUrl === originalCoverUrl)) {
        throw new Error("No se pudo guardar la miniatura. Probá de nuevo.");
      }

      // La copia sin conexión tiene que mostrar la miniatura nueva antes de
      // volver a pintar la biblioteca.
      if ((cover || editCoverRemoved) && typeof waOffline !== "undefined" && waOffline.updateTrackCover) {
        try {
          await waOffline.updateTrackCover(track.id, result?.track?.coverUrl || "");
        } catch (err) {
          /* la copia local se puede volver a descargar */
        }
      }

      await refreshLibrary();
      renderSidebarPlaylists();
      renderView({ resetScroll: false });
      updateNowPlaying();
      closeModal(true);
      toast("Canción actualizada.");
    } catch (err) {
      if (isOfflineError(err) && !editCoverFile && !editCoverRemoved) {
        const fields = {
          title,
          artist: form.artist.value.trim(),
          album: form.album.value.trim(),
          albumArtist: form.albumArtist.value.trim(),
          genre: form.genre.value.trim(),
          trackNo: Number(form.trackNo.value) || 0,
          discNo: Number(form.discNo.value) || 0,
          year: Number(form.year.value) || null,
          lyrics: form.lyrics.value
        };
        Object.assign(track, fields, {
          hasLyrics: Boolean(fields.lyrics.trim()),
          year: fields.year || 0
        });
        queueMutation({ type: "track-update", trackId: track.id, fields });
        persistLibraryCache();
        renderSidebarPlaylists();
        renderView({ resetScroll: false });
        updateNowPlaying();
        closeModal(true);
        toast("Cambios guardados. Se sincronizan al volver la conexión.");
      } else {
        toast(friendlyError(err), "error");
        if (submit) submit.disabled = false;
      }
    }
  });
};

// Edición en lote: los datos marcados se aplican a todas las canciones
// seleccionadas, una por una. Lo que no se marca no se toca; un campo
// marcado y vacío limpia ese dato en todas.
const openBulkTrackEdit = () => {
  const tracks = selectedTracks();
  if (!tracks.length) return;

  const fields = [
    { name: "artist", label: "Artista", max: 120 },
    { name: "album", label: "Álbum", max: 120 },
    { name: "genre", label: "Género", max: 60 },
    { name: "albumArtist", label: "Artista del álbum", max: 120 },
    { name: "year", label: "Año", type: "number", placeholder: "Vacío: sin año" }
  ];

  const rows = fields
    .map((field) => {
      const inputAttrs =
        field.type === "number"
          ? `name="${field.name}" type="number" inputmode="numeric" min="1000" max="2999" placeholder="${field.placeholder}" disabled`
          : `name="${field.name}" maxlength="${field.max}" disabled`;
      return `<div class="bulk-field">
        <label class="bulk-field__toggle"><input type="checkbox" data-bulk-toggle="${field.name}" /> <span>Cambiar ${field.label.toLowerCase()}</span></label>
        <label class="field"><span>${field.label}</span><input ${inputAttrs} /></label>
      </div>`;
    })
    .join("");

  const preview = tracks.slice(0, 5).map((track) => escapeHTML(track.title)).join(" · ");
  const extra = tracks.length > 5 ? ` y ${tracks.length - 5} más` : "";

  openModal({
    title: `Editar ${tracks.length} ${tracks.length === 1 ? "canción" : "canciones"}`,
    eyebrow: "Edición en lote",
    body: `<form class="form" id="bulkEditForm">
        <p class="modal__text">${preview}${extra}</p>
        <p class="form__hint">Marcá los datos que querés cambiar. Lo que no marques queda como está; un campo marcado y vacío se borra.</p>
        <div class="bulk-edit-fields">${rows}</div>
        <div class="modal__actions">
          <button type="button" class="btn btn--ghost" data-action="close-modal">Cancelar</button>
          <button type="submit" class="btn btn--primary">${icon("check")} Aplicar</button>
        </div>
      </form>`
  });

  const form = $("#bulkEditForm");
  if (!form) return;

  form.querySelectorAll("[data-bulk-toggle]").forEach((toggle) => {
    toggle.addEventListener("change", () => {
      const input = form.elements[toggle.dataset.bulkToggle];
      if (!input) return;
      input.disabled = !toggle.checked;
      if (toggle.checked) input.focus({ preventScroll: true });
    });
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const enabled = {};
    fields.forEach((field) => {
      enabled[field.name] = Boolean(form.querySelector(`[data-bulk-toggle="${field.name}"]`)?.checked);
    });
    const values = {};
    fields.forEach((field) => {
      values[field.name] = form.elements[field.name]?.value ?? "";
    });
    const changes = bulkEditPayload(values, enabled);
    if (!Object.keys(changes).length) {
      toast("Marcá al menos un dato para cambiar.", "error");
      return;
    }
    if ("year" in changes && !bulkEditYearValid(changes.year)) {
      toast("El año tiene que estar entre 1000 y 2999, o quedar vacío.", "error");
      return;
    }

    const submit = form.querySelector("button[type=submit]");
    if (submit) submit.disabled = true;

    let saved = 0;
    let queued = 0;
    let failed = 0;

    for (let index = 0; index < tracks.length; index += 1) {
      const track = tracks[index];
      if (submit) {
        submit.innerHTML = icon("check") + " " + (index + 1) + " de " + tracks.length;
      }
      try {
        await updateTrackDetails({ trackId: track.id, fields: changes });
        saved += 1;
      } catch (err) {
        if (isOfflineError(err)) {
          const offline = bulkEditOfflineFields(changes);
          Object.assign(track, offline);
          if ("year" in offline) track.year = offline.year || 0;
          queueMutation({ type: "track-update", trackId: track.id, fields: offline });
          queued += 1;
        } else {
          failed += 1;
        }
      }
    }

    if (saved) {
      try {
        await refreshLibrary();
      } catch (err) {
        /* los cambios ya quedaron guardados; la lista se actualiza sola */
      }
    } else if (queued) {
      persistLibraryCache();
    }

    setSelectionMode(false);
    renderSidebarPlaylists();
    renderView({ resetScroll: false });
    updateNowPlaying();
    closeModal(true);

    const applied = saved + queued;
    toast(
      failed
        ? applied + " actualizadas, " + failed + " sin cambios."
        : applied === 1
          ? "Canción actualizada."
          : applied + " canciones actualizadas." + (queued ? " Se sincronizan al volver la conexión." : ""),
      failed ? "error" : "ok"
    );
  });
};

// Lista de lo que todavía no llegó a la cuenta. Cada fila es un cambio
// concreto: una subida, un "me gusta", una edición o un orden de playlist.
const syncMutationRow = (mutation) => {
  const track = trackById(mutation.trackId);
  const playlist = state.playlists.find(
    (item) => Number(item.id) === Number(mutation.playlistId)
  );

  switch (mutation.type) {
    case "like":
    case "unlike":
      return {
        title: track?.title || "Canción",
        detail: mutation.type === "like" ? "Me gusta" : "Me gusta quitado"
      };
    case "playlist-add":
      return {
        title: playlist?.name || "Playlist",
        detail: track ? `Agregar «${track.title}»` : "Agregar canción"
      };
    case "playlist-remove":
      return {
        title: playlist?.name || "Playlist",
        detail: track ? `Quitar «${track.title}»` : "Quitar canción"
      };
    case "playlist-order":
      return { title: playlist?.name || "Playlist", detail: "Orden de canciones" };
    case "track-update":
      return { title: track?.title || "Canción", detail: "Datos editados" };
    case "album-update":
      return { title: mutation.currentAlbum || "Álbum", detail: "Datos del álbum" };
    default:
      return { title: "Cambio", detail: "" };
  }
};

const openSyncPanel = async () => {
  let uploads = [];
  try {
    uploads = await waOffline.pendingUploads();
  } catch (err) {
    uploads = [];
  }

  const mutations =
    typeof readPendingMutations === "function" ? readPendingMutations() : [];
  const rows = [
    ...uploads.map((item) => ({
      title: item.fields?.title || item.file?.name || "Archivo",
      detail: "Subida pendiente"
    })),
    ...mutations.map(syncMutationRow)
  ];

  openModal({
    title: "Cambios en espera",
    eyebrow: "Sincronización",
    body: `
      <div class="sync-panel">
        ${
          rows.length
            ? `<ul class="sync-list">${rows
                .map(
                  (row) => `<li class="sync-item">
                    <span class="sync-item__icon">${icon("cloud")}</span>
                    <span class="sync-item__copy">
                      <strong>${escapeHTML(row.title)}</strong>
                      <small>${escapeHTML(row.detail)}</small>
                    </span>
                    <span class="sync-item__state">En espera</span>
                  </li>`
                )
                .join("")}</ul>`
            : `<p class="sync-panel__empty">No hay cambios esperando.</p>`
        }
        <div class="sync-panel__actions">
          <button class="btn btn--primary" type="button" data-action="sync-now">${icon("cloud")} Subir ahora</button>
          <button class="btn btn--ghost" type="button" data-action="close-modal">Cerrar</button>
        </div>
      </div>`
  });
};

const openPlaybackOptions = () => {
  const active = state.sleepTimer;
  const sleepMinutes = [5, 15, 30, 45, 60];

  openModal({
    title: "Reproducción",
    eyebrow: "Sonido",
    body: `
      <div class="playback-options">
        <div class="playback-options__block">
          <h3>Temporizador</h3>
          <p class="playback-options__hint">La música baja de volumen y se pausa sola.</p>
          <div class="sleep-grid">
            ${sleepMinutes
              .map(
                (minutes) => `<button class="sleep-option${active === String(minutes) ? " is-active" : ""}" type="button" data-action="sleep-set" data-minutes="${minutes}">
                  <strong>${minutes}</strong><span>min</span>
                </button>`
              )
              .join("")}
          </div>
          <button class="sleep-end${active === "end" ? " is-active" : ""}" type="button" data-action="sleep-end">
            ${icon("clock")} <span>Al terminar la canción</span>
          </button>
          ${active !== "off"
            ? `<button class="btn btn--ghost btn--small playback-options__stop" type="button" data-action="sleep-off">Desactivar temporizador</button>`
            : ""}
        </div>

        <div class="playback-options__block">
          <label class="playback-check">
            <input type="checkbox" id="fadeTracksToggle" ${state.fadeTracks ? "checked" : ""} />
            <span>
              <strong>Fundido</strong>
              <small>Suaviza al pausar, reanudar y cambiar de canción.</small>
            </span>
          </label>
          <label class="playback-check">
            <input type="checkbox" id="normalizeToggle" ${state.normalize ? "checked" : ""} />
            <span>
              <strong>Ajustar volumen por canción</strong>
              <small>Usa la ganancia guardada en el archivo.</small>
            </span>
          </label>
        </div>
      </div>`
  });

  $("#fadeTracksToggle")?.addEventListener("change", (event) => {
    state.fadeTracks = event.target.checked;
    writeJSON(STORAGE.fadeTracks, state.fadeTracks);
    applyPlaybackVolume();
    syncSettingsState();
  });

  $("#normalizeToggle")?.addEventListener("change", (event) => {
    state.normalize = event.target.checked;
    writeJSON(STORAGE.normalize, state.normalize);
    applyPlaybackVolume();
    syncSettingsState();
  });
};

const openAlbumEdit = (albumId) => {
  const album = allAlbums().find((item) => item.id === albumId);
  if (!album) return;

  openModal({
    title: "Editar álbum",
    eyebrow: "Metadatos",
    body: `
      <form class="form" id="albumEditForm">
        <label class="field">
          <span>Álbum</span>
          <input name="album" maxlength="120" value="${escapeHTML(album.title)}" required data-autofocus />
        </label>
        <label class="field">
          <span>Artista del álbum</span>
          <input name="albumArtist" maxlength="120" value="${escapeHTML(album.albumArtist || album.artist || "")}" placeholder="Artista" />
        </label>
        <div class="form__row">
          <label class="field">
            <span>Género</span>
            <input name="genre" maxlength="60" value="${escapeHTML(album.genre || "")}" placeholder="Opcional" />
          </label>
          <label class="field">
            <span>Año</span>
            <input name="year" type="number" inputmode="numeric" min="1000" max="2999" value="${album.year || ""}" placeholder="Opcional" />
          </label>
        </div>
        <p class="form__hint">${icon("disc")} Se aplica a las ${plural(album.tracks.length, "pista", "pistas")} de este álbum.</p>
        <div class="modal__actions">
          <button type="button" class="btn btn--ghost" data-action="close-modal">Cancelar</button>
          <button type="submit" class="btn btn--primary">${icon("check")} Guardar</button>
        </div>
      </form>`
  });

  $("#albumEditForm")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const name = form.album.value.trim();
    if (!name) {
      toast("El álbum necesita un nombre.", "error");
      return;
    }

    const albumArtist = form.albumArtist.value.trim();
    const submit = form.querySelector('button[type="submit"]');
    if (submit) submit.disabled = true;

    // El artista que forma la clave puede ser distinto del que se muestra
    // (un álbum sin album_artist usa el artista de la pista). Al renombrar
    // hay que conservar la parte real de la clave.
    const albumArtistKey = albumKeyFromId(album.id).split("\u0000")[1] || "";
    const nextArtistKey = albumArtist || albumArtistKey;
    // «Sin álbum» es solo la etiqueta visual: en la biblioteca el campo está
    // vacío y el backend tiene que buscar por ese valor real.
    const currentAlbum = String(album.tracks?.[0]?.album || "");

    const changes = {
      currentAlbum,
      // La clave del álbum guarda el artista real de las etiquetas; sin esto
      // dos álbumes homónimos se editarían juntos.
      currentAlbumArtist: albumKeyFromId(album.id).split("\u0000")[1] || "",
      album: name,
      artist: albumArtist || null,
      albumArtist: albumArtist || null,
      genre: form.genre.value.trim() || null,
      year: form.year.value ? Number(form.year.value) : null
    };

    try {
      const data = await api("/wavernote/albums", {
        method: "PATCH",
        body: changes
      });
      await refreshLibrary();
      const nextAlbum =
        allAlbums().find((item) => item.title === name && (!albumArtist || item.albumArtist === albumArtist)) ||
        allAlbums().find((item) => item.title === name);
      closeModal(true);
      navigate({
        view: "album",
        id: nextAlbum?.id || albumIdOfKey(albumKeyFromParts(name, nextArtistKey))
      });
      toast(`${Number(data?.updated) || album.tracks.length} pistas actualizadas.`);
    } catch (err) {
      if (isOfflineError(err)) {
        album.tracks.forEach((item) => {
          item.album = name;
          if (albumArtist) item.artist = albumArtist;
          if (albumArtist) item.albumArtist = albumArtist;
          if (changes.genre) item.genre = changes.genre;
          if (changes.year) item.year = changes.year;
        });
        queueMutation({ type: "album-update", currentAlbum, fields: changes });
        invalidateAlbumCache();
        persistLibraryCache();
        closeModal(true);
        navigate({
          view: "album",
          id: albumIdOfKey(albumKeyFromParts(name, nextArtistKey))
        });
        toast("Álbum actualizado. Se sincroniza al volver la conexión.");
      } else {
        toast(friendlyError(err), "error");
        if (submit) submit.disabled = false;
      }
    }
  });
};

const openDeleteTrack = (trackId) => {
  const track = trackById(trackId);
  if (!track) return;

  openModal({
    title: "Eliminar canción",
    eyebrow: "Confirmar",
    body: `
      <p class="modal__text">«${escapeHTML(track.title)}» se va a borrar de tu biblioteca y de tus playlists. El archivo también se elimina del almacenamiento.</p>
      <div class="modal__actions">
        <button class="btn btn--ghost" data-action="close-modal">Cancelar</button>
        <button class="btn btn--danger" data-action="confirm-delete-track" data-id="${track.id}">${icon("trash")} Eliminar</button>
      </div>`
  });
};

/* ------------------------------------------------------------
   Playlists
   ------------------------------------------------------------ */

const openPlaylistForm = ({ playlist = null, trackId = null, trackIds = null } = {}) => {
  openModal({
    title: playlist ? "Editar playlist" : "Nueva playlist",
    eyebrow: "Playlists",
    body: `
      <form class="form" id="playlistForm">
        <label class="field">
          <span>Nombre</span>
          <input name="name" maxlength="80" value="${escapeHTML(playlist?.name || "")}" placeholder="Mi playlist" required data-autofocus />
        </label>
        <label class="field">
          <span>Descripción</span>
          <textarea name="description" maxlength="300" rows="3" placeholder="Opcional">${escapeHTML(playlist?.description || "")}</textarea>
        </label>
        <div class="modal__actions">
          <button type="button" class="btn btn--ghost" data-action="close-modal">Cancelar</button>
          <button type="submit" class="btn btn--primary">${icon("check")} ${playlist ? "Guardar" : "Crear playlist"}</button>
        </div>
      </form>`
  });

  $("#playlistForm")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const name = form.name.value.trim();
    if (!name) {
      toast("La playlist necesita un nombre.", "error");
      return;
    }

    const submit = form.querySelector('button[type="submit"]');
    if (submit) submit.disabled = true;

    try {
      if (playlist) {
        await api(`/wavernote/playlists/${playlist.id}`, {
          method: "PATCH",
          body: { name, description: form.description.value.trim() }
        });
      } else {
        const created = await api("/wavernote/playlists", {
          method: "POST",
          body: { name, description: form.description.value.trim() }
        });
        const initialIds = trackIds?.length ? trackIds : trackId ? [trackId] : [];
        if (initialIds.length && created?.playlist?.id) {
          for (const initialId of initialIds) {
            await api(`/wavernote/playlists/${created.playlist.id}/tracks`, {
              method: "POST",
              body: { trackId: Number(initialId) }
            });
          }
        }
      }

      await refreshLibrary();
      if (!playlist && trackIds?.length) setSelectionMode(false);
      renderSidebarPlaylists();
      renderView({ resetScroll: false });
      closeModal(true);
      toast(playlist ? "Playlist actualizada." : "Playlist creada.");
    } catch (err) {
      toast(friendlyError(err), "error");
      if (submit) submit.disabled = false;
    }
  });
};

const openAddToPlaylist = (trackId) => {
  const track = trackById(trackId);
  if (!track) return;

  const items = state.playlists
    .map(
      (playlist) => `<button class="menu-item menu-item--playlist" data-action="playlist-add-track" data-id="${track.id}" data-playlist="${playlist.id}">
        <span class="menu-item__art">${coverHTML({ title: playlist.name })}</span>
        <span class="menu-item__info">
          <strong>${escapeHTML(playlist.name)}</strong>
          <small>${plural(playlist.trackIds.length, "pista", "pistas")}</small>
        </span>
        ${icon("plus")}
      </button>`
    )
    .join("");

  openModal({
    title: "Agregar a playlist",
    eyebrow: escapeHTML(track.title),
    body: `
      <div class="menu-list">
        ${items || `<p class="modal__text">Todavía no tenés playlists. Creá una y la canción se agrega sola.</p>`}
        <button class="menu-item" data-action="playlist-create" data-id="${track.id}">
          ${icon("plus")} <span>Nueva playlist</span>
        </button>
      </div>`
  });
};

const openDeletePlaylist = (playlistId) => {
  const playlist = playlistById(playlistId);
  if (!playlist) return;

  openModal({
    title: "Eliminar playlist",
    eyebrow: "Confirmar",
    body: `
      <p class="modal__text">«${escapeHTML(playlist.name)}» se va a eliminar. Las canciones siguen en tu biblioteca.</p>
      <div class="modal__actions">
        <button class="btn btn--ghost" data-action="close-modal">Cancelar</button>
        <button class="btn btn--danger" data-action="confirm-delete-playlist" data-id="${playlist.id}">${icon("trash")} Eliminar</button>
      </div>`
  });
};

/* ------------------------------------------------------------
   Cuenta
   ------------------------------------------------------------ */

const openAccount = () => {
  if (!state.user) {
    showAuth("login");
    return;
  }

  const username = state.user.username || "tu cuenta";
  const initial = username.charAt(0).toUpperCase();
  const albums = allAlbums();
  const downloads = waOffline.summary();
  const downloadsLabel = downloads.count
    ? `${downloads.count} ${downloads.count === 1 ? "canción" : "canciones"} · ${formatDataSize(downloads.bytes)}`
    : "Ninguna todavía";

  openModal({
    title: "Tu cuenta",
    eyebrow: "Surface",
    body: `
      <div class="account-card">
        <span class="avatar avatar--large">${escapeHTML(initial)}</span>
        <div>
          <strong>@${escapeHTML(username)}</strong>
          <small>Cuenta Surface · sesión compartida con OWS</small>
        </div>
      </div>
      <div class="account-facts">
        <div><strong>${state.tracks.length}</strong><span>canciones</span></div>
        <div><strong>${albums.length}</strong><span>álbumes</span></div>
        <div><strong>${state.playlists.length}</strong><span>playlists</span></div>
        <div><strong>${likedTracks().length}</strong><span>favoritos</span></div>
      </div>
      <div class="account-sync">
        <span class="account-sync__icon">${icon("cloud")}</span>
        <div>
          <strong>Sincronizado con tu cuenta</strong>
          <p>Favoritos, playlists, cola, historial, volumen y preferencias te siguen a cualquier dispositivo.</p>
        </div>
      </div>
      <div class="account-sync">
        <span class="account-sync__icon">${icon("download")}</span>
        <div>
          <strong>Sin conexión: ${downloadsLabel}</strong>
          <p>Las copias se guardan en este dispositivo y no se sincronizan con otros. En cada uno, usá «Guardar todas sin conexión» en la biblioteca. Podés quitar copias desde el menú de cada canción.</p>
        </div>
      </div>
      ${window.WaverNoteUpdater?.accountSectionHTML() || ""}
      <div class="modal__actions">
        <button class="btn btn--ghost" data-action="close-modal">Cerrar</button>
        <button class="btn btn--danger" data-action="logout">${icon("logout")} Cerrar sesión</button>
      </div>`
  });
};

/* ------------------------------------------------------------
   Copias sin conexión de toda la biblioteca
   ------------------------------------------------------------ */

let offlineBatchToken = 0;

const offlineBatchQueue = () => {
  if (typeof waOffline === "undefined") return [];
  return state.tracks.filter((track) => track.audioUrl && !waOffline.has(track.id));
};

const offlineNoticeHTML = () => `
  <div class="offline-notice">
    <span class="offline-notice__icon">${icon("cloud-off")}</span>
    <div>
      <strong>Las copias no se sincronizan entre dispositivos</strong>
      <p>Quedan guardadas solo en este dispositivo. Para escucharlas sin conexión en otro, entrá con tu cuenta y usá «Guardar todas» también allí.</p>
    </div>
  </div>`;

const openOfflineSaveAll = () => {
  if (state.savingOffline) {
    toast("Todavía se están guardando copias.");
    return;
  }
  if (typeof waOffline === "undefined") {
    toast("Este dispositivo no permite guardar copias sin conexión.", "error");
    return;
  }
  if (navigator.onLine === false || state.offline) {
    toast("Conectate a internet para guardar las copias.", "error");
    return;
  }

  const queue = offlineBatchQueue();
  if (!queue.length) {
    toast("Todas tus canciones ya tienen copia en este dispositivo.");
    return;
  }

  const countLabel = plural(queue.length, "canción", "canciones");

  openModal({
    title: "Guardar todas sin conexión",
    eyebrow: "Modo sin conexión",
    body: `
      <p class="modal__text">Se van a guardar <strong>${countLabel}</strong> que todavía no tienen copia en este dispositivo. El audio ya está en tu cuenta: la app solo lo guarda para escucharlo sin internet.</p>
      ${offlineNoticeHTML()}
      <p class="offline-batch__hint">${icon("download")} Puede tardar unos minutos y ocupar espacio. Si el almacenamiento se llena, el guardado se detiene y te avisa.</p>
      <div class="modal__actions">
        <button class="btn btn--ghost" data-action="close-modal">Cancelar</button>
        <button class="btn btn--primary" data-action="confirm-offline-save-all">${icon("download")} Guardar ${countLabel}</button>
      </div>`
  });
};

const setOfflineBatchProgress = (ratio, label) => {
  const bar = $("#offlineBatchBar");
  if (bar) bar.style.width = `${Math.round(clamp(ratio, 0, 1) * 100)}%`;
  const text = $("#offlineBatchLabel");
  if (text && label) text.textContent = label;
};

const stopOfflineBatch = () => {
  offlineBatchToken += 1;
  const button = modalBody.querySelector('[data-action="offline-save-all-cancel"]');
  if (button) {
    button.disabled = true;
    button.textContent = "Deteniendo…";
  }
  const label = $("#offlineBatchLabel");
  if (label) label.textContent = "Deteniendo después de esta canción…";
};

const finishOfflineBatch = ({ queue, saved, already, failed, failures, stopReason }) => {
  const total = queue.length;
  const success = saved + already;

  let title = "Copias listas";
  if (stopReason === "storage") title = "Se llenó el almacenamiento";
  else if (stopReason === "session") title = "Sesión no disponible";
  else if (stopReason === "offline") title = "Se cortó la conexión";
  else if (stopReason === "streak") title = "El guardado se interrumpió";
  else if (stopReason === "stopped") title = "Guardado detenido";
  else if (failed) title = "Copias guardadas con avisos";

  let message = "";
  if (stopReason === "storage") {
    message = `Se llenó el almacenamiento del dispositivo después de ${success} de ${total}. Quitá algunas copias desde el menú de cada canción y probá de nuevo.`;
  } else if (stopReason === "session") {
    message = "La sesión no está disponible. Volvé a iniciar sesión y probá de nuevo.";
  } else if (stopReason === "offline") {
    message = `Se cortó la conexión después de ${success} de ${total}. Cuando vuelvas a estar en línea, usá el botón otra vez: solo se guardan las que faltan.`;
  } else if (stopReason === "streak") {
    message = `El guardado se interrumpió por errores repetidos después de ${success} de ${total}. Probá de nuevo más tarde.`;
  } else if (stopReason === "stopped") {
    message = `Detuviste el guardado: ${success} de ${total}. El botón retoma solo las que faltan.`;
  } else if (failed) {
    message = `${success} de ${total} listas. Las que fallaron se pueden reintentar con el mismo botón.`;
  } else {
    message = `${plural(success, "copia guardada", "copias guardadas")} de ${total}.`;
  }

  const failureRows = failures
    .map(
      (item) =>
        `<li><strong>${escapeHTML(item.title)}</strong><span>${escapeHTML(item.message)}</span></li>`
    )
    .join("");

  modalTitle.textContent = title;
  modalBody.innerHTML = `
    <p class="modal__text">${escapeHTML(message)}</p>
    ${failureRows ? `<ul class="offline-batch__errors">${failureRows}</ul>` : ""}
    ${offlineNoticeHTML()}
    <div class="modal__actions">
      <button class="btn btn--primary" data-action="close-modal" data-autofocus>Cerrar</button>
    </div>`;

  renderView({ resetScroll: false });
  updateNowPlaying();
};

const runOfflineSaveAll = async () => {
  if (state.savingOffline) return;
  if (offlineWifiOnlyBlocked()) {
    toast("Estás con datos móviles: las copias esperan a Wi-Fi.");
    return;
  }

  const queue = offlineBatchQueue();
  if (!queue.length) {
    closeModal(true);
    toast("Todas tus canciones ya tienen copia en este dispositivo.");
    return;
  }

  offlineBatchToken += 1;
  const token = offlineBatchToken;
  state.savingOffline = true;

  modalTitle.textContent = "Guardando copias sin conexión";
  modalBody.innerHTML = `
    <div class="offline-batch">
      <div class="upload-progress">
        <div class="upload-progress__track"><span class="upload-progress__bar" id="offlineBatchBar"></span></div>
        <span class="upload-progress__label" id="offlineBatchLabel">Preparando…</span>
      </div>
      <p class="offline-batch__hint">${icon("cloud-off")} Estas copias quedan solo en este dispositivo.</p>
      <div class="modal__actions">
        <button class="btn btn--ghost" data-action="offline-save-all-cancel">Detener</button>
      </div>
    </div>`;
  setOfflineBatchProgress(0, `Preparando ${plural(queue.length, "canción", "canciones")}…`);

  let saved = 0;
  let already = 0;
  let failed = 0;
  let streak = 0;
  let stopReason = "";
  const failures = [];

  try {
    for (let index = 0; index < queue.length; index += 1) {
      if (token !== offlineBatchToken) {
        stopReason = "stopped";
        break;
      }

      const track = queue[index];
      const position = `Guardando ${index + 1} de ${queue.length}: ${track.title}`;
      setOfflineBatchProgress(index / queue.length, position);

      try {
        const result = await waOffline.downloadTrack(track, (ratio) => {
          const safe = clamp(ratio, 0, 1);
          setOfflineBatchProgress(
            (index + safe) / queue.length,
            `${position} · ${Math.round(safe * 100)}%`
          );
        });
        if (result.already) already += 1;
        else saved += 1;
        streak = 0;
      } catch (err) {
        failed += 1;
        streak += 1;
        const message = String(err?.message || "No se pudo guardar la copia.");

        if (/espacio|cuota|quota/i.test(message)) {
          stopReason = "storage";
          failures.push({ title: track.title, message });
          break;
        }
        if (/iniciá sesión|inicia sesión/i.test(message)) {
          stopReason = "session";
          failures.push({ title: track.title, message });
          break;
        }
        if (navigator.onLine === false) {
          stopReason = "offline";
          failures.push({ title: track.title, message });
          break;
        }
        if (failures.length < 4) failures.push({ title: track.title, message });
        if (streak >= 3) {
          stopReason = "streak";
          break;
        }
      }
    }
  } finally {
    if (token !== offlineBatchToken && !stopReason) stopReason = "stopped";
    state.savingOffline = false;
    const done = saved + already + failed;
    setOfflineBatchProgress(queue.length ? done / queue.length : 1, "");
    finishOfflineBatch({ queue, saved, already, failed, failures, stopReason });
  }
};

/* ------------------------------------------------------------
   Ajustes de reproducción
   ------------------------------------------------------------ */

const openPlaybackSettings = () => {
  const activeTiming = normalizeNextCardTiming(state.nextCardTiming);
  const next = nextUpTrack();

  openModal({
    title: "Ajustes de reproducción",
    eyebrow: "WaverNote",
    body: `
      <div class="settings-block">
        <div class="settings-block__head">
          <span class="settings-block__icon">${icon("sliders")}</span>
          <div>
            <strong>Aviso «A continuación»</strong>
            <p>La tarjeta aparece arriba del progreso con la tapa y el título de la próxima canción. Tocarla te lleva a la cola para verla o cambiarla.</p>
          </div>
        </div>
        <div class="settings-options" role="radiogroup" aria-label="Cuándo mostrar el aviso de próxima canción">
          ${NEXT_CARD_OPTIONS.map((option) => nextCardOptionHTML(option, activeTiming)).join("")}
        </div>
        <p class="settings-hint">${
          next
            ? `Ahora sigue «${escapeHTML(next.title)}».`
            : "No hay otra canción en la cola: agregá una para ver el aviso."
        } La preferencia se guarda en tu cuenta Surface y se aplica al instante.</p>
      </div>
      <div class="modal__actions">
        <button class="btn btn--ghost" data-action="close-modal">Cerrar</button>
        <button class="btn btn--soft" data-action="next-card-open">${icon("list")} Ver en la cola</button>
      </div>`
  });
};

const highlightNextInQueue = ({ silent = false } = {}) => {
  if (!currentTrack()) return false;
  if (!queueUpcomingCount()) {
    toast("No hay más canciones en la cola.", "error");
    return false;
  }

  openPanel("queue");

  const reveal = () => {
    const item = $("#npQueue")?.querySelector("[data-queue-id]");
    if (!item) return;
    item.classList.remove("is-next-highlight");
    void item.offsetWidth;
    item.classList.add("is-next-highlight");
    item.scrollIntoView({ behavior: "smooth", block: "center" });
    window.setTimeout(() => item.classList.remove("is-next-highlight"), 2600);
  };

  if (isOverlay()) window.setTimeout(reveal, 220);
  else reveal();

  if (!silent) {
    haptic(5);
    toast("Esa es la próxima canción en la cola");
  }
  return true;
};

/* ------------------------------------------------------------
   Acciones de reproducción
   ------------------------------------------------------------ */

const updatePanelButtons = () => {
  const queueButton = $("#queueBtn");
  if (queueButton) queueButton.setAttribute("aria-expanded", String(state.panelOpen));
};

const mobilePlayerQuery = window.matchMedia("(max-width: 767px)");

const isMobilePlayer = () => mobilePlayerQuery.matches;

const isQuickPlayerOpen = () => Boolean(els.player?.classList.contains("is-quick-open"));

const openQuickPlayer = () => {
  if (!isMobilePlayer() || state.panelOpen || !currentTrack()) return;
  els.player?.classList.add("is-quick-open");
  els.quickPlayer?.setAttribute("aria-hidden", "false");
  updateProgressUI();
};

const closeQuickPlayer = () => {
  els.player?.classList.remove("is-quick-open");
  els.quickPlayer?.setAttribute("aria-hidden", "true");
};

const toggleQuickPlayer = () => {
  if (isQuickPlayerOpen()) closeQuickPlayer();
  else openQuickPlayer();
};

const handleMobilePlayerChange = (event) => {
  if (!event.matches) closeQuickPlayer();
};

if (typeof mobilePlayerQuery.addEventListener === "function") {
  mobilePlayerQuery.addEventListener("change", handleMobilePlayerChange);
} else if (typeof mobilePlayerQuery.addListener === "function") {
  mobilePlayerQuery.addListener(handleMobilePlayerChange);
}

const setNpTab = (tab = "now", { persist = true } = {}) => {
  const next = ["now", "queue", "lyrics"].includes(tab) ? tab : "now";
  state.npTab = next;
  if (persist && typeof scheduleCloudSync === "function") scheduleCloudSync("settings");

  $$(".np__tab").forEach((button) => {
    const active = button.dataset.tab === next;
    button.classList.toggle("is-active", active);
    button.setAttribute("aria-selected", String(active));
  });

  $$(".np__pane").forEach((pane) => {
    pane.classList.toggle("is-active", pane.dataset.npPane === next);
  });
};

const openPanel = (tab = "now") => {
  closeQuickPlayer();
  setNpTab(tab);

  if (!isOverlay()) {
    const panel = $("#nowPlaying");
    if (tab === "queue") {
      $(".np__queue")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } else if (tab === "lyrics") {
      $("#npLyrics")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } else {
      panel?.scrollTo({ top: 0, behavior: "smooth" });
    }
    panel?.classList.add("is-focused");
    window.setTimeout(() => panel?.classList.remove("is-focused"), 1000);
    return;
  }

  state.panelOpen = true;
  els.app?.classList.add("np-open");
  updatePanelButtons();
  window.setTimeout(() => $("#npClose")?.focus({ preventScroll: true }), 180);
};

const closePanel = () => {
  closeQuickPlayer();
  state.panelOpen = false;
  els.app?.classList.remove("np-open");
  updatePanelButtons();
};

const togglePanel = (tab = "now") => {
  if (!isOverlay()) {
    openPanel(tab);
    return;
  }
  if (state.panelOpen && state.npTab === tab) closePanel();
  else openPanel(tab);
};

const openMoreMenu = () => {
  const username = state.user?.username || "tu cuenta";
  openModal({
    title: "Más",
    eyebrow: "WaverNote",
    body: `
      <div class="more-menu">
        <button class="more-menu__item" type="button" data-action="open-now">
          <span class="more-menu__icon">${icon("music")}</span>
          <span class="more-menu__copy">
            <strong>Reproductor</strong>
            <small>Canción actual, seek y controles</small>
          </span>
          ${icon("chevron-right")}
        </button>
        <button class="more-menu__item" type="button" data-action="open-queue">
          <span class="more-menu__icon">${icon("list")}</span>
          <span class="more-menu__copy">
            <strong>Cola</strong>
            <small>Qué suena después y en qué orden</small>
          </span>
          ${icon("chevron-right")}
        </button>
        <button class="more-menu__item" type="button" data-action="nav-settings">
          <span class="more-menu__icon">${icon("sliders")}</span>
          <span class="more-menu__copy">
            <strong>Configuración</strong>
            <small>«Ahora suena» y aviso «A continuación»</small>
          </span>
          ${icon("chevron-right")}
        </button>
        <button class="more-menu__item" type="button" data-action="nav-catalog">
          <span class="more-menu__icon">${icon("disc")}</span>
          <span class="more-menu__copy">
            <strong>Artistas</strong>
            <small>Tu música agrupada por artista</small>
          </span>
          ${icon("chevron-right")}
        </button>
        <button class="more-menu__item" type="button" data-action="nav-recap">
<span class="more-menu__icon">${icon("clock")}</span>
<span class="more-menu__copy">
<strong>Recap</strong>
<small>El año y cada mes, en capítulos</small>
</span>
${icon("chevron-right")}
</button>
<button class="more-menu__item" type="button" data-action="nav-recommendations">
          <span class="more-menu__icon">${icon("sparkles")}</span>
          <span class="more-menu__copy">
            <strong>Recomendaciones</strong>
            <small>Mezclas armadas con lo que escuchás</small>
          </span>
          ${icon("chevron-right")}
        </button>
        <button class="more-menu__item" type="button" data-action="open-upload">
          <span class="more-menu__icon">${icon("upload")}</span>
          <span class="more-menu__copy">
            <strong>Subir música</strong>
            <small>Agregá archivos a tu cuenta Surface</small>
          </span>
          ${icon("chevron-right")}
        </button>
        <button class="more-menu__item" type="button" data-action="open-import">
          <span class="more-menu__icon">${icon("link")}</span>
          <span class="more-menu__copy">
            <strong>Importar desde Spotify</strong>
            <small>Pegá un link o cargá un CSV/JSON</small>
          </span>
          ${icon("chevron-right")}
        </button>
        <button class="more-menu__item" type="button" data-action="open-account">
          <span class="more-menu__icon">${icon("user")}</span>
          <span class="more-menu__copy">
            <strong>Tu cuenta</strong>
            <small>@${escapeHTML(username)} · Surface</small>
          </span>
          ${icon("chevron-right")}
        </button>
        <button class="more-menu__item" type="button" data-action="open-updates">
          <span class="more-menu__icon">${icon("cloud")}</span>
          <span class="more-menu__copy">
            <strong>Actualizaciones</strong>
            <small>Versión de WaverNote y novedades</small>
          </span>
          ${icon("chevron-right")}
        </button>
      </div>`
  });
};

const focusSearch = () => {
  if (!searchInput) return;
  searchInput.focus({ preventScroll: true });
  const length = searchInput.value.length;
  try {
    searchInput.setSelectionRange(length, length);
  } catch (err) {
    /* noop */
  }
};

const goSearch = () => {
  navigate({ view: "search", q: state.search }, { focusSearch: true });
};

let searchRenderTimer = 0;

const clearSearch = () => {
  if (!searchInput) return;
  window.clearTimeout(searchRenderTimer);
  searchInput.value = "";
  state.search = "";
  state.rowLimit = 200;
  updateSearchChrome();

  if (state.route.view === "search") {
    state.route.q = "";
    state.history[state.historyIndex] = state.route;
    renderView({ resetScroll: false });
  }
  focusSearch();
};

const handleSearchInput = () => {
  if (!searchInput) return;
  const value = searchInput.value;
  state.search = value;
  updateSearchChrome();

  // Escribir rápido no vuelve a armar la lista en cada tecla.
  window.clearTimeout(searchRenderTimer);
  searchRenderTimer = window.setTimeout(() => {
    if (searchInput.value !== value) return;
    state.rowLimit = 200;

    if (state.route.view === "search") {
      state.route.q = value;
      state.history[state.historyIndex] = state.route;
      renderView({ resetScroll: false });
    } else if (value.trim()) {
      navigate({ view: "search", q: value }, { resetScroll: true });
    }
  }, 140);
};

/* ------------------------------------------------------------
   Selección múltiple de la biblioteca
   ------------------------------------------------------------ */

const selection = { active: false, ids: new Set() };

const selectionCount = () => selection.ids.size;

const syncSelectionUI = () => {
  const bar = $("#selectBar");
  const count = selectionCount();
  const total = $$(".track-row").length;
  const countEl = $("#selectCount");
  if (countEl) {
    countEl.textContent = count
      ? `${count} ${count === 1 ? "seleccionada" : "seleccionadas"}`
      : "Elegí canciones";
  }
  if (bar) {
    bar.hidden = !selection.active;
    bar.querySelectorAll('[data-action="select-playlist"], [data-action="select-edit"], [data-action="select-offline"], [data-action="select-delete"]').forEach((button) => {
      button.disabled = count === 0;
    });
    bar.querySelector('[data-action="select-all"]')?.toggleAttribute("disabled", !total);
  }
  const selectButton = $(".lib-tabs__select");
  if (selectButton) {
    selectButton.classList.toggle("is-active", selection.active);
    selectButton.setAttribute("aria-pressed", String(selection.active));
  }
  $$(".track-row").forEach((row) => {
    row.classList.toggle("is-selected", selection.ids.has(Number(row.dataset.trackRow)));
  });
};

const setSelectionMode = (active) => {
  selection.active = Boolean(active);
  if (!selection.active) selection.ids.clear();
  document.body.classList.toggle("is-selecting", selection.active);
  syncSelectionUI();
};

const toggleTrackSelection = (id) => {
  const trackId = Number(id);
  if (!trackId) return;
  if (selection.ids.has(trackId)) selection.ids.delete(trackId);
  else selection.ids.add(trackId);
  syncSelectionUI();
  haptic(4);
};

const selectedTracks = () => [...selection.ids].map((id) => trackById(id)).filter(Boolean);

const playRow = (row) => {
  const id = Number(row.dataset.id);
  if (!state.trackById.has(id)) return;

  // Mientras se ordena una playlist, tocar la fila no debe iniciar la canción.
  if (Number(state.reorderPlaylist)) return;

  if (selection.active) {
    toggleTrackSelection(id);
    return;
  }

  if (id === Number(state.currentTrackId)) {
    togglePlay();
    return;
  }

  const list = row.closest("[data-list-context]");
  const context = list?.dataset.listContext || "";
  const ids = resolveListContext(context) || [id];
  let index = ids.indexOf(id);
  if (index < 0) {
    ids.unshift(id);
    index = 0;
  }
  startQueue(ids, { startIndex: index });
};

const openSelectionPlaylists = () => {
  const count = selectionCount();
  if (!count) return;
  const playlists = state.playlists.slice();
  openModal({
    title: `Agregar ${count === 1 ? "la canción" : `las ${count} canciones`}`,
    eyebrow: "Playlists",
    body: playlists.length
      ? `<div class="menu-list">
          ${playlists
            .map(
              (playlist) => `<button class="menu-item" data-action="bulk-add-playlist" data-playlist="${playlist.id}">
                ${icon("list")} <span>${escapeHTML(playlist.name)}</span>
                <small class="menu-item__meta">${plural(playlist.trackIds.length, "pista", "pistas")}</small>
              </button>`
            )
            .join("")}
          <button class="menu-item" data-action="select-new-playlist">
            ${icon("plus")} <span>Nueva playlist</span>
          </button>
        </div>`
      : `<div class="empty empty--modal">
          <p>Todavía no hay playlists.</p>
          <button class="btn btn--primary" data-action="select-new-playlist">${icon("plus")} Crear playlist</button>
        </div>`
  });
};

const addSelectionToPlaylist = async (playlistId) => {
  const target = playlistById(playlistId);
  const ids = [...selection.ids];
  if (!target || !ids.length) return;
  closeModal(true);

  let failed = 0;
  let queued = 0;
  for (const trackId of ids) {
    try {
      await api(`/wavernote/playlists/${target.id}/tracks`, {
        method: "POST",
        body: { trackId }
      });
    } catch (err) {
      if (isOfflineError(err)) {
        if (!target.trackIds.includes(Number(trackId))) target.trackIds.push(Number(trackId));
        queueMutation({ type: "playlist-add", playlistId: Number(target.id), trackId: Number(trackId) });
        queued += 1;
      } else {
        failed += 1;
      }
    }
  }

  if (!queued) await refreshLibrary();
  else persistLibraryCache();
  setSelectionMode(false);
  renderSidebarPlaylists();
  renderView({ resetScroll: false });
  toast(
    failed
      ? `${ids.length - failed} de ${ids.length} agregadas a «${target.name}».`
      : `${ids.length === 1 ? "Canción agregada" : `${ids.length} canciones agregadas`} a «${target.name}».${queued ? " Se sincroniza al volver la conexión." : ""}`,
    failed ? "error" : "ok"
  );
};

const downloadSelection = async () => {
  const tracks = selectedTracks();
  if (!tracks.length || state.savingOffline) return;
  state.savingOffline = true;

  let saved = 0;
  let already = 0;
  let failed = 0;
  const countEl = $("#selectCount");

  try {
    for (let index = 0; index < tracks.length; index += 1) {
      if (countEl) countEl.textContent = `Guardando ${index + 1} de ${tracks.length}…`;
      try {
        const result = await waOffline.downloadTrack(tracks[index]);
        if (result?.already) already += 1;
        else saved += 1;
      } catch (err) {
        failed += 1;
      }
    }
  } finally {
    state.savingOffline = false;
    syncSelectionUI();
  }

  renderView({ resetScroll: false });
  updateNowPlaying();
  toast(
    failed
      ? `${saved + already} listas, ${failed} sin guardar.`
      : `${saved + already} ${saved + already === 1 ? "copia lista" : "copias listas"} para escuchar sin conexión.`
  );
};

const openDeleteSelection = () => {
  const count = selectionCount();
  if (!count) return;
  openModal({
    title: count === 1 ? "Eliminar canción" : `Eliminar ${count} canciones`,
    eyebrow: "Confirmar",
    body: `
      <p class="modal__text">Se van a borrar de tu biblioteca y de tus playlists, junto con sus copias sin conexión.</p>
      <div class="modal__actions">
        <button class="btn btn--ghost" data-action="close-modal">Cancelar</button>
        <button class="btn btn--danger" data-action="confirm-delete-selection">${icon("trash")} Eliminar ${count}</button>
      </div>`
  });
};

const deleteSelection = async () => {
  const ids = [...selection.ids];
  if (!ids.length) return;
  closeModal(true);

  const results = await Promise.allSettled(
    ids.map((id) => api(`/wavernote/tracks/${id}`, { method: "DELETE" }))
  );
  const deleted = ids.filter((id, index) => results[index].status === "fulfilled");
  const deletedSet = new Set(deleted);

  await Promise.allSettled(deleted.map((id) => waOffline.removeTrack(id)));

  if (deletedSet.has(Number(state.currentTrackId))) {
    engine.stop();
    state.isPlaying = false;
    state.currentTrackId = null;
    state.duration = 0;
    state.currentTime = 0;
  }

  state.queue = state.queue.filter((trackId) => !deletedSet.has(Number(trackId)));
  state.queueIndex = Math.min(state.queueIndex, Math.max(0, state.queue.length - 1));
  deleted.forEach((id) => forgetRandomExcluded(id));

  await refreshLibrary();
  setSelectionMode(false);
  renderSidebarPlaylists();
  renderView({ resetScroll: false });
  updateNowPlaying();
  if (typeof scheduleCloudSync === "function") scheduleCloudSync("playback");

  const failed = ids.length - deleted.length;
  toast(
    failed
      ? `${deleted.length} eliminadas, ${failed} sin cambios.`
      : `${deleted.length === 1 ? "Canción eliminada" : `${deleted.length} canciones eliminadas`} de tu biblioteca.`,
    failed ? "error" : "ok"
  );
};

const commitPlaylistOrder = async (playlistId, trackIds) => {
  const playlist = playlistById(playlistId);
  if (!playlist) return;
  const ordered = trackIds.map(Number).filter((id) => state.trackById.has(id));
  if (ordered.length !== playlist.trackIds.length) return;

  const previous = playlist.trackIds.slice();
  playlist.trackIds = ordered;
  renderView({ resetScroll: false });

  try {
    const data = await api(`/wavernote/playlists/${playlist.id}/order`, {
      method: "PUT",
      body: { trackIds: ordered }
    });
    if (Array.isArray(data?.playlist?.trackIds)) playlist.trackIds = data.playlist.trackIds;
  } catch (err) {
    if (typeof queueMutation === "function" && isOfflineError(err)) {
      queueMutation({ type: "playlist-order", playlistId: playlist.id, trackIds: ordered });
      toast("Orden guardado. Se sincroniza cuando vuelva la conexión.");
      return;
    }
    playlist.trackIds = previous;
    toast("No se pudo guardar el orden. Probá de nuevo.", "error");
  }

  renderView({ resetScroll: false });
};

const movePlaylistTrack = (trackId, direction) => {
  const playlist = playlistById(state.reorderPlaylist);
  if (!playlist) return;
  const ids = playlist.trackIds.slice();
  const from = ids.indexOf(Number(trackId));
  const to = from + direction;
  if (from < 0 || to < 0 || to >= ids.length) return;
  [ids[from], ids[to]] = [ids[to], ids[from]];
  commitPlaylistOrder(playlist.id, ids);
};

let reorderDragId = 0;

const clearReorderDropMarks = () => {
  $$(".track-row").forEach((row) => {
    row.classList.remove("drop-before", "drop-after", "is-dragging");
  });
};

document.addEventListener("dragstart", (event) => {
  if (!state.reorderPlaylist) return;
  const row = event.target instanceof Element ? event.target.closest(".track-row.is-reorderable") : null;
  if (!row) {
    event.preventDefault();
    return;
  }
  reorderDragId = Number(row.dataset.trackRow);
  row.classList.add("is-dragging");
  if (event.dataTransfer) {
    event.dataTransfer.effectAllowed = "move";
    try {
      event.dataTransfer.setData("text/plain", String(reorderDragId));
    } catch (err) {
      /* algunos navegadores no permiten escribir el portapapeles */
    }
  }
});

document.addEventListener("dragover", (event) => {
  if (!reorderDragId || !state.reorderPlaylist) return;
  const row = event.target instanceof Element ? event.target.closest(".track-row.is-reorderable") : null;
  if (!row || Number(row.dataset.trackRow) === reorderDragId) return;
  event.preventDefault();
  if (event.dataTransfer) event.dataTransfer.dropEffect = "move";
  const rect = row.getBoundingClientRect();
  const after = event.clientY > rect.top + rect.height / 2;
  $$(".track-row").forEach((item) => item.classList.remove("drop-before", "drop-after"));
  row.classList.add(after ? "drop-after" : "drop-before");
});

document.addEventListener("dragleave", (event) => {
  const row = event.target instanceof Element ? event.target.closest(".track-row") : null;
  if (row && !row.contains(event.relatedTarget)) {
    row.classList.remove("drop-before", "drop-after");
  }
});

document.addEventListener("drop", (event) => {
  if (!reorderDragId || !state.reorderPlaylist) return;
  const row = event.target instanceof Element ? event.target.closest(".track-row.is-reorderable") : null;
  if (!row) return;
  event.preventDefault();

  const playlist = playlistById(state.reorderPlaylist);
  const targetId = Number(row.dataset.trackRow);
  if (!playlist || !targetId || targetId === reorderDragId) {
    clearReorderDropMarks();
    reorderDragId = 0;
    return;
  }

  const rect = row.getBoundingClientRect();
  const after = event.clientY > rect.top + rect.height / 2;
  const ids = playlist.trackIds.slice();
  const from = ids.indexOf(reorderDragId);
  if (from < 0) return;
  ids.splice(from, 1);
  const to = ids.indexOf(targetId) + (after ? 1 : 0);
  ids.splice(to, 0, reorderDragId);

  clearReorderDropMarks();
  reorderDragId = 0;
  commitPlaylistOrder(playlist.id, ids);
});

document.addEventListener("dragend", () => {
  reorderDragId = 0;
  clearReorderDropMarks();
});

const playQueueItem = (id) => {
  const trackId = Number(id);
  const target = state.queue.indexOf(trackId);
  if (target < 0) return;
  if (target === state.queueIndex) {
    togglePlay();
    return;
  }
  state.queueIndex = target;
  playCurrent();
};

/* ------------------------------------------------------------
   Acciones
   ------------------------------------------------------------ */

const handleAction = async (actionEl) => {
  const action = actionEl.dataset.action;
  const id = Number(actionEl.dataset.id) || actionEl.dataset.id;
  const playlistId = Number(actionEl.dataset.playlist) || 0;

  switch (action) {
    case "show-more-rows":
      state.rowLimit = (Number(state.rowLimit) || 200) + 200;
      renderView({ resetScroll: false });
      break;
    case "sync-now": {
      if (!navigator.onLine) {
        toast("Sin conexión: los cambios se suben solos cuando vuelva.");
        break;
      }
      if (offlineWifiOnlyBlocked()) {
        toast("Estás con datos móviles: las subidas esperan a Wi-Fi.");
        break;
      }
      const result = await replayMutations();
      const uploads = await replayPendingUploads({ quiet: true });
      await openSyncPanel();
      if (result?.completed || uploads?.done) {
        toast(`${plural(result?.completed || 0, "cambio subido", "cambios subidos")}${result?.completed && uploads?.done ? " · " : ""}${uploads?.done ? plural(uploads.done, "canción subida", "canciones subidas") : ""}.`);
      } else if (!result?.remaining && !uploads?.done) {
        toast("Todo al día.");
      }
      break;
    }
    case "open-sync-panel": {
      await openSyncPanel();
      break;
    }
    case "lyrics-retry": {
      const track = trackById(id);
      if (track) {
        delete track.lyricsLoadFailed;
        updateLyricsPane(track);
      }
      break;
    }
    case "select-mode":
      if (state.route.view !== "library") navigate({ view: "library" });
      state.libraryTab = "songs";
      setSelectionMode(true);
      renderView({ resetScroll: false });
      break;
    case "select-clear":
      setSelectionMode(false);
      renderView({ resetScroll: false });
      break;
    case "select-all": {
      const visibleIds = $$(".track-row").map((row) => Number(row.dataset.trackRow));
      const allSelected = visibleIds.length > 0 && visibleIds.every((trackId) => selection.ids.has(trackId));
      if (allSelected) visibleIds.forEach((trackId) => selection.ids.delete(trackId));
      else visibleIds.forEach((trackId) => selection.ids.add(trackId));
      syncSelectionUI();
      break;
    }
    case "select-playlist":
      openSelectionPlaylists();
      break;
    case "select-edit":
      openBulkTrackEdit();
      break;
    case "bulk-add-playlist":
      await addSelectionToPlaylist(playlistId);
      break;
    case "select-new-playlist": {
      const ids = [...selection.ids];
      closeModal(true);
      openPlaylistForm({ trackIds: ids });
      break;
    }
    case "select-offline":
      await downloadSelection();
      break;
    case "select-delete":
      openDeleteSelection();
      break;
    case "confirm-delete-selection":
      await deleteSelection();
      break;
    case "nav-home":
      closeModal(true);
      closePanel();
      navigate({ view: "home" });
      break;
    case "nav-search":
      closeModal(true);
      closePanel();
      goSearch();
      break;
    case "nav-recommendations":
      closeModal(true);
      closePanel();
      navigate({ view: "recommendations" });
      break;
    case "nav-trends":
      closeModal(true);
      closePanel();
      navigate({ view: "trends" });
      break;
    case "nav-recap":
      closeModal(true);
      closePanel();
      navigate({ view: "recap" });
      break;
    case "nav-catalog":
      closeModal(true);
      closePanel();
      navigate({ view: "catalog" });
      break;
    case "catalog-tab":
      state.catalogTab = actionEl.dataset.tab === "genre" ? "genre" : "artist";
      if (typeof scheduleCloudSync === "function") scheduleCloudSync("settings");
      renderView({ resetScroll: false });
      break;
    case "catalog-edit":
      openCatalogEditor(actionEl.dataset.kind, actionEl.dataset.name);
      break;
    case "catalog-play":
      closeModal(true);
      catalogPlayGroup(actionEl.dataset.kind, actionEl.dataset.name);
      break;
    case "catalog-image-clear":
      catalogClearImage();
      break;
    case "nav-library":
      closeModal(true);
      closePanel();
      navigate({ view: "library" });
      break;
    case "nav-settings":
      closeModal(true);
      closePanel();
      navigate({ view: "settings" });
      break;
    case "open-library": {
      closeModal(true);
      closePanel();
      const tab = actionEl.dataset.tab;
      if (tab) state.libraryTab = tab;
      if (typeof scheduleCloudSync === "function") scheduleCloudSync("settings");
      navigate({ view: "library" });
      break;
    }
    case "history-back":
      closePanel();
      goHistory(-1);
      break;
    case "history-forward":
      closePanel();
      goHistory(1);
      break;
    case "open-album":
      // En móvil, tocar el título del mini-reproductor abre el reproductor
      // completo en vez de saltar directo al álbum.
      if (actionEl.id === "playerTitle" && isOverlay()) {
        openPanel("now");
        break;
      }
      closeModal();
      closePanel();
      navigate({ view: "album", id: String(actionEl.dataset.id || "") });
      break;
    case "open-playlist":
      if (!playlistById(actionEl.dataset.id)) return;
      closeModal();
      closePanel();
      navigate({ view: "playlist", id: String(actionEl.dataset.id) });
      break;
    case "play-row": {
      const row = actionEl.closest("[data-track-row]");
      if (row) playRow(row);
      break;
    }
    case "quick-listen-play": {
      const id = Number(actionEl.dataset.id);
      if (!state.trackById.has(id)) return;
      haptic(8);
      playTrackNow(id);
      break;
    }
    case "quick-listen-queue": {
      const result = addToQueue(actionEl.dataset.id);
      if (result === "added" || result === "started" || result === "duplicate") {
        haptic(8);
        actionEl.disabled = true;
        actionEl.innerHTML = icon("check");
        actionEl.setAttribute("aria-label", "En la cola");
      }
      break;
    }
    case "listen-reminder-play": {
      const id = Number(actionEl.dataset.id);
      if (!state.trackById.has(id)) return;
      closeModal(true);
      playTrackNow(id);
      break;
    }
    case "listen-reminder-play-all": {
      const ids = (actionEl.dataset.ids || "")
        .split(",")
        .map(Number)
        .filter((id) => state.trackById.has(id));
      if (!ids.length) return;
      closeModal(true);
      startQueue(ids, { startIndex: 0 });
      break;
    }
    case "listen-reminder-queue": {
      const ids = (actionEl.dataset.ids || "")
        .split(",")
        .map(Number)
        .filter((id) => state.trackById.has(id));
      if (!ids.length) return;
      const added = queueCollection(ids, "Para volver a escuchar", { silent: true });
      if (added) {
        haptic([8, 20, 8]);
        toast(`${plural(added, "canción sumada", "canciones sumadas")} a la cola`);
      } else {
        toast("Esas canciones ya estaban en la cola");
      }
      closeModal(true);
      break;
    }
    case "play-rec-section": {
      const section = actionEl.dataset.section || "mix";
      const ids = recommendationTrackIds(section);
      if (!ids.length) return;
      if (actionEl.dataset.shuffle === "true") {
        startQueue(ids, { shuffle: true, randomStart: true });
      } else {
        startQueue(ids, { startIndex: 0 });
      }
      break;
    }
    case "play-rec-track": {
      const section = actionEl.dataset.section || "mix";
      const ids = recommendationTrackIds(section);
      const target = Number(actionEl.dataset.id);
      const index = ids.indexOf(target);
      if (!ids.length) return;
      startQueue(ids, { startIndex: index < 0 ? 0 : index });
      break;
    }
    case "trend-set-select": {
      if (!selectTrendSet(actionEl.dataset.id || "")) break;
      renderView({ resetScroll: false });
      haptic(6);
      break;
    }
    case "trend-set-create":
      openTrendSetEditor();
      break;
    case "trend-set-edit":
      openTrendSetEditor(actionEl.dataset.id || "");
      break;
    case "trend-set-delete":
      confirmTrendSetDelete(actionEl.dataset.id || "");
      break;
    case "trend-set-delete-confirm": {
      const id = actionEl.dataset.id || "";
      if (!deleteTrendSet(id)) break;
      closeModal(true);
      renderView({ resetScroll: false });
      haptic(8);
      toast("Set eliminado.");
      break;
    }
    case "play-trends": {
      const ids = trendTrackIds();
      if (ids.length) startQueue(ids, { startIndex: 0 });
      break;
    }
    case "play-trend": {
      const queue = typeof trendQueueForTrack === "function"
        ? trendQueueForTrack(actionEl.dataset.id, actionEl.dataset.trendQueue || "")
        : null;
      if (queue?.ids?.length) startQueue(queue.ids, { startIndex: queue.startIndex });
      break;
    }
    case "play-album": {
      const tracks = albumTracks(String(actionEl.dataset.id || "")).map((track) => track.id);
      if (tracks.length) startQueue(tracks, { startIndex: 0 });
      break;
    }
    case "shuffle-album": {
      const tracks = albumTracks(String(actionEl.dataset.id || "")).map((track) => track.id);
      if (tracks.length) startQueue(tracks, { shuffle: true, randomStart: true });
      break;
    }
    case "queue-album": {
      const album = allAlbums().find((item) => item.id === actionEl.dataset.id);
      if (album) queueCollection(album.tracks.map((track) => track.id), album.title);
      break;
    }
    case "play-playlist": {
      const playlist = playlistById(actionEl.dataset.id);
      if (playlist?.trackIds.length) startQueue(playlist.trackIds, { startIndex: 0 });
      break;
    }
    case "shuffle-playlist": {
      const playlist = playlistById(actionEl.dataset.id);
      if (playlist?.trackIds.length) startQueue(playlist.trackIds, { shuffle: true, randomStart: true });
      break;
    }
    case "queue-playlist": {
      const playlist = playlistById(actionEl.dataset.id);
      if (playlist) queueCollection(playlist.trackIds, playlist.name);
      break;
    }
    case "shuffle-catalog": {
      const group = catalogGroup(actionEl.dataset.kind, actionEl.dataset.name);
      if (group?.tracks.length) {
        startQueue(
          group.tracks.map((track) => track.id),
          { shuffle: true, randomStart: true }
        );
      }
      break;
    }
    case "queue-catalog": {
      const group = catalogGroup(actionEl.dataset.kind, actionEl.dataset.name);
      if (group?.tracks.length) queueCollection(group.tracks.map((track) => track.id), group.name);
      break;
    }
    case "play-liked":
      startQueue(likedTracks().map((track) => track.id), { startIndex: 0 });
      break;
    case "play-all":
      // La cola sigue el orden que el usuario ve en la lista.
      startQueue(sortLibraryTracks(state.tracks).map((track) => track.id), { startIndex: 0 });
      break;
    case "offline-save-all":
      openOfflineSaveAll();
      break;
    case "confirm-offline-save-all":
      await runOfflineSaveAll();
      break;
    case "offline-save-all-cancel":
      stopOfflineBatch();
      break;
    case "play-most": {
      const ids = mostPlayedTracks().map((entry) => entry.track.id);
      if (!ids.length) return;
      const target = Number(actionEl.dataset.id);
      const index = ids.indexOf(target);
      startQueue(ids, { startIndex: index < 0 ? 0 : index });
      break;
    }
    case "play-queue":
      playQueueItem(actionEl.dataset.id);
      break;
    case "queue-more":
      appendQueueChunk();
      break;
    case "toggle-play":
      togglePlay();
      break;
    case "toggle-mute":
      toggleMute();
      break;
    case "next-track":
      nextTrack();
      break;
    case "prev-track":
      previousTrack();
      break;
    case "seek-back":
      seekBy(-seekStepSeconds());
      break;
    case "seek-forward":
      seekBy(seekStepSeconds());
      break;
    case "shuffle":
      toggleShuffle();
      break;
    case "repeat":
      cycleRepeat();
      break;
    case "like":
      await toggleLike(actionEl.dataset.id);
      break;
    case "like-current":
      await toggleLike(state.currentTrackId);
      break;
    case "library-tab": {
      const tab = actionEl.dataset.tab || "songs";
      if (state.route.view !== "library") {
        state.libraryTab = tab;
        if (typeof scheduleCloudSync === "function") scheduleCloudSync("settings");
        navigate({ view: "library" });
      } else if (state.libraryTab !== tab) {
        if (typeof scheduleCloudSync === "function") scheduleCloudSync("settings");
        setLibraryTab(tab);
      }
      updateNavUI();
      break;
    }
    case "clear-search":
      clearSearch();
      break;
    case "toggle-panel":
      togglePanel(actionEl.dataset.tab || "now");
      break;
    case "close-panel":
      closePanel();
      break;
    case "np-tab":
      setNpTab(actionEl.dataset.tab || "now");
      break;
    case "next-card-open":
      closeModal(true);
      highlightNextInQueue();
      break;
    case "next-card-change":
      openQueueAdd("next");
      break;
    case "open-playback-settings":
      openPlaybackSettings();
      break;
    case "next-card-timing": {
      const value = normalizeNextCardTiming(actionEl.dataset.value);
      state.nextCardTiming = value;
      saveNextCardTiming();
      updateNextCard();
      $$('[data-action="next-card-timing"]').forEach((option) => {
        const active = option.dataset.value === value;
        option.classList.toggle("is-active", active);
        option.setAttribute("aria-checked", String(active));
        const check = option.querySelector(".settings-option__check");
        if (check) check.innerHTML = active ? icon("check") : "";
      });
      haptic(6);
      toast(`Aviso «A continuación»: ${nextCardTimingLabel(value)}`);
      break;
    }
    case "toggle-open-now-on-select": {
      state.openNowPlayingOnSelect = !state.openNowPlayingOnSelect;
      saveOpenNowOnSelect();
      $$('[data-action="toggle-open-now-on-select"]').forEach((node) => {
        node.setAttribute("aria-checked", String(state.openNowPlayingOnSelect));
      });
      haptic(6);
      break;
    }
    case "toggle-offline-wifi-only": {
      state.offlineWifiOnly = !state.offlineWifiOnly;
      writeJSON(STORAGE.offlineWifiOnly, state.offlineWifiOnly);
      $$('[data-action="toggle-offline-wifi-only"]').forEach((node) => {
        node.setAttribute("aria-checked", String(state.offlineWifiOnly));
      });
      if (typeof scheduleCloudSync === "function") scheduleCloudSync("settings");
      haptic(6);
      break;
    }
    case "seek-step": {
      const value = normalizeSeekStep(actionEl.dataset.value);
      if (value === state.seekStep) break;
      state.seekStep = value;
      saveSeekStep();
      updateSeekControls();
      $$('[data-action="seek-step"]').forEach((option) => {
        const active = option.dataset.value === value;
        option.classList.toggle("is-active", active);
        option.setAttribute("aria-checked", String(active));
        const check = option.querySelector(".settings-option__check");
        if (check) check.innerHTML = active ? icon("check") : "";
      });
      haptic(6);
      toast(`Salto de reproducción: ${value} segundos`);
      break;
    }
    case "set-theme": {
      const value = normalizeTheme(actionEl.dataset.value);
      if (value === state.theme) break;
      state.theme = value;
      saveTheme();
      haptic(6);
      break;
    }
    case "set-audio-output": {
      const value = normalizeAudioOutput(actionEl.dataset.value);
      if (value === state.audioOutput) break;
      state.audioOutput = value;
      saveAudioOutput();
      engine.setOutputMode(value);
      $$('[data-action="set-audio-output"]').forEach((option) => {
        const active = option.dataset.value === value;
        option.classList.toggle("is-active", active);
        option.setAttribute("aria-checked", String(active));
        const check = option.querySelector(".settings-option__check");
        if (check) check.innerHTML = active ? icon("check") : "";
      });
      haptic(6);
      toast(
        `Salida de audio: ${
          AUDIO_OUTPUT_OPTIONS.find((option) => option.value === value)?.label || "Estéreo"
        }`
      );
      break;
    }
    case "set-auto-queue": {
      const value = normalizeAutoQueue(actionEl.dataset.value);
      if (value === state.autoQueue) break;
      state.autoQueue = value;
      saveAutoQueue();
      $$('[data-action="set-auto-queue"]').forEach((option) => {
        const active = option.dataset.value === value;
        option.classList.toggle("is-active", active);
        option.setAttribute("aria-checked", String(active));
        const check = option.querySelector(".settings-option__check");
        if (check) check.innerHTML = active ? icon("check") : "";
      });
      haptic(6);
      toast(
        `Cola automática: ${
          AUTO_QUEUE_OPTIONS.find((option) => option.value === value)?.label || "Preguntar"
        }`
      );
      break;
    }
    case "random-exclusions":
      openRandomExclusions();
      break;
    case "random-exclude-toggle": {
      const trackId = Number(actionEl.dataset.id);
      if (!setRandomExcluded(trackId, !isRandomExcluded(trackId))) break;
      renderRandomExclusions();
      syncRandomExcludedSettings();
      haptic(6);
      break;
    }
    case "random-exclude-clear-all":
      if (!clearRandomExcluded()) break;
      renderRandomExclusions();
      syncRandomExcludedSettings();
      haptic(6);
      toast("Todas las canciones vuelven al aleatorio.");
      break;
    case "random-exclude-search-clear": {
      randomExcludeQuery = "";
      const input = $("#randomExcludeSearch");
      if (input) {
        input.value = "";
        input.focus({ preventScroll: true });
      }
      renderRandomExclusions();
      break;
    }
    case "open-now":
      closeModal(true);
      openPanel("now");
      break;
    case "open-queue":
      closeModal(true);
      openPanel("queue");
      break;
    case "open-queue-add":
      openQueueAdd();
      break;
    case "queue-pick-filter":
      queueAddFilter = actionEl.dataset.filter || "recent";
      renderQueuePickerList();
      haptic(5);
      break;
    case "queue-pick-clear": {
      queueAddQuery = "";
      const input = $("#queuePickerSearch");
      if (input) {
        input.value = "";
        input.focus({ preventScroll: true });
      }
      renderQueuePickerList();
      break;
    }
    case "queue-pick-add":
      addQueuePick(actionEl.dataset.id);
      break;
    case "queue-pick-play":
      closeModal(true);
      playTrackNow(actionEl.dataset.id);
      break;
    case "next-pick-set": {
      const track = trackById(actionEl.dataset.id);
      if (setNextTrack(actionEl.dataset.id)) {
        closeModal(true);
        haptic([8, 20, 8]);
        toast(track ? `«${track.title}» suena a continuación` : "Próxima canción actualizada");
        highlightNextInQueue({ silent: true });
      }
      break;
    }
    case "queue-pick-add-all": {
      const ids = queuePickPool().map((track) => track.id);
      const added = queueCollection(ids, "Tu selección", { silent: true });
      if (added) {
        haptic([8, 22, 8]);
        toast(`${plural(added, "canción agregada", "canciones agregadas")} a la cola`);
      } else {
        toast("Esas canciones ya estaban en la cola");
      }
      renderQueuePickerList();
      break;
    }
    case "queue-move-top":
      moveQueueItemToTop(actionEl.dataset.id);
      break;
    case "queue-remove":
      removeQueueItem(actionEl.dataset.id);
      break;
    case "open-more":
      openMoreMenu();
      break;
    case "open-upload":
      openUpload();
      break;
    case "open-import":
      window.WaverNoteImport?.open();
      break;
    case "import-analyze":
      window.WaverNoteImport?.analyze();
      break;
    case "import-link":
      window.WaverNoteImport?.analyzeLink();
      break;
    case "import-submit":
      await window.WaverNoteImport?.submit();
      break;
    case "import-reset":
      window.WaverNoteImport?.reset();
      break;
    case "import-file-clear":
      window.WaverNoteImport?.clearFile();
      break;
    case "watched-pick":
      await window.WaverNoteWatched?.pickFolder();
      break;
    case "watched-scan":
      window.WaverNoteWatched?.scanNow();
      break;
    case "watched-toggle":
      window.WaverNoteWatched?.toggleEnabled();
      break;
    case "watched-forget":
      window.WaverNoteWatched?.openForget();
      break;
    case "watched-forget-confirm":
      window.WaverNoteWatched?.forget();
      break;
    case "watched-help":
      window.WaverNoteWatched?.openHelp();
      break;
    case "watched-report":
      window.WaverNoteWatched?.openReport();
      break;
    case "watched-rescan":
      closeModal(true);
      window.WaverNoteWatched?.scanNow();
      break;
    case "watched-add-pending":
      await window.WaverNoteWatched?.addToPending(Number(actionEl.dataset.index));
      break;
    case "watched-add-pending-all":
      await window.WaverNoteWatched?.addAllToPending();
      break;
    case "toggle-notifications":
      window.WaverNoteNotifications?.toggle();
      break;
    case "notifications-close":
      window.WaverNoteNotifications?.close();
      break;
    case "notifications-clear":
      window.WaverNoteNotifications?.markAllRead();
      break;
    case "notif-open":
      window.WaverNoteNotifications?.openItem(String(actionEl.dataset.id || ""));
      break;
    case "notif-delete":
      window.WaverNoteNotifications?.remove(String(actionEl.dataset.id || ""));
      break;
    case "notif-play": {
      const trackId = Number(actionEl.dataset.id);
      if (!state.trackById.has(trackId)) return;
      closeModal(true);
      playTrackNow(trackId);
      break;
    }
    case "notif-view": {
      const trackId = Number(actionEl.dataset.id);
      if (!state.trackById.has(trackId)) return;
      state.libraryTab = "songs";
      closeModal(true);
      navigate({ view: "library" });
      break;
    }
    case "notif-trends":
      closeModal(true);
      navigate({ view: "trends" });
      break;
    case "pending-upload":
      openUploadForPending(id);
      break;
    case "pending-remove":
      await window.WaverNoteImport?.removePending(id);
      break;
    case "pending-clear":
      window.WaverNoteImport?.openClearPending();
      break;
    case "pending-clear-confirm":
      await window.WaverNoteImport?.clearPending();
      break;
    case "artist-reminder-upload":
      closeModal(true);
      openUpload();
      break;
    case "added-play-now": {
      const ids = addedTrackIds.slice();
      closeModal(true);
      addedTrackIds = [];
      if (ids.length) startQueue(ids, { startIndex: 0 });
      break;
    }
    case "added-later":
      closeModal(true);
      addedTrackIds = [];
      break;
    case "close-modal":
      closeModal();
      break;
    case "open-account":
      openAccount();
      break;
    case "open-updates":
      window.WaverNoteUpdater?.openPanel();
      break;
    case "updates-check":
      await window.WaverNoteUpdater?.checkNow();
      break;
    case "updates-install":
      await window.WaverNoteUpdater?.applyNow();
      break;
    case "logout":
      doLogout();
      break;
    case "track-menu":
      openTrackMenu(actionEl.dataset.id, actionEl.dataset.playlist || "");
      break;
    case "menu-play":
      closeModal(true);
      startQueue([Number(actionEl.dataset.id)], { startIndex: 0 });
      break;
    case "menu-play-next":
      playNext(actionEl.dataset.id);
      closeModal(true);
      break;
    case "menu-queue":
      addToQueue(actionEl.dataset.id);
      closeModal(true);
      break;
    case "menu-offline-save": {
      const track = trackById(id);
      closeModal(true);
      if (!track) break;
      toast(`Guardando «${track.title}» sin conexión…`);
      try {
        const result = await waOffline.downloadTrack(track);
        toast(
          result.already
            ? "Esa canción ya estaba guardada."
            : `«${track.title}» lista para escuchar sin conexión.`
        );
      } catch (err) {
        toast(err?.message || "No se pudo guardar la copia sin conexión.", "error");
      }
      renderView({ resetScroll: false });
      updateNowPlaying();
      break;
    }
    case "menu-offline-remove":
      await waOffline.removeTrack(id);
      toast("Copia sin conexión eliminada. La canción sigue en tu cuenta.");
      closeModal(true);
      renderView({ resetScroll: false });
      updateNowPlaying();
      break;
    case "menu-like":
      await toggleLike(actionEl.dataset.id);
      closeModal(true);
      break;
    case "menu-add-playlist":
      openAddToPlaylist(actionEl.dataset.id);
      break;
    case "menu-lyrics":
      openTrackEdit(actionEl.dataset.id, { focusLyrics: true });
      break;
    case "menu-edit":
      openTrackEdit(actionEl.dataset.id);
      break;
    case "edit-lyrics":
      openTrackEdit(actionEl.dataset.id, { focusLyrics: true });
      break;
    case "menu-delete":
      openDeleteTrack(actionEl.dataset.id);
      break;
    case "menu-remove-playlist": {
      try {
        await api(`/wavernote/playlists/${playlistId}/tracks/${id}`, { method: "DELETE" });
        await refreshLibrary();
        toast("Canción quitada de la playlist.");
      } catch (err) {
        if (!isOfflineError(err)) throw err;
        const playlist = playlistById(playlistId);
        if (playlist) playlist.trackIds = playlist.trackIds.filter((trackId) => Number(trackId) !== Number(id));
        queueMutation({ type: "playlist-remove", playlistId: Number(playlistId), trackId: Number(id) });
        persistLibraryCache();
        toast("Quitada. Se sincroniza al volver la conexión.");
      }
      renderSidebarPlaylists();
      renderView({ resetScroll: false });
      updateNowPlaying();
      closeModal(true);
      break;
    }
    case "confirm-delete-track": {
      await api(`/wavernote/tracks/${id}`, { method: "DELETE" });
      if (Number(state.currentTrackId) === Number(id)) {
        engine.stop();
        state.isPlaying = false;
        state.currentTrackId = null;
        state.duration = 0;
        state.currentTime = 0;
      }
      // La copia sin conexión ya no sirve: se libera junto con la canción.
      try {
        await waOffline.removeTrack(id);
      } catch (err) {
        /* sin copia guardada no hay nada que quitar */
      }
      state.queue = state.queue.filter((trackId) => Number(trackId) !== Number(id));
      state.queueIndex = Math.min(state.queueIndex, Math.max(0, state.queue.length - 1));
      forgetRandomExcluded(id);
      await refreshLibrary();
      renderSidebarPlaylists();
      renderView({ resetScroll: false });
      updateNowPlaying();
      if (typeof scheduleCloudSync === "function") scheduleCloudSync("playback");
      closeModal(true);
      toast("Canción eliminada de tu biblioteca.");
      break;
    }
    case "playlist-create":
      openPlaylistForm({ trackId: actionEl.dataset.id ? Number(actionEl.dataset.id) : null });
      break;
    case "queue-save-playlist":
      if (!state.queue.length) {
        toast("La cola está vacía.");
        break;
      }
      openPlaylistForm({ trackIds: state.queue.slice() });
      break;
    case "playlist-edit":
      openPlaylistForm({ playlist: playlistById(actionEl.dataset.id) });
      break;
    case "album-edit":
      openAlbumEdit(actionEl.dataset.id);
      break;
    case "open-playback-options":
      openPlaybackOptions();
      break;
    case "sleep-set":
      startSleepTimer(Number(actionEl.dataset.minutes));
      closeModal(true);
      break;
    case "sleep-end":
      startSleepAtTrackEnd();
      closeModal(true);
      break;
    case "sleep-off":
      stopSleepTimer({ silent: false });
      closeModal(true);
      break;
    case "playlist-delete":
      openDeletePlaylist(actionEl.dataset.id);
      break;
    case "playlist-reorder": {
      const playlist = playlistById(id);
      if (!playlist) break;
      state.reorderPlaylist = Number(state.reorderPlaylist) === Number(playlist.id) ? null : playlist.id;
      renderView({ resetScroll: false });
      break;
    }
    case "playlist-move":
      movePlaylistTrack(id, Number(actionEl.dataset.dir) || 0);
      break;
    case "confirm-delete-playlist": {
      await api(`/wavernote/playlists/${id}`, { method: "DELETE" });
      await refreshLibrary();
      renderSidebarPlaylists();
      if (state.route.view === "playlist" && String(state.route.id) === String(id)) {
        state.libraryTab = "playlists";
        navigate({ view: "library" });
      } else {
        renderView({ resetScroll: false });
      }
      closeModal(true);
      toast("Playlist eliminada.");
      break;
    }
    case "playlist-add-track": {
      const trackId = Number(id);
      try {
        await api(`/wavernote/playlists/${playlistId}/tracks`, {
          method: "POST",
          body: { trackId }
        });
        await refreshLibrary();
        toast("Canción agregada a la playlist.");
      } catch (err) {
        if (!isOfflineError(err)) throw err;
        const playlist = playlistById(playlistId);
        if (playlist && !playlist.trackIds.includes(trackId)) playlist.trackIds.push(trackId);
        queueMutation({ type: "playlist-add", playlistId: Number(playlistId), trackId });
        persistLibraryCache();
        toast("Agregada. Se sincroniza al volver la conexión.");
      }
      renderSidebarPlaylists();
      if (state.route.view === "playlist") renderView({ resetScroll: false });
      closeModal(true);
      break;
    }
    default:
      break;
  }
};

/* ------------------------------------------------------------
   Eventos
   ------------------------------------------------------------ */

// En móvil, tocar la canción del pie abre un panel rápido con portada,
// información y el deslizador de duración. La portada y la flecha siguen
// abriendo el reproductor completo.
els.player?.addEventListener("click", (event) => {
  if (!isMobilePlayer()) return;

  const actionEl = event.target.closest("[data-action]");
  if (actionEl && (actionEl.dataset.action === "toggle-panel" || actionEl.dataset.action === "like-current")) {
    closeQuickPlayer();
    return;
  }

  if (!event.target.closest(".player__track")) return;

  event.preventDefault();
  event.stopPropagation();
  toggleQuickPlayer();
});

// Un toque fuera del panel rápido lo cierra, salvo que sea en el propio pie
// (ahí el click decide si se abre o se cierra).
document.addEventListener(
  "pointerdown",
  (event) => {
    if (!isQuickPlayerOpen()) return;
    if (event.target.closest("#quickPlayer")) return;
    if (event.target.closest("footer.player")) return;
    closeQuickPlayer();
  },
  true
);

window.addEventListener("wavernote:route-change", closeQuickPlayer);

/* ------------------------------------------------------------
   Gestos táctiles: mantener presionada una canción, cerrar hojas
   ------------------------------------------------------------ */

let trackLongPress = null;
let suppressTrackClickUntil = 0;

const cancelTrackLongPress = () => {
  if (!trackLongPress) return;
  window.clearTimeout(trackLongPress.timer);
  trackLongPress.row.classList.remove("is-long-press");
  trackLongPress = null;
};

const startTrackLongPress = (event) => {
  if (!isMobilePlayer() || !event.isPrimary || event.pointerType === "mouse") return;
  if (event.target.closest("button, a, input, select, textarea")) return;

  const row = event.target.closest("[data-track-row]");
  if (!row) return;

  cancelTrackLongPress();
  trackLongPress = {
    pointerId: event.pointerId,
    startX: event.clientX,
    startY: event.clientY,
    row,
    timer: window.setTimeout(() => {
      if (!trackLongPress) return;
      const current = trackLongPress;
      trackLongPress = null;
      current.row.classList.remove("is-long-press");
      suppressTrackClickUntil = performance.now() + 900;
      haptic(14);
      closeCardMenu();
      openTrackMenu(current.row.dataset.trackRow, current.row.dataset.playlist || "");
    }, 460)
  };
  row.classList.add("is-long-press");
};

document.addEventListener("pointerdown", startTrackLongPress, { passive: true });

window.addEventListener(
  "pointermove",
  (event) => {
    if (!trackLongPress || event.pointerId !== trackLongPress.pointerId) return;
    const dx = Math.abs(event.clientX - trackLongPress.startX);
    const dy = Math.abs(event.clientY - trackLongPress.startY);
    if (dx > 10 || dy > 10) cancelTrackLongPress();
  },
  { passive: true }
);

window.addEventListener("pointerup", cancelTrackLongPress, { passive: true });
window.addEventListener("pointercancel", cancelTrackLongPress, { passive: true });
window.addEventListener("scroll", cancelTrackLongPress, true);

// Arrastrar hacia abajo una hoja (modal o reproductor) la cierra. Es el gesto
// que Android espera y evita buscar la X en la esquina superior.
const bindSheetDismiss = ({ getPanel, handleSelector, onClose }) => {
  let drag = null;

  const resetPanel = (panel) => {
    panel.style.removeProperty("transform");
    panel.style.removeProperty("transition");
  };

  document.addEventListener("pointerdown", (event) => {
    if (!isMobilePlayer() || !event.isPrimary || event.pointerType === "mouse") return;
    if (event.target.closest("button, a, input, select, textarea")) return;

    const handle = event.target.closest(handleSelector);
    if (!handle) return;

    const panel = getPanel();
    if (!panel) return;

    drag = {
      pointerId: event.pointerId,
      startY: event.clientY,
      startTime: performance.now(),
      lastY: event.clientY,
      panel
    };
    panel.style.transition = "none";
  });

  window.addEventListener(
    "pointermove",
    (event) => {
      if (!drag || event.pointerId !== drag.pointerId) return;
      const dy = event.clientY - drag.startY;
      drag.lastY = event.clientY;
      if (dy <= 0) {
        drag.panel.style.transform = `translateY(${Math.round(dy * 0.2)}px)`;
        return;
      }
      drag.panel.style.transform = `translateY(${Math.round(dy)}px)`;
    },
    { passive: true }
  );

  const finishDrag = (event) => {
    if (!drag || event.pointerId !== drag.pointerId) return;
    const current = drag;
    drag = null;
    const dy = Math.max(0, current.lastY - current.startY);
    const elapsed = Math.max(1, performance.now() - current.startTime);
    const velocity = dy / elapsed;
    const shouldClose = dy > 110 || (dy > 42 && velocity > 0.55);

    if (!shouldClose) {
      current.panel.style.transition = "transform 0.22s var(--ease)";
      current.panel.style.transform = "translateY(0)";
      window.setTimeout(() => {
        if (!drag) resetPanel(current.panel);
      }, 250);
      return;
    }

    haptic(8);
    current.panel.style.transition = "transform 0.18s var(--ease)";
    current.panel.style.transform = "translateY(100%)";
    window.setTimeout(() => {
      onClose();
      // Si el cierre se bloqueó (por ejemplo, una subida en curso), la hoja
      // vuelve a su lugar en vez de quedar escondida.
      if (current.panel.isConnected && current.panel.getBoundingClientRect().top > window.innerHeight * 0.4) {
        const stillOpen = modal.classList.contains("is-open") || state.panelOpen;
        if (stillOpen) {
          current.panel.style.transition = "transform 0.2s var(--ease)";
          current.panel.style.transform = "translateY(0)";
        }
      }
      window.setTimeout(() => resetPanel(current.panel), 230);
    }, 170);
  };

  window.addEventListener("pointerup", finishDrag, { passive: true });
  window.addEventListener("pointercancel", finishDrag, { passive: true });
};

bindSheetDismiss({
  getPanel: () => modal.querySelector(".modal__panel"),
  handleSelector: ".modal__grab, .modal__head",
  onClose: () => closeModal()
});

bindSheetDismiss({
  getPanel: () => $("#nowPlaying"),
  handleSelector: ".np__grab, .np__head",
  onClose: () => closePanel()
});

document.addEventListener("click", (event) => {
  if (performance.now() < suppressTrackClickUntil && event.target.closest("[data-track-row]")) {
    event.preventDefault();
    event.stopPropagation();
    return;
  }

  const actionEl = event.target.closest("[data-action]");
  if (!actionEl) return;
  if (actionEl.matches('a[href="#"]')) event.preventDefault();

  handleAction(actionEl).catch((err) => {
    console.error(err);
    toast(friendlyError(err), "error");
  });
});

/* Clic derecho: menú de acciones para tarjetas y filas de canciones. */
document.addEventListener("contextmenu", (event) => {
  if (event.target.closest(".modal, .now-playing, #quickPlayer, input, textarea, select")) return;

  const row = event.target.closest("[data-track-row]");
  if (row) {
    event.preventDefault();
    closeCardMenu();
    openTrackMenu(row.dataset.trackRow, row.dataset.playlist || "");
    return;
  }

  const card = event.target.closest("[data-card]");
  if (!card) return;
  event.preventDefault();
  openCardMenu(card, event.clientX, event.clientY);
});

document.addEventListener(
  "pointerdown",
  (event) => {
    if (!cardMenuEl) return;
    if (event.target.closest(".context-menu")) return;
    closeCardMenu();
  },
  true
);

window.addEventListener("scroll", closeCardMenuOnScroll, true);
window.addEventListener("resize", closeCardMenu);
window.addEventListener("wavernote:route-change", closeCardMenu);

/* Soporte de teclado para elementos clickeables no nativos */
document.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" && event.key !== " ") return;
  const target = event.target;
  const roleButton = target.closest?.('[role="button"][data-action]');
  if (!roleButton) return;
  const nativeInteractive = target.closest?.("button, a, input, select, textarea");
  if (nativeInteractive && nativeInteractive !== roleButton) return;
  event.preventDefault();
  roleButton.click();
});

$$(".auth__tab").forEach((tab) => {
  tab.addEventListener("click", () => setAuthMode(tab.dataset.authTab));
});

authForm?.addEventListener("submit", async (event) => {
  event.preventDefault();

  const username = $("#authUser")?.value.trim() || "";
  const password = $("#authPass")?.value || "";

  if (!username || !password) {
    setAuthError("Completá usuario y contraseña.");
    return;
  }
  if (authMode === "register" && password.length < 4) {
    setAuthError("La contraseña necesita al menos 4 caracteres.");
    return;
  }

  setAuthError("");
  setAuthBusy(true, authMode === "register" ? "Creando cuenta…" : "Entrando…");

  try {
    const session =
      authMode === "register"
        ? await registerInSurface(username, password)
        : await loginWithSurface(username, password);

    saveSession(session.token, session.user);
    await enterApp(session.user);
    const pass = $("#authPass");
    if (pass) pass.value = "";
  } catch (err) {
    setAuthError(friendlyError(err));
  } finally {
    setAuthBusy(false);
  }
});

/* ------------------------------------------------------------
   Controles del reproductor
   ------------------------------------------------------------ */

// Doble toque en la barra de progreso: abre «Ahora suena» sin pasar por la
// flecha. El segundo toque cancela el salto del range para que la canción no
// cambie de posición por accidente.
const attachSeekDoubleTap = (input) => {
  if (!input) return;
  let lastTapAt = 0;
  let lastX = 0;
  let lastY = 0;

  input.addEventListener(
    "pointerdown",
    (event) => {
      if (event.pointerType === "mouse" && event.button !== 0) return;
      const now = performance.now();
      const nearInTime = now - lastTapAt > 0 && now - lastTapAt <= 360;
      const nearInSpace = Math.hypot(event.clientX - lastX, event.clientY - lastY) <= 28;

      if (nearInTime && nearInSpace) {
        lastTapAt = 0;
        event.preventDefault();
        event.stopImmediatePropagation();
        state.currentTime = clamp(engine.getTime(), 0, state.duration);
        state.seeking = false;
        updateProgressUI();
        openPanel("now");
        return;
      }

      lastTapAt = now;
      lastX = event.clientX;
      lastY = event.clientY;
    },
    { passive: false }
  );
};

attachSeekDoubleTap(els.seek);
attachSeekDoubleTap(els.quickSeek);

if (els.seek) {
  els.seek.addEventListener("input", () => {
    state.seeking = true;
    const seconds = (Number(els.seek.value) / 1000) * state.duration;
    if (els.current) els.current.textContent = formatTime(seconds);
    paintRange(els.seek, Number(els.seek.value) / 10);
  });

  els.seek.addEventListener("change", () => {
    const seconds = (Number(els.seek.value) / 1000) * state.duration;
    state.seeking = false;
    seekTo(seconds);
  });

  els.seek.addEventListener("pointerdown", () => {
    state.seeking = true;
  });
}

if (els.npSeek) {
  els.npSeek.addEventListener("input", () => {
    state.seeking = true;
    const seconds = (Number(els.npSeek.value) / 1000) * state.duration;
    if (els.npCurrent) els.npCurrent.textContent = formatTime(seconds);
    paintRange(els.npSeek, Number(els.npSeek.value) / 10);
  });

  els.npSeek.addEventListener("change", () => {
    const seconds = (Number(els.npSeek.value) / 1000) * state.duration;
    state.seeking = false;
    seekTo(seconds);
  });

  els.npSeek.addEventListener("pointerdown", () => {
    state.seeking = true;
  });

  els.npSeek.addEventListener("pointercancel", () => {
    state.seeking = false;
    updateProgressUI();
  });
}

if (els.quickSeek) {
  els.quickSeek.addEventListener("input", () => {
    state.seeking = true;
    const seconds = (Number(els.quickSeek.value) / 1000) * state.duration;
    if (els.quickCurrent) els.quickCurrent.textContent = formatTime(seconds);
    paintRange(els.quickSeek, Number(els.quickSeek.value) / 10);
  });

  els.quickSeek.addEventListener("change", () => {
    const seconds = (Number(els.quickSeek.value) / 1000) * state.duration;
    state.seeking = false;
    seekTo(seconds);
  });

  els.quickSeek.addEventListener("pointerdown", () => {
    state.seeking = true;
  });

  els.quickSeek.addEventListener("pointercancel", () => {
    state.seeking = false;
    updateProgressUI();
  });
}

if (els.volume) {
  els.volume.addEventListener("input", () => {
    setVolume(Number(els.volume.value) / 100);
  });
}

if (searchInput) {
  searchInput.addEventListener("input", handleSearchInput);
  searchInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      const results = searchLibrary(state.search);
      if (results.tracks.length) {
        event.preventDefault();
        startQueue(results.tracks.map((track) => track.id), { startIndex: 0 });
      }
    }
    if (event.key === "Escape") {
      event.preventDefault();
      searchInput.blur();
    }
  });
}

// Orden de la lista completa. Es una preferencia de vista: no cambia la cola
// ni el orden manual de las playlists.
document.addEventListener("change", (event) => {
  const select =
    event.target instanceof Element ? event.target.closest("#librarySort") : null;
  if (!select) return;
  const value = normalizeLibrarySort(select.value);
  if (value === state.librarySort) return;
  state.librarySort = value;
  writeJSON(STORAGE.librarySort, value);
  state.rowLimit = 200;
  renderView({ resetScroll: false });
  if (typeof scheduleCloudSync === "function") scheduleCloudSync("settings");
});

scrim?.addEventListener("click", closePanel);

window.addEventListener("resize", () => {
  if (!isMobilePlayer()) closeQuickPlayer();
  if (!isOverlay() && state.panelOpen) closePanel();
});

window.addEventListener("dragover", (event) => event.preventDefault());
window.addEventListener("drop", (event) => {
  if (!event.target.closest(".dropzone")) event.preventDefault();
});

/* ------------------------------------------------------------
   Atajos globales
   ------------------------------------------------------------ */

document.addEventListener("keydown", (event) => {
  const target = event.target;
  const typing =
    target instanceof HTMLElement &&
    (target.matches("input, textarea, select") || target.isContentEditable);

  const key = event.key;
  const modalOpen = modal.classList.contains("is-open");

  if (key === "Escape") {
    if (closeCardMenu()) {
      event.preventDefault();
      return;
    }
    if (isQuickPlayerOpen()) {
      closeQuickPlayer();
      return;
    }
    if (modalOpen) {
      closeModal();
      return;
    }
    if (state.panelOpen) {
      closePanel();
      return;
    }
    if (selection.active) {
      setSelectionMode(false);
      return;
    }
    searchInput?.blur();
    return;
  }

  if (modalOpen) return;

  if ((event.ctrlKey || event.metaKey) && key.toLowerCase() === "k") {
    event.preventDefault();
    goSearch();
    return;
  }

  if (typing) return;

  // La tira de la biblioteca se recorre con las flechas sin mover la canción.
  const libraryTab = target instanceof HTMLElement ? target.closest(".lib-tab") : null;
  if (libraryTab) {
    const tabs = [...(libraryTab.closest(".lib-tabs__rail")?.querySelectorAll(".lib-tab") || [])];
    const index = tabs.indexOf(libraryTab);
    let nextIndex = null;
    if (key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
    else if (key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
    else if (key === "Home") nextIndex = 0;
    else if (key === "End") nextIndex = tabs.length - 1;
    if (nextIndex !== null) {
      event.preventDefault();
      tabs[nextIndex].focus();
      tabs[nextIndex].click();
      return;
    }
  }

  const nativeControl =
    target instanceof HTMLElement && target.closest("button, a, input, select, textarea, [role='button']");

  if (key === " " && nativeControl) return;

  if (key === " ") {
    event.preventDefault();
    togglePlay();
    return;
  }

  if (key === "ArrowRight") {
    event.preventDefault();
    seekBy(seekStepSeconds());
    return;
  }

  if (key === "ArrowLeft") {
    event.preventDefault();
    seekBy(-seekStepSeconds());
    return;
  }

  if (key.toLowerCase() === "l") {
    event.preventDefault();
    toggleLike(state.currentTrackId);
    return;
  }

  if (key.toLowerCase() === "m") {
    event.preventDefault();
    toggleMute();
    return;
  }

  if (key.toLowerCase() === "u") {
    event.preventDefault();
    openUpload();
    return;
  }

  if (key === "/") {
    event.preventDefault();
    goSearch();
  }
});

/* ------------------------------------------------------------
   Inicio
   ------------------------------------------------------------ */

const registerServiceWorker = () => {
  if (!("serviceWorker" in navigator)) return;
  if (!/^https?:$/.test(window.location.protocol)) return;
  navigator.serviceWorker.register("sw.js").catch(() => {
    /* sin service worker la app sigue funcionando online */
  });
};

// Al recuperar la conexión se refresca la biblioteca y los datos de la
// cuenta. Mientras tanto, cloud.js reintenta sus propios envíos.
const watchConnection = () => {
  window.addEventListener("offline", () => {
    state.offline = true;
    updateOfflineUI();
  });

  window.addEventListener("online", async () => {
    state.offline = false;
    updateOfflineUI();
    if (!state.ready) return;

    try {
      await refreshLibrary({ silent: true });
      if (state.offline) return;
      toast("Conexión restablecida: biblioteca actualizada.");
    } catch (err) {
      if (err.status === 401) {
        clearSession();
        showAuth("login");
        setAuthError("Tu sesión expiró. Entrá de nuevo con tu cuenta Surface.");
        return;
      }
      toast(friendlyError(err), "error");
    }
  });

  // Si el servidor no respondió al abrir (aunque haya internet), el cartel
  // «Copia guardada» no debe quedar pegado: se reintenta en segundo plano.
  const retryServer = async () => {
    if (!state.ready || !state.offline || navigator.onLine === false) return;

    try {
      await refreshLibrary({ silent: true, retry: true });
      renderSidebarPlaylists();
      renderView({ resetScroll: false });
      toast("Conexión con el servidor restablecida.");
    } catch (err) {
      if (err.status === 401) {
        clearSession();
        showAuth("login");
        setAuthError("Tu sesión expiró. Entrá de nuevo con tu cuenta Surface.");
      }
      /* sigue usando la copia guardada */
    }
  };

  window.setInterval(retryServer, 20000);
  window.addEventListener("focus", retryServer);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") retryServer();
  });
};

// Las tendencias se arman por semana. Si la app queda abierta cuando cambia
// el lunes, la vista se vuelve a pintar con la semana nueva.
const watchTrendWeek = () => {
  if (typeof trendWeekKey !== "function") return;
  let currentKey = trendWeekKey();

  const refresh = () => {
    if (!state.ready) return;
    const key = trendWeekKey();
    if (key === currentKey) return;
    currentKey = key;
    if (state.route.view === "home" || state.route.view === "trends") {
      renderView({ resetScroll: false });
    }
  };

  window.setInterval(refresh, 60000);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") refresh();
  });
};

const init = () => {
  const root = document.documentElement;
  const android = IS_ANDROID || /Android/i.test(navigator.platform || "");
  const touch = window.matchMedia("(hover: none) and (pointer: coarse)").matches;
  root.classList.toggle("is-android", android);
  root.classList.toggle("is-touch", touch);
  root.classList.toggle("is-standalone", window.matchMedia("(display-mode: standalone)").matches);

  engine.setVolume(state.volume);
  engine.setMuted(state.muted);

  if (els.seek) {
    els.seek.min = "0";
    els.seek.max = "1000";
  }
  if (els.volume) els.volume.value = String(Math.round(state.volume * 100));

  updateOfflineUI();
  renderUserUI();
  renderSidebarPlaylists();
  updateVolumeUI();
  updateNowPlaying();
  updateNavUI();
  updatePanelButtons();
  renderView({ resetScroll: true });

  document.documentElement.classList.add("is-ready");
  registerServiceWorker();
  watchConnection();
  watchTrendWeek();
  window.WaverNoteUpdater?.init();
  window.WNRecap?.init();
bootAuth();
};

init();
