/* ============================================================
   WaverNote · notificaciones
   Centro de avisos del header: recaps disponibles y canciones
   que completa la carpeta vigilada. Los recaps se anuncian con
   toasts suaves, uno por vez, y quedan en la lista hasta que el
   usuario los elimina.
   ============================================================ */

(function () {
  "use strict";

  const Core = window.WaverNoteNotificationsCore;
  if (!Core) return;

  const STORAGE_PREFIX = "wavernote.notifications.v1";
  const LEGACY_WATCHED_PREFIX = "wavernote.watchedFolder.v2";
  const CHECK_INTERVAL_MS = 60 * 60 * 1000;
  const MONTH_TOAST_MS = 4000;
  const YEAR_TOAST_MS = 4800;

  const runtime = {
    userId: 0,
    state: null,
    started: false,
    open: false,
    listeners: false,
    checkTimer: 0,
    toastQueue: [],
    toastActive: false,
    toastTimer: 0,
    toastNode: null,
    toastToken: 0
  };

  const storageKey = (userId) => STORAGE_PREFIX + "." + (Number(userId) || 0);

  const notificationElements = () => ({
    root: document.getElementById("notifRoot"),
    badge: document.getElementById("notifBadge"),
    button: document.getElementById("notifButton"),
    panel: document.getElementById("notifPanel"),
    list: document.getElementById("notifList"),
    summary: document.getElementById("notifSummary")
  });

  const plural = (n, one, many) => n + " " + (n === 1 ? one : many);

  const timeAgo = (value) => {
    const time = Number(value) || 0;
    if (!time) return "";
    const diff = Date.now() - time;
    if (diff < 45 * 1000) return "recién";
    if (diff < 60 * 60 * 1000) return "hace " + Math.max(1, Math.round(diff / 60000)) + " min";
    if (diff < 24 * 60 * 60 * 1000) return "hace " + Math.round(diff / 3600000) + " h";

    const date = new Date(time);
    return date.toLocaleDateString("es", {
      day: "2-digit",
      month: "short"
    });
  };

  const loadState = (userId) => {
    let raw = null;
    try {
      raw = readJSON(storageKey(userId), null);
    } catch (err) {
      raw = null;
    }
    return Core.normalizeState(raw);
  };

  const save = () => {
    if (!runtime.state || !runtime.userId) return;
    try {
      writeJSON(storageKey(runtime.userId), runtime.state);
    } catch (err) {
      /* modo privado o almacenamiento lleno */
    }
  };

  // Las notificaciones de la carpeta vigilada vivían dentro de su propia
  // configuración. Se pasan al centro nuevo para no perderlas al actualizar.
  const migrateLegacy = (userId) => {
    const key = LEGACY_WATCHED_PREFIX + "." + userId;
    let raw = null;
    try {
      raw = readJSON(key, null);
    } catch (err) {
      raw = null;
    }
    if (!raw || !Array.isArray(raw.notifications) || !raw.notifications.length) return [];

    const entries = raw.notifications
      .filter((item) => item && item.id)
      .map((item) => ({
        id: String(item.id),
        kind: "upload",
        at: Number(item.at) || Date.now(),
        read: Boolean(item.read),
        trackId: Number(item.trackId) || 0,
        title: item.title,
        artist: item.artist,
        album: item.album,
        coverUrl: item.coverUrl,
        fileName: item.fileName
      }));

    raw.notifications = [];
    try {
      writeJSON(key, raw);
    } catch (err) {
      /* noop */
    }
    return entries;
  };

  const recapTime = (entry) => {
    const hours = Math.max(1, Math.round((Number(entry.listenedMs) || 0) / 3600000));
    return hours === 1 ? "1 hora escuchada" : hours + " horas escuchadas";
  };

  const recapSubtitle = (entry) => {
    if (entry.topArtist) {
      return entry.kind === "recap-year"
        ? "Tu artista del año: " + entry.topArtist
        : entry.kind === "recap-week"
          ? "Tu artista de la semana: " + entry.topArtist
          : "Tu artista del mes: " + entry.topArtist;
    }
    if (!entry.listenedMs && entry.plays) {
      return plural(entry.plays, "reproducción", "reproducciones");
    }
    return recapTime(entry);
  };

  const recapToastTitle = (entry) =>
    entry.kind === "recap-year" ? entry.title + " ya está" : "Tu " + entry.title + " ya está";

  const notificationItemHTML = (entry) => {
    const isYear = entry.kind === "recap-year";
    const isMonth = entry.kind === "recap-month";
    const isWeek = entry.kind === "recap-week";
    const isRecap = isYear || isMonth || isWeek;
    const isTrend = entry.kind === "trend";
    const classes = [
      "notif__item",
      entry.read ? "" : "is-unread",
      isRecap ? "notif__item--recap" : "",
      isYear ? "notif__item--year" : "",
      isWeek ? "notif__item--week" : "",
      isTrend ? "notif__item--trend" : ""
    ]
      .filter(Boolean)
      .join(" ");

    const art = isRecap
      ? '<span class="notif__art notif__art--recap ' +
        (isYear ? "notif__art--year" : "notif__art--month") +
        '">' +
        icon(isYear ? "crown" : "wave") +
        "</span>"
      : '<span class="notif__art">' +
        coverHTML(
          isTrend
            ? { id: entry.trackId, title: entry.title, coverUrl: entry.coverUrl }
            : entry
        ) +
        "</span>";

    const title = isRecap ? entry.title : entry.title || "Canción completada";
    const subtitle = isRecap
      ? recapSubtitle(entry)
      : isTrend
        ? "Superó a «" + (entry.previousTitle || "la anterior") + "»"
        : entry.artist || "Artista desconocido";
    const meta = isRecap
      ? icon(isYear ? "sparkles" : "clock") +
        " " +
        (isYear ? "Recap anual" : isWeek ? "Recap semanal" : "Recap mensual") +
        " · " +
        escapeHTML(timeAgo(entry.at) || "recién")
      : isTrend
        ? icon("fire") +
          " " +
          escapeHTML(entry.sectorLabel || "Tendencias") +
          " · " +
          escapeHTML(timeAgo(entry.at) || "recién")
        : icon("check") +
          " " +
          escapeHTML(timeAgo(entry.at) || "recién") +
          " · desde tu carpeta";

    return (
      '<div class="' + classes + '">' +
      '<button class="notif__main" type="button" data-action="notif-open" data-id="' +
      escapeHTML(entry.id) +
      '">' +
      art +
      '<span class="notif__copy">' +
      "<strong>" + escapeHTML(title) + "</strong>" +
      "<small>" + escapeHTML(subtitle) + "</small>" +
      '<span class="notif__meta">' + meta + "</span>" +
      (isTrend && entry.reason
        ? '<span class="notif__reason">' + escapeHTML(entry.reason) + "</span>"
        : "") +
      "</span>" +
      (entry.read ? "" : '<span class="notif__dot" aria-label="Sin leer"></span>') +
      "</button>" +
      '<button class="notif__delete" type="button" data-action="notif-delete" data-id="' +
      escapeHTML(entry.id) +
      '" aria-label="Eliminar aviso" title="Eliminar aviso">' +
      icon("x") +
      "</button>" +
      "</div>"
    );
  };

  const render = () => {
    const els = notificationElements();
    if (!els.root) return;

    const available = Boolean(runtime.started && runtime.userId && runtime.state);
    els.root.hidden = !available;
    if (!available) {
      if (els.panel) els.panel.hidden = true;
      els.root.classList.remove("is-open");
      runtime.open = false;
      return;
    }

    const list = runtime.state.items;
    const unread = list.filter((item) => !item.read).length;

    if (els.badge) {
      els.badge.hidden = unread === 0;
      els.badge.textContent = unread > 99 ? "99+" : String(unread);
    }
    if (els.button) {
      els.button.classList.toggle("has-unread", unread > 0);
      els.button.setAttribute(
        "aria-label",
        unread ? "Notificaciones, " + unread + " sin leer" : "Notificaciones"
      );
    }
    if (els.summary) {
      els.summary.textContent = list.length
        ? unread
          ? plural(unread, "nueva", "nuevas") + " sin leer · " + plural(list.length, "aviso", "avisos")
          : "Todo leído · " + plural(list.length, "aviso", "avisos")
        : "Novedades de WaverNote";
    }
    if (els.list) {
      els.list.innerHTML = list.length
        ? list.map(notificationItemHTML).join("")
        : '<div class="notif__empty">' +
          '<span class="notif__empty-icon">' + icon("bell") + "</span>" +
          "<strong>Todavía no hay avisos</strong>" +
          "<p>Los recaps nuevos, los relevos de Tendencias y las canciones que complete la carpeta vigilada aparecen acá.</p>" +
          "</div>";
    }

    const clearButton = els.panel?.querySelector('[data-action="notifications-clear"]');
    if (clearButton) clearButton.hidden = unread === 0;
  };

  const open = () => {
    const els = notificationElements();
    if (!els.root || els.root.hidden || !els.panel) return;
    render();
    els.panel.hidden = false;
    els.root.classList.add("is-open");
    els.button?.setAttribute("aria-expanded", "true");
    runtime.open = true;
    els.list?.scrollTo?.({ top: 0 });
  };

  const close = () => {
    const els = notificationElements();
    if (!els.panel) return;
    els.panel.hidden = true;
    els.root?.classList.remove("is-open");
    els.button?.setAttribute("aria-expanded", "false");
    runtime.open = false;
  };

  const toggle = () => {
    if (runtime.open) close();
    else open();
  };

  const markAllRead = () => {
    if (!runtime.state) return;
    if (!Core.markAllRead(runtime.state)) return;
    save();
    render();
  };

  const markRead = (id) => {
    if (!runtime.state) return;
    if (!Core.markRead(runtime.state, id)) return;
    save();
    render();
  };

  const remove = (id) => {
    if (!runtime.state) return;
    if (!Core.removeItem(runtime.state, id)) return;
    save();
    render();
  };

  const openUploadDetail = (entry) => {
    const trackId = Number(entry.trackId) || 0;
    const track = trackId ? state.trackById?.get(trackId) : null;
    const title = track?.title || entry.title || "Canción completada";
    const artist = track?.artist || entry.artist || "Artista desconocido";
    const album = track?.album || entry.album || "";

    openModal({
      title: "Canción completada",
      eyebrow: "Carpeta vigilada",
      body:
        '<div class="notif-detail">' +
        '<span class="notif-detail__art">' + coverHTML(track || entry) + "</span>" +
        '<div class="notif-detail__copy">' +
        "<strong>" + escapeHTML(title) + "</strong>" +
        "<span>" + escapeHTML(artist) + "</span>" +
        (album ? "<small>" + escapeHTML(album) + "</small>" : "") +
        "<p>" + icon("check") + " WaverNote encontró este archivo en tu carpeta y lo agregó a tu biblioteca " +
        escapeHTML(timeAgo(entry.at) || "recién") + ".</p>" +
        (entry.fileName ? "<code>" + escapeHTML(entry.fileName) + "</code>" : "") +
        "</div>" +
        "</div>" +
        '<div class="modal__actions">' +
        (track
          ? '<button class="btn btn--primary" data-action="notif-play" data-id="' + track.id + '">' +
            icon("play") + " Reproducir</button>"
          : "") +
        (track
          ? '<button class="btn btn--ghost" data-action="notif-view" data-id="' + track.id + '">' +
            icon("library") + " Ver en biblioteca</button>"
          : "") +
        '<button class="btn btn--ghost" data-action="close-modal">Cerrar</button>' +
        "</div>"
    });
  };

  // El detalle muestra el relevo completo: quién estaba primero, quién lo
  // superó, en qué sector y por qué. Reproduce la nueva líder sin salir.
  const openTrendDetail = (entry) => {
    const track = Number(entry.trackId)
      ? state.trackById?.get(Number(entry.trackId)) || null
      : null;
    const previous = Number(entry.previousTrackId)
      ? state.trackById?.get(Number(entry.previousTrackId)) || null
      : null;

    const currentArt = coverHTML(
      track || { id: entry.trackId, title: entry.title, coverUrl: entry.coverUrl }
    );
    const previousArt = coverHTML(
      previous || {
        id: entry.previousTrackId,
        title: entry.previousTitle,
        coverUrl: entry.previousCoverUrl
      }
    );

    const comparison = entry.previousCount
      ? "«" +
        (entry.previousTitle || "la anterior") +
        "» lideraba con " +
        plural(entry.previousCount, "reproducción", "reproducciones") +
        "."
      : "";

    openModal({
      title: "Nuevo primer puesto",
      eyebrow: "Tendencias · " + (entry.sectorLabel || "la semana"),
      body:
        '<div class="notif-trend">' +
        '<div class="notif-trend__swap">' +
        '<div class="notif-trend__side">' +
        '<span class="notif-trend__label">Antes</span>' +
        '<span class="notif-trend__art">' +
        previousArt +
        "</span>" +
        "<strong>" +
        escapeHTML(entry.previousTitle || "Sin dato") +
        "</strong>" +
        (entry.previousArtist
          ? "<small>" + escapeHTML(entry.previousArtist) + "</small>"
          : "") +
        "</div>" +
        '<span class="notif-trend__arrow">' +
        icon("arrow-right") +
        "</span>" +
        '<div class="notif-trend__side is-new">' +
        '<span class="notif-trend__label">Ahora</span>' +
        '<span class="notif-trend__art">' +
        currentArt +
        "</span>" +
        "<strong>" +
        escapeHTML(entry.title || "Sin dato") +
        "</strong>" +
        (entry.artist ? "<small>" + escapeHTML(entry.artist) + "</small>" : "") +
        "</div>" +
        "</div>" +
        '<p class="notif-trend__sector">' +
        icon("fire") +
        " " +
        escapeHTML(entry.sectorLabel || "Tendencias") +
        "</p>" +
        '<p class="notif-trend__why">' +
        escapeHTML(entry.reason || "Sumó más reproducciones esta semana.") +
        (comparison ? " " + escapeHTML(comparison) : "") +
        "</p>" +
        "</div>" +
        '<div class="modal__actions">' +
        (track
          ? '<button class="btn btn--primary" data-action="notif-play" data-id="' +
            track.id +
            '">' +
            icon("play") +
            " Reproducir</button>"
          : "") +
        '<button class="btn btn--ghost" data-action="notif-trends">' +
        icon("fire") +
        " Ver tendencias</button>" +
        '<button class="btn btn--ghost" data-action="close-modal">Cerrar</button>' +
        "</div>"
    });
  };

  const openItem = (id) => {
    if (!runtime.state) return;
    const entry = runtime.state.items.find((item) => item.id === id);
    if (!entry) return;

    markRead(id);
    close();

    if (entry.kind === "recap-week") {
      window.WNRecap?.openWeek(entry.weekStart);
      return;
    }
    if (entry.kind === "recap-month") {
      window.WNRecap?.openMonth(entry.year, entry.month);
      return;
    }
    if (entry.kind === "recap-year") {
      window.WNRecap?.openYear(entry.year);
      return;
    }
    if (entry.kind === "trend") {
      openTrendDetail(entry);
      return;
    }
    openUploadDetail(entry);
  };

  const addUploads = (entries) => {
    if (!runtime.started || !runtime.state || !Array.isArray(entries) || !entries.length) return [];
    const at = Date.now();
    const items = entries.map((entry, index) => ({
      id: "upload-" + at + "-" + index + "-" + Math.random().toString(36).slice(2, 7),
      kind: "upload",
      at: Number(entry.at) || at,
      read: false,
      trackId: Number(entry.trackId) || 0,
      title: entry.title,
      artist: entry.artist,
      album: entry.album,
      coverUrl: entry.coverUrl,
      fileName: entry.fileName
    }));
    const additions = Core.addItems(runtime.state, items);
    if (additions.length) {
      save();
      render();
    }
    return additions;
  };

  /* ------------------------------------------------------------
     Toasts de recaps: uno por vez, sin abrir nada
     ------------------------------------------------------------ */

  const clearToasts = () => {
    runtime.toastToken += 1;
    runtime.toastQueue = [];
    runtime.toastActive = false;
    if (runtime.toastTimer) {
      window.clearTimeout(runtime.toastTimer);
      runtime.toastTimer = 0;
    }
    runtime.toastNode?.remove();
    runtime.toastNode = null;
  };

  const pumpToasts = () => {
    if (runtime.toastActive) return;
    const next = runtime.toastQueue.shift();
    if (!next) return;
    runtime.toastActive = true;
    showRecapToast(next);
  };

  const dismissRecapToast = (token) => {
    if (token !== runtime.toastToken) return;
    if (runtime.toastTimer) {
      window.clearTimeout(runtime.toastTimer);
      runtime.toastTimer = 0;
    }
    const node = runtime.toastNode;
    runtime.toastNode = null;
    if (node) {
      node.classList.remove("is-in");
      window.setTimeout(() => node.remove(), 240);
    }
    window.setTimeout(() => {
      if (token !== runtime.toastToken) return;
      runtime.toastActive = false;
      pumpToasts();
    }, 260);
  };

  const showRecapToast = (entry) => {
    const stack = document.getElementById("toasts");
    if (!stack) {
      runtime.toastActive = false;
      pumpToasts();
      return;
    }

    const isYear = entry.kind === "recap-year";
    const isWeek = entry.kind === "recap-week";
    const node = document.createElement("div");
    node.className =
      "toast toast--recap " + (isYear ? "toast--recap-year" : isWeek ? "toast--recap-week" : "toast--recap-month");
    node.innerHTML =
      '<span class="toast__icon">' + icon(isYear ? "crown" : "wave") + "</span>" +
      '<span class="toast__copy">' +
      "<strong>" + escapeHTML(recapToastTitle(entry)) + "</strong>" +
      "<span>" + escapeHTML(recapSubtitle(entry)) + "</span>" +
      "</span>";
    stack.appendChild(node);
    runtime.toastNode = node;
    requestAnimationFrame(() => node.classList.add("is-in"));

    const token = runtime.toastToken;
    runtime.toastTimer = window.setTimeout(
      () => dismissRecapToast(token),
      isYear ? YEAR_TOAST_MS : MONTH_TOAST_MS
    );
  };

  const queueRecapToasts = (entries) => {
    const ordered = entries
      .slice()
      .sort((a, b) => {
        const rank = (kind) => (kind === "recap-week" ? 0 : kind === "recap-month" ? 1 : 2);
        if (a.kind !== b.kind) return rank(a.kind) - rank(b.kind);
        if (a.kind === "recap-week") return (a.weekStart || 0) - (b.weekStart || 0);
        if (a.kind === "recap-month") return a.year - b.year || a.month - b.month;
        return a.year - b.year;
      });
    runtime.toastQueue.push(...ordered);
    pumpToasts();
  };

  /* ------------------------------------------------------------
     Disponibilidad de recaps
     ------------------------------------------------------------ */

  const checkRecaps = ({ toast = true } = {}) => {
    if (!runtime.started || !runtime.state) return [];
    const availability = window.WNRecap?.availability?.();
    if (!availability) return [];

    try {
      const firstRun = runtime.state.bootstrapped !== true;
      const plan = Core.planRecaps({
        state: runtime.state,
        availability,
        now: Date.now(),
        firstRun
      });

      runtime.state.recapKnown = plan.known;
      runtime.state.bootstrapped = true;

      // Un recap que ya se abrió desde el hub deja de ser una novedad.
      const seenIds = new Set();
      (Array.isArray(availability.months) ? availability.months : []).forEach((item) => {
        if (item?.seen) seenIds.add("recap-month-" + item.year + "-" + item.month);
      });
      (Array.isArray(availability.years) ? availability.years : []).forEach((item) => {
        if (item?.seen) seenIds.add("recap-year-" + item.year);
      });
      (Array.isArray(availability.weeks) ? availability.weeks : []).forEach((item) => {
        if (!item?.seen) return;
        if (item.key) seenIds.add("recap-" + item.key);
        else if (item.weekStart) {
          const date = new Date(item.weekStart);
          const pad = (value) => String(value).padStart(2, "0");
          seenIds.add("recap-week-" + date.getFullYear() + "-" + pad(date.getMonth() + 1) + "-" + pad(date.getDate()));
        }
      });
      let readChanged = false;
      if (seenIds.size) {
        runtime.state.items.forEach((item) => {
          if (seenIds.has(item.id) && !item.read) {
            item.read = true;
            readChanged = true;
          }
        });
      }

      const additions = Core.addItems(runtime.state, plan.entries);
      save();

      if (additions.length || readChanged) {
        render();
        if (toast && additions.length) queueRecapToasts(additions);
      }
      return additions;
    } catch (err) {
      // Un aviso no puede frenar el arranque ni la sincronización.
      return [];
    }
  };

  /* ------------------------------------------------------------
     Tendencias: relevos en el primer puesto de cada sector
     ------------------------------------------------------------ */

  // Cada sector (la más escuchada, artista, álbum, género, noche, finde…)
  // guarda quién lo lidera. Si una canción distinta toma el puesto con más
  // reproducciones, se crea el aviso. La primera lectura de la semana solo
  // guarda el retrato: sin líder anterior no se puede hablar de relevo.
  const checkTrends = () => {
    if (!runtime.started || !runtime.state) return [];
    if (typeof trendItems !== "function" || typeof trendWeekKey !== "function") return [];

    try {
      const week = trendWeekKey();
      if (!week) return [];

      const plan = Core.planTrends({
        state: runtime.state,
        week,
        items: trendItems(),
        now: Date.now()
      });

      runtime.state.trends = plan.trends;
      const additions = Core.addItems(runtime.state, plan.entries);
      save();

      if (additions.length) render();
      return additions;
    } catch (err) {
      // Un aviso de tendencias no puede frenar la reproducción.
      return [];
    }
  };

  /* ------------------------------------------------------------
     Entrada y API pública
     ------------------------------------------------------------ */

  const ensureListeners = () => {
    if (runtime.listeners) return;
    runtime.listeners = true;

    document.addEventListener("click", (event) => {
      if (!runtime.open) return;
      const root = document.getElementById("notifRoot");
      if (root?.contains(event.target)) return;
      close();
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && runtime.open) close();
    });

    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible" && runtime.started) {
        checkRecaps({ toast: true });
        checkTrends();
      }
    });
  };

  const start = (user) => {
    const userId = Number(user?.id) || 0;
    if (!userId) {
      stop();
      return;
    }

    if (runtime.started && runtime.userId === userId) {
      render();
      return;
    }

    runtime.userId = userId;
    runtime.state = loadState(userId);
    runtime.started = true;
    runtime.open = false;

    const legacy = migrateLegacy(userId);
    if (legacy.length) Core.addItems(runtime.state, legacy);

    save();
    render();
    ensureListeners();
    checkTrends();

    if (runtime.checkTimer) window.clearInterval(runtime.checkTimer);
    runtime.checkTimer = window.setInterval(() => {
      checkRecaps({ toast: true });
      checkTrends();
    }, CHECK_INTERVAL_MS);
  };

  const stop = () => {
    runtime.started = false;
    runtime.userId = 0;
    runtime.state = null;
    runtime.open = false;
    if (runtime.checkTimer) {
      window.clearInterval(runtime.checkTimer);
      runtime.checkTimer = 0;
    }
    clearToasts();
    render();
  };

  window.WaverNoteNotifications = {
    start,
    stop,
    render,
    toggle,
    open,
    close,
    checkRecaps,
    checkTrends,
    markAllRead,
    markRead,
    remove,
    openItem,
    addUploads
  };
})();
