/* ============================================================
   WaverNote · notificaciones (núcleo)
   Estado y planificación sin DOM: qué avisos nuevos corresponden
   cuando un recap mensual o anual queda disponible.
   ============================================================ */

(function (root) {
  "use strict";

  const MAX_ITEMS = 80;
  const MAX_NEW_MONTHS = 2;
  // En el primer arranque solo se anuncian recaps recientes: los que ya
  // llevaban meses disponibles no son una novedad y llenarían el centro.
  // El anual es el aviso grande, así que se mantiene vigente más tiempo.
  const DAY_MS = 24 * 60 * 60 * 1000;
  const FIRST_RUN_MONTH_WINDOW_MS = 45 * DAY_MS;
  const FIRST_RUN_WEEK_WINDOW_MS = 21 * DAY_MS;
  const MAX_NEW_WEEKS = 2;
  const FIRST_RUN_YEAR_WINDOW_MS = 120 * DAY_MS;

  const TREND_NOTICE_COOLDOWN_MS = 20 * 60 * 1000;

  const emptyState = () => ({
    v: 1,
    items: [],
    recapKnown: [],
    trends: null,
    bootstrapped: false
  });

  const normalizeItem = (raw) => {
    if (!raw || typeof raw !== "object") return null;
    const id = String(raw.id || "").trim();
    if (!id) return null;

    const kind =
      raw.kind === "recap-month" || raw.kind === "recap-year" || raw.kind === "recap-week" || raw.kind === "trend"
        ? raw.kind
        : "upload";
    const base = {
      id,
      kind,
      at: Number(raw.at) || Date.now(),
      read: Boolean(raw.read)
    };

    // Un aviso de tendencias compara dos canciones dentro de un sector.
    // Sin el sector o sin las dos canciones el aviso no se puede explicar.
    if (kind === "trend") {
      const sector = String(raw.sector || "").trim().slice(0, 40);
      const trackId = Number(raw.trackId) || 0;
      const previousTrackId = Number(raw.previousTrackId) || 0;
      if (!sector || !trackId || !previousTrackId) return null;

      return {
        ...base,
        sector,
        sectorLabel: String(raw.sectorLabel || "Tendencias").slice(0, 80),
        trackId,
        previousTrackId,
        title: String(raw.title || "").slice(0, 180),
        artist: String(raw.artist || "").slice(0, 180),
        coverUrl: String(raw.coverUrl || ""),
        previousTitle: String(raw.previousTitle || "").slice(0, 180),
        previousArtist: String(raw.previousArtist || "").slice(0, 180),
        previousCoverUrl: String(raw.previousCoverUrl || ""),
        count: Math.max(0, Number(raw.count) || 0),
        previousCount: Math.max(0, Number(raw.previousCount) || 0),
        reason: String(raw.reason || "").slice(0, 240)
      };
    }

    if (kind === "recap-month") {
      const year = Number(raw.year);
      const month = Number(raw.month);
      if (!Number.isInteger(year) || !Number.isInteger(month) || month < 0 || month > 11) return null;
      return {
        ...base,
        year,
        month,
        title: String(raw.title || "").slice(0, 120),
        plays: Math.max(0, Number(raw.plays) || 0),
        listenedMs: Math.max(0, Number(raw.listenedMs) || 0),
        topArtist: String(raw.topArtist || "").slice(0, 120)
      };
    }

    if (kind === "recap-week") {
      const weekStart = Number(raw.weekStart ?? raw.start);
      if (!Number.isInteger(weekStart) || weekStart <= 0) return null;
      return {
        ...base,
        year: Number.isInteger(Number(raw.year)) ? Number(raw.year) : new Date(weekStart).getFullYear(),
        weekStart,
        start: weekStart,
        end: Number(raw.end) || 0,
        title: String(raw.title || "").slice(0, 160),
        plays: Math.max(0, Number(raw.plays) || 0),
        listenedMs: Math.max(0, Number(raw.listenedMs) || 0),
        topArtist: String(raw.topArtist || "").slice(0, 120)
      };
    }

    if (kind === "recap-year") {
      const year = Number(raw.year);
      if (!Number.isInteger(year)) return null;
      return {
        ...base,
        year,
        title: String(raw.title || "").slice(0, 120),
        plays: Math.max(0, Number(raw.plays) || 0),
        listenedMs: Math.max(0, Number(raw.listenedMs) || 0),
        topArtist: String(raw.topArtist || "").slice(0, 120)
      };
    }

    return {
      ...base,
      trackId: Number(raw.trackId) || 0,
      title: String(raw.title || "Canción completada").slice(0, 180),
      artist: String(raw.artist || "").slice(0, 180),
      album: String(raw.album || "").slice(0, 180),
      coverUrl: String(raw.coverUrl || ""),
      fileName: String(raw.fileName || "").slice(0, 220)
    };
  };

  // Retrato del primer puesto de cada sector la última vez que se miró.
  // Sirve para saber a quién reemplazó la canción que hoy lidera.
  const normalizeTrendState = (raw) => {
    if (!raw || typeof raw !== "object") return null;
    const week = String(raw.week || "").trim();
    if (!week) return null;

    const sectors = {};
    const source = raw.sectors && typeof raw.sectors === "object" ? raw.sectors : {};
    Object.entries(source).forEach(([key, value]) => {
      const sector = String(key || "").trim();
      const trackId = Number(value?.trackId) || 0;
      if (!sector || !trackId) return;
      sectors[sector] = {
        trackId,
        title: String(value?.title || "").slice(0, 180),
        artist: String(value?.artist || "").slice(0, 180),
        coverUrl: String(value?.coverUrl || ""),
        count: Math.max(0, Number(value?.count) || 0),
        reason: String(value?.reason || "").slice(0, 240),
        at: Number(value?.at) || 0,
        notifiedAt: Number(value?.notifiedAt) || 0
      };
    });

    return Object.keys(sectors).length ? { week, sectors } : null;
  };

  const normalizeState = (raw) => {
    const base = emptyState();
    if (!raw || typeof raw !== "object") return base;

    const seen = new Set();
    const items = [];
    (Array.isArray(raw.items) ? raw.items : []).forEach((entry) => {
      const item = normalizeItem(entry);
      if (!item || seen.has(item.id)) return;
      seen.add(item.id);
      items.push(item);
    });

    const recapKnown = Array.from(
      new Set(
        (Array.isArray(raw.recapKnown) ? raw.recapKnown : [])
          .map((key) => String(key || "").trim())
          .filter(Boolean)
      )
    ).slice(-400);

    return {
      v: 1,
      items: items.slice(0, MAX_ITEMS),
      recapKnown,
      trends: normalizeTrendState(raw.trends),
      bootstrapped: raw.bootstrapped === true
    };
  };

  const addItems = (state, entries) => {
    if (!state || !Array.isArray(entries) || !entries.length) return [];
    const existing = new Set(state.items.map((item) => item.id));
    const additions = [];

    entries.forEach((raw) => {
      const item = normalizeItem(raw);
      if (!item || existing.has(item.id)) return;
      existing.add(item.id);
      additions.push(item);
    });

    if (additions.length) {
      state.items = [...additions, ...state.items].slice(0, MAX_ITEMS);
    }
    return additions;
  };

  const markAllRead = (state) => {
    if (!state) return false;
    let changed = false;
    state.items.forEach((item) => {
      if (!item.read) {
        item.read = true;
        changed = true;
      }
    });
    return changed;
  };

  const markRead = (state, id) => {
    if (!state) return false;
    const item = state.items.find((entry) => entry.id === id);
    if (!item || item.read) return false;
    item.read = true;
    return true;
  };

  const removeItem = (state, id) => {
    if (!state) return false;
    const next = state.items.filter((item) => item.id !== id);
    if (next.length === state.items.length) return false;
    state.items = next;
    return true;
  };

  const monthSort = (a, b) => a.year - b.year || a.month - b.month;
  const monthKey = (item) => item.year + "-" + item.month;
  const weekKey = (item) => "week-" + item.weekStart;
  const yearKey = (item) => String(item.year);

  // Cuándo quedó disponible un recap: el mensual al terminar el mes
  // (diciembre se adelanta al 31) y el anual el 31 de diciembre.
  const availableSince = (item) => {
    const weekStart = Number(item.weekStart ?? item.start);
    if (item.kind === "recap-week" || (item.month === undefined && weekStart > 0)) {
      const sunday = new Date(weekStart);
      sunday.setDate(sunday.getDate() + 6);
      return sunday.getTime();
    }
    if (item.month === undefined) return new Date(item.year, 11, 31).getTime();
    if (item.month === 11) return new Date(item.year, 11, 31).getTime();
    return new Date(item.year, item.month + 1, 1).getTime();
  };

  const isRecent = (item, now, windowMs) => {
    const since = availableSince(item);
    return now >= since && now - since <= windowMs;
  };

  const recapMonthItem = (source, at) => ({
    id: "recap-month-" + source.year + "-" + source.month,
    kind: "recap-month",
    at,
    read: false,
    year: source.year,
    month: source.month,
    title: "Recap de " + (source.label || "este mes").toLowerCase(),
    plays: Math.max(0, Number(source.plays) || 0),
    listenedMs: Math.max(0, Number(source.listenedMs) || 0),
    topArtist: String(source.topArtist || "").slice(0, 120)
  });

  const weekDayKey = (time) => {
    const date = new Date(time);
    const pad = (value) => String(value).padStart(2, "0");
    return date.getFullYear() + "-" + pad(date.getMonth() + 1) + "-" + pad(date.getDate());
  };

  const recapWeekItem = (source, at) => ({
    id: "recap-week-" + weekDayKey(source.weekStart),
    kind: "recap-week",
    at,
    read: false,
    year: new Date(source.weekStart).getFullYear(),
    weekStart: source.weekStart,
    start: source.weekStart,
    end: Number(source.end) || 0,
    title: "Recap semanal del " + (source.label || weekDayKey(source.weekStart)),
    plays: Math.max(0, Number(source.plays) || 0),
    listenedMs: Math.max(0, Number(source.listenedMs) || 0),
    topArtist: String(source.topArtist || "").slice(0, 120)
  });

  const recapYearItem = (source, at) => ({
    id: "recap-year-" + source.year,
    kind: "recap-year",
    at,
    read: false,
    year: source.year,
    title: "Tu Recap " + source.year,
    plays: Math.max(0, Number(source.plays) || 0),
    listenedMs: Math.max(0, Number(source.listenedMs) || 0),
    topArtist: String(source.topArtist || "").slice(0, 120)
  });

  // Devuelve los avisos que hay que crear y la lista de recaps ya conocidos.
  // En el primer arranque solo se anuncian el último mes y el último año sin
  // ver, para no llenar el centro de avisos históricos.
  const planRecaps = (options = {}) => {
    const state = options.state || emptyState();
    const availability = options.availability || {};
    const now = Number(options.now) || Date.now();
    const firstRun = options.firstRun === true || state.bootstrapped !== true;

    const months = (Array.isArray(availability.months) ? availability.months : [])
      .filter((item) => item && Number.isInteger(Number(item.year)) && Number.isInteger(Number(item.month)))
      .map((item) => ({ ...item, year: Number(item.year), month: Number(item.month) }))
      .filter((item) => item.month >= 0 && item.month <= 11)
      .sort(monthSort);
    const weeks = (Array.isArray(availability.weeks) ? availability.weeks : [])
      .filter((item) => item && Number.isInteger(Number(item.weekStart ?? item.start)))
      .map((item) => ({
        ...item,
        weekStart: Number(item.weekStart ?? item.start),
        start: Number(item.start ?? item.weekStart)
      }))
      .sort((a, b) => a.weekStart - b.weekStart);
    const years = (Array.isArray(availability.years) ? availability.years : [])
      .filter((item) => item && Number.isInteger(Number(item.year)))
      .map((item) => ({ ...item, year: Number(item.year) }))
      .sort((a, b) => a.year - b.year);

    const known = new Set(Array.isArray(state.recapKnown) ? state.recapKnown : []);
    const availableKeys = [...months.map(monthKey), ...weeks.map(weekKey), ...years.map(yearKey)];

    let selectedMonths = [];
    let selectedWeeks = [];
    let selectedYears = [];

    if (firstRun) {
      const latestMonth = months
        .slice()
        .reverse()
        .find((item) => !item.seen && isRecent(item, now, FIRST_RUN_MONTH_WINDOW_MS));
      if (latestMonth) selectedMonths = [latestMonth];
      const latestYear = years
        .slice()
        .reverse()
        .find((item) => !item.seen && isRecent(item, now, FIRST_RUN_YEAR_WINDOW_MS));
      if (latestYear) selectedYears = [latestYear];
      const latestWeek = weeks
        .slice()
        .reverse()
        .find((item) => !item.seen && isRecent(item, now, FIRST_RUN_WEEK_WINDOW_MS));
      if (latestWeek) selectedWeeks = [latestWeek];
    } else {
      selectedMonths = months
        .filter((item) => !known.has(monthKey(item)) && !item.seen)
        .slice(-MAX_NEW_MONTHS);
      selectedYears = years.filter((item) => !known.has(yearKey(item)) && !item.seen).slice(-1);
      selectedWeeks = weeks.filter((item) => !known.has(weekKey(item)) && !item.seen).slice(-MAX_NEW_WEEKS);
    }

    // El anual va primero en la lista para que quede arriba y destacado.
    const entries = [
      ...selectedYears.map((item) => recapYearItem(item, now)),
      ...selectedMonths
        .slice()
        .sort(monthSort)
        .reverse()
        .map((item) => recapMonthItem(item, now)),
      ...selectedWeeks
        .slice()
        .reverse()
        .map((item) => recapWeekItem(item, now))
    ];

    return {
      entries,
      known: Array.from(new Set([...known, ...availableKeys])).slice(-400),
      firstRun
    };
  };

  // Compara el primer puesto de cada sector con el retrato anterior. Cuando
  // una canción distinta toma el liderazgo con más reproducciones, arma el
  // aviso con las dos canciones, el sector y el motivo. La primera lectura de
  // la semana solo guarda la foto: todavía no hay nada que reemplazar.
  const planTrends = (options = {}) => {
    const week = String(options.week || "").trim();
    const now = Number(options.now) || Date.now();
    const items = Array.isArray(options.items) ? options.items : [];
    const previous = options.state?.trends;
    const sameWeek = Boolean(previous && previous.week && previous.week === week);
    const sectors = {};
    const entries = [];

    items.forEach((item) => {
      const track = item?.track;
      const trackId = Number(track?.id) || 0;
      const sector = String(item?.id || "").trim();
      if (!week || !sector || !track || !trackId) return;

      const before = sameWeek ? previous.sectors?.[sector] : null;
      const current = {
        trackId,
        title: String(track.title || "").slice(0, 180),
        artist: String(track.artist || "").slice(0, 180),
        coverUrl: String(track.coverUrl || ""),
        count: Math.max(1, Number(item.count) || 1),
        reason: String(item.reason || "").slice(0, 240),
        at: Number(item.at) || now,
        notifiedAt: Number(before?.notifiedAt) || 0
      };
      sectors[sector] = current;

      if (!before || before.trackId === trackId) return;
      // Solo es un adelantamiento real si la nueva líder suma más
      // reproducciones que las que tenía la anterior al momento del relevo.
      if (current.count <= before.count) return;
      const cooldown =
        current.notifiedAt > 0 && now - current.notifiedAt < TREND_NOTICE_COOLDOWN_MS;
      if (cooldown) return;

      current.notifiedAt = now;
      entries.push({
        id:
          "trend-" +
          week +
          "-" +
          sector +
          "-" +
          before.trackId +
          "-" +
          trackId +
          "-" +
          now,
        kind: "trend",
        at: now,
        read: false,
        sector,
        sectorLabel: String(item.label || "Tendencias").slice(0, 80),
        trackId,
        title: current.title,
        artist: current.artist,
        coverUrl: current.coverUrl,
        previousTrackId: before.trackId,
        previousTitle: before.title,
        previousArtist: before.artist,
        previousCoverUrl: before.coverUrl,
        count: current.count,
        previousCount: before.count,
        reason: current.reason
      });
    });

    return {
      entries,
      trends: week && Object.keys(sectors).length ? { week, sectors } : null
    };
  };

  root.WaverNoteNotificationsCore = {
    MAX_ITEMS,
    emptyState,
    normalizeState,
    normalizeItem,
    addItems,
    markAllRead,
    markRead,
    removeItem,
    planRecaps,
    planTrends
  };
})(typeof window !== "undefined" ? window : globalThis);
