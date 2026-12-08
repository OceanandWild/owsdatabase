const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "..", "notifications-core.js"), "utf8");
const sandbox = { console };
vm.createContext(sandbox);
vm.runInContext(source, sandbox);
const core = sandbox.WaverNoteNotificationsCore;

const month = (year, index, extra = {}) => ({
  key: year + "-" + index,
  year,
  month: index,
  label: ["Enero", "Febrero", "Marzo", "Abril", "Mayo", "Junio", "Julio", "Agosto", "Septiembre", "Octubre", "Noviembre", "Diciembre"][index],
  plays: 10,
  listenedMs: 3_600_000,
  topArtist: "Artista " + index,
  seen: false,
  ...extra
});

const year = (value, extra = {}) => ({
  key: String(value),
  year: value,
  plays: 100,
  listenedMs: 10 * 3_600_000,
  topArtist: "Artista del año",
  seen: false,
  ...extra
});

test("normaliza el estado y descarta avisos inválidos", () => {
  const state = core.normalizeState({
    items: [
      { id: "a", kind: "upload", title: "Canción", at: 5 },
      { id: "a", kind: "upload", title: "Duplicada" },
      { id: "", kind: "upload" },
      { id: "m", kind: "recap-month", year: 2026, month: 10, title: "Recap de noviembre" },
      { id: "x", kind: "recap-month", year: 2026, month: 22 }
    ],
    recapKnown: ["2026-10", "2026-10", ""],
    bootstrapped: true
  });

  assert.equal(state.items.length, 2);
  assert.deepEqual(Array.from(state.recapKnown), ["2026-10"]);
  assert.equal(state.bootstrapped, true);
  assert.equal(state.items[0].kind, "upload");
  assert.equal(state.items[1].kind, "recap-month");
});

test("agrega avisos sin duplicar y los deja arriba", () => {
  const state = core.emptyState();
  const first = core.addItems(state, [
    { id: "recap-year-2026", kind: "recap-year", year: 2026, title: "Tu Recap 2026" }
  ]);
  assert.equal(first.length, 1);
  assert.equal(state.items[0].id, "recap-year-2026");

  const second = core.addItems(state, [
    { id: "recap-year-2026", kind: "recap-year", year: 2026, title: "Repetido" },
    { id: "upload-1", kind: "upload", title: "Canción" }
  ]);
  assert.equal(second.length, 1);
  assert.equal(state.items[0].id, "upload-1");
  assert.equal(state.items.length, 2);
});

test("primer arranque: anuncia el último mes y el último año recientes", () => {
  const state = core.emptyState();
  const plan = core.planRecaps({
    state,
    availability: {
      months: [month(2026, 8), month(2026, 9), month(2026, 11)],
      years: [year(2025, { seen: true }), year(2026)]
    },
    now: new Date(2027, 0, 5).getTime(),
    firstRun: true
  });

  assert.deepEqual(Array.from(plan.entries, (entry) => entry.id), [
    "recap-year-2026",
    "recap-month-2026-11"
  ]);
  assert.deepEqual(Array.from(plan.known).sort(), ["2025", "2026", "2026-8", "2026-9", "2026-11"].sort());
  assert.equal(plan.entries[0].kind, "recap-year");
  assert.equal(plan.entries[1].kind, "recap-month");
});

test("primer arranque: no anuncia recaps viejos que ya llevaban meses disponibles", () => {
  const state = core.emptyState();
  const plan = core.planRecaps({
    state,
    availability: {
      months: [month(2026, 10)],
      years: [year(2025)]
    },
    now: new Date(2027, 6, 15).getTime(),
    firstRun: true
  });

  assert.equal(plan.entries.length, 0);
  assert.ok(plan.known.includes("2026-10"));
  assert.ok(plan.known.includes("2025"));
});

test("primer arranque: el anual dura más que el mensual como novedad", () => {
  const state = core.emptyState();
  const plan = core.planRecaps({
    state,
    availability: {
      months: [month(2027, 0)],
      years: [year(2026)]
    },
    now: new Date(2027, 3, 10).getTime(),
    firstRun: true
  });

  assert.deepEqual(Array.from(plan.entries, (entry) => entry.id), ["recap-year-2026"]);
});

test("primer arranque: el anual del año pasado sigue siendo novedad en enero", () => {
  const state = core.emptyState();
  const plan = core.planRecaps({
    state,
    availability: {
      months: [month(2026, 11)],
      years: [year(2025), year(2026)]
    },
    now: new Date(2027, 0, 20).getTime(),
    firstRun: true
  });

  assert.deepEqual(Array.from(plan.entries, (entry) => entry.id), [
    "recap-year-2026",
    "recap-month-2026-11"
  ]);
});

test("arranques siguientes: solo lo que todavía no se conocía", () => {
  const state = core.emptyState();
  state.bootstrapped = true;
  state.recapKnown = ["2026-8", "2026-9", "2025"];

  const plan = core.planRecaps({
    state,
    availability: {
      months: [month(2026, 8), month(2026, 9), month(2026, 10)],
      years: [year(2025), year(2026)]
    },
    now: 1000
  });

  assert.deepEqual(Array.from(plan.entries, (entry) => entry.id), [
    "recap-year-2026",
    "recap-month-2026-10"
  ]);
  assert.ok(plan.known.includes("2026-10"));
  assert.ok(plan.known.includes("2026"));
});

test("no anuncia recaps que ya se abrieron en el hub", () => {
  const state = core.emptyState();
  state.bootstrapped = true;
  state.recapKnown = ["2026-9"];

  const plan = core.planRecaps({
    state,
    availability: {
      months: [month(2026, 9), month(2026, 10, { seen: true })],
      years: []
    },
    now: 1000
  });

  assert.equal(plan.entries.length, 0);
  assert.ok(plan.known.includes("2026-10"));
});

test("limita los meses nuevos para no llenar la pantalla", () => {
  const state = core.emptyState();
  state.bootstrapped = true;
  state.recapKnown = [];

  const plan = core.planRecaps({
    state,
    availability: {
      months: [month(2026, 6), month(2026, 7), month(2026, 8), month(2026, 9)],
      years: []
    },
    now: 1000
  });

  assert.deepEqual(Array.from(plan.entries, (entry) => entry.id), [
    "recap-month-2026-9",
    "recap-month-2026-8"
  ]);
  assert.ok(plan.known.includes("2026-6"));
  assert.ok(plan.known.includes("2026-7"));
});

const trendItem = (id, label, trackId, title, count, reason = "5 reproducciones esta semana.") => ({
  id,
  label,
  reason,
  track: { id: trackId, title, artist: "Artista " + trackId, coverUrl: "" },
  count,
  at: 0
});

test("tendencias: la primera lectura guarda el retrato y no avisa", () => {
  const state = core.emptyState();
  const plan = core.planTrends({
    state,
    week: "2026-12-01",
    now: 1000,
    items: [trendItem("top", "La más escuchada", 1, "Canción A", 5)]
  });

  assert.equal(plan.entries.length, 0);
  assert.equal(plan.trends.week, "2026-12-01");
  assert.equal(plan.trends.sectors.top.trackId, 1);
  assert.equal(plan.trends.sectors.top.count, 5);
});

test("tendencias: avisa cuando una canción supera a la anterior en su sector", () => {
  const state = core.emptyState();
  state.trends = {
    week: "2026-12-01",
    sectors: {
      top: { trackId: 1, title: "Canción A", artist: "Artista 1", count: 5, notifiedAt: 0 }
    }
  };

  const plan = core.planTrends({
    state,
    week: "2026-12-01",
    now: 10 * 60 * 1000,
    items: [trendItem("top", "La más escuchada", 2, "Canción B", 6)]
  });

  assert.equal(plan.entries.length, 1);
  const entry = plan.entries[0];
  assert.equal(entry.kind, "trend");
  assert.equal(entry.sector, "top");
  assert.equal(entry.sectorLabel, "La más escuchada");
  assert.equal(entry.previousTrackId, 1);
  assert.equal(entry.previousTitle, "Canción A");
  assert.equal(entry.trackId, 2);
  assert.equal(entry.title, "Canción B");
  assert.equal(entry.count, 6);
  assert.equal(entry.previousCount, 5);
  assert.equal(entry.reason, "5 reproducciones esta semana.");
  assert.equal(plan.trends.sectors.top.notifiedAt, 10 * 60 * 1000);
});

test("tendencias: no avisa si la líder sigue igual o no alcanzó las reproducciones", () => {
  const state = core.emptyState();
  state.trends = {
    week: "2026-12-01",
    sectors: {
      top: { trackId: 1, title: "Canción A", count: 7, notifiedAt: 0 }
    }
  };

  const same = core.planTrends({
    state,
    week: "2026-12-01",
    now: 1000,
    items: [trendItem("top", "La más escuchada", 1, "Canción A", 8)]
  });
  assert.equal(same.entries.length, 0);

  const tie = core.planTrends({
    state,
    week: "2026-12-01",
    now: 1000,
    items: [trendItem("top", "La más escuchada", 2, "Canción B", 7)]
  });
  assert.equal(tie.entries.length, 0);
});

test("tendencias: una semana nueva arranca con retrato limpio", () => {
  const state = core.emptyState();
  state.trends = {
    week: "2026-11-24",
    sectors: { top: { trackId: 1, title: "Canción A", count: 3, notifiedAt: 0 } }
  };

  const plan = core.planTrends({
    state,
    week: "2026-12-01",
    now: 1000,
    items: [trendItem("top", "La más escuchada", 2, "Canción B", 9)]
  });

  assert.equal(plan.entries.length, 0);
  assert.equal(plan.trends.week, "2026-12-01");
  assert.equal(plan.trends.sectors.top.trackId, 2);
});

test("tendencias: el aviso se normaliza y se descarta si le faltan datos", () => {
  const item = core.normalizeItem({
    id: "trend-1",
    kind: "trend",
    sector: "top",
    sectorLabel: "La más escuchada",
    trackId: 2,
    title: "Canción B",
    previousTrackId: 1,
    previousTitle: "Canción A",
    count: 6,
    previousCount: 5,
    reason: "6 reproducciones esta semana."
  });
  assert.equal(item.kind, "trend");
  assert.equal(item.previousTitle, "Canción A");
  assert.equal(item.count, 6);

  assert.equal(
    core.normalizeItem({ id: "trend-2", kind: "trend", sector: "top", trackId: 2 }),
    null
  );
});

test("marca, elimina y conserva el estado", () => {
  const state = core.emptyState();
  core.addItems(state, [
    { id: "a", kind: "upload", title: "A" },
    { id: "b", kind: "upload", title: "B" }
  ]);

  assert.equal(core.markRead(state, "a"), true);
  assert.equal(core.markRead(state, "a"), false);
  assert.equal(core.markAllRead(state), true);
  assert.equal(core.markAllRead(state), false);
  assert.equal(core.removeItem(state, "a"), true);
  assert.equal(core.removeItem(state, "a"), false);
  assert.deepEqual(Array.from(state.items, (item) => item.id), ["b"]);
});

const week = (start, extra = {}) => ({
  key: "week-" + start,
  weekStart: start,
  start,
  end: start + 7 * 86400000,
  label: "11 de enero al 17 de enero",
  plays: 12,
  listenedMs: 2 * 3600000,
  topArtist: "Artista de la semana",
  seen: false,
  ...extra
});

test("recap semanal: normaliza, avisa al abrir el domingo y no repite", () => {
  const jan4 = new Date(2027, 0, 4).getTime();
  const jan11 = new Date(2027, 0, 11).getTime();
  const state = core.normalizeState({
    items: [
      { id: "recap-week-2027-01-11", kind: "recap-week", weekStart: jan11, title: "Recap semanal" },
      { id: "bad", kind: "recap-week", title: "Sin fecha" }
    ],
    bootstrapped: true
  });
  assert.equal(state.items.length, 1);
  assert.equal(state.items[0].kind, "recap-week");
  assert.equal(state.items[0].weekStart, jan11);

  const plan = core.planRecaps({
    state: { ...state, recapKnown: [], items: state.items },
    availability: { months: [], years: [], weeks: [week(jan4), week(jan11)] },
    now: new Date(2027, 0, 17, 12).getTime(),
    firstRun: false
  });
  assert.deepEqual(Array.from(plan.entries, (entry) => entry.id), [
    "recap-week-2027-01-11",
    "recap-week-2027-01-04"
  ]);
  assert.ok(plan.known.includes("week-" + jan4));
  assert.ok(plan.known.includes("week-" + jan11));
  assert.equal(plan.entries[0].title.includes("11 de enero"), true);

  const again = core.planRecaps({
    state: { bootstrapped: true, recapKnown: plan.known },
    availability: { months: [], years: [], weeks: [week(jan4), week(jan11)] },
    now: new Date(2027, 0, 17, 12).getTime(),
    firstRun: false
  });
  assert.equal(again.entries.length, 0);
});

test("recap semanal: el primer arranque solo anuncia la semana reciente", () => {
  const jan11 = new Date(2027, 0, 11).getTime();
  const fresh = core.planRecaps({
    state: core.emptyState(),
    availability: { months: [], years: [], weeks: [week(jan11)] },
    now: new Date(2027, 0, 20).getTime(),
    firstRun: true
  });
  assert.deepEqual(Array.from(fresh.entries, (entry) => entry.id), ["recap-week-2027-01-11"]);

  const stale = core.planRecaps({
    state: core.emptyState(),
    availability: { months: [], years: [], weeks: [week(jan11)] },
    now: new Date(2027, 2, 10).getTime(),
    firstRun: true
  });
  assert.equal(stale.entries.length, 0);
});
