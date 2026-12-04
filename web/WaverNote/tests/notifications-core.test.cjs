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
