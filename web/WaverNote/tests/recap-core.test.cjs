const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const sandbox = vm.createContext({ console });
vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "recap-core.js"), "utf8"), sandbox, {
  filename: "recap-core.js"
});

const api = vm.runInContext(`({
  RECAP_START_YEAR,
  RECAP_YEAR_CHAPTERS,
  RECAP_MONTH_CHAPTERS,
  RECAP_WEEK_CHAPTERS,
  RECAP_FLAGS,
  recapEmptyLog,
  recapAppendEvent,
  recapImportPlays,
  recapNormalizeLog,
  recapTrimLog,
  recapStartTime,
  recapLogStart,
  recapStartYear,
  recapTracked,
  recapYearReady,
  recapMonthReady,
  recapAnalyze,
  recapBuildYearDeck,
  recapBuildMonthDeck,
  recapDeckFor,
  recapYearOverview,
  recapMonthRange,
  recapYearRange,
  recapWeekStart,
  recapWeekRange,
  recapWeekReady,
  recapWeekKey,
  recapBuildWeekDeck,
  recapWeekHistory,
  recapWeekOverview,
  recapDayKey,
  recapArtistsOf,
  recapTrimLog
})`, sandbox);

const TRACKS = [
  { id: 1, title: "Luces de enero", artist: "Nina Sombra", album: "Invierno", genre: "Indie", duration: 200000, bpm: 92 },
  { id: 2, title: "Cinta azul", artist: "Nina Sombra", album: "Invierno", genre: "Indie", duration: 200000, bpm: 110 },
  { id: 3, title: "Motor", artist: "Los Vetos", album: "Ruido", genre: "Rock", duration: 200000, bpm: 148 },
  { id: 4, title: "Marea", artist: "Cala", album: "Azul", genre: "Pop", duration: 200000, bpm: 120 },
  { id: 5, title: "Fiebre", artist: "Cala & Los Vetos", album: "Azul", genre: "Pop / Rock", duration: 200000, bpm: 132 },
  { id: 6, title: "Noche", artist: "Nina Sombra", album: "Invierno", genre: "Indie", duration: 200000, bpm: 80 },
  { id: 7, title: "Verano", artist: "Rayo", album: "Sol", genre: "Electrónica", duration: 200000, bpm: 128 },
  { id: 8, title: "Otra", artist: "Rayo", album: "Sol", genre: "Electrónica", duration: 200000, bpm: 126 }
];

const NOW = new Date(2027, 11, 31, 12, 0, 0).getTime();

// Doce campeones distintos, con julio claramente arriba. Cada mes suma un
// segundo lugar y un salto corto para que las métricas tengan contraste.
const PLAN = [
  { id: 1, plays: 6 },
  { id: 3, plays: 5 },
  { id: 4, plays: 5 },
  { id: 7, plays: 5 },
  { id: 5, plays: 5 },
  { id: 2, plays: 5 },
  { id: 8, plays: 14 },
  { id: 6, plays: 5 },
  { id: 1, plays: 3 },
  { id: 7, plays: 2 },
  { id: 3, plays: 2 },
  { id: 4, plays: 2 }
];

const byId = new Map(TRACKS.map((track) => [track.id, track]));
const runnerId = (id) => (id === 8 ? 1 : id + 1);

const baseEvent = (month, day, hour, track, options = {}) => ({
  track,
  at: new Date(2027, month, day, hour, 0, 0).getTime(),
  listenedMs: options.listenedMs ?? 180000,
  durationMs: 200000,
  ctx: options.ctx || "lib",
  flags: options.flags ?? api.RECAP_FLAGS.completed,
  playlistName: options.playlistName || ""
});

const seedYear = () => {
  const log = api.recapEmptyLog();
  assert.equal(api.recapAppendEvent(log, {
    track: TRACKS[0],
    at: new Date(2026, 11, 30, 23, 0, 0).getTime(),
    listenedMs: 120000,
    durationMs: 200000
  }), false, "el registro arranca el 1 de enero de 2027");
  assert.equal(log.events.length, 0);

  PLAN.forEach((entry, month) => {
    const champion = byId.get(entry.id);
    for (let index = 0; index < entry.plays; index += 1) {
      const flags = api.RECAP_FLAGS.completed |
        (index === 0 ? api.RECAP_FLAGS.shuffle : 0) |
        (month === 4 && index === 0 ? api.RECAP_FLAGS.liked : 0);
      assert.equal(api.recapAppendEvent(log, baseEvent(month, 10 + index, 19, champion, {
        ctx: month % 3 === 0 ? "pl:42" : "lib",
        flags,
        playlistName: "Favoritas de siempre"
      })), true);
    }
    api.recapAppendEvent(log, baseEvent(month, 27, 9, byId.get(runnerId(entry.id))));
    api.recapAppendEvent(log, baseEvent(month, 28, 23, byId.get(5), {
      listenedMs: 6000,
      flags: api.RECAP_FLAGS.skipped
    }));
  });

  return log;
};

const log = seedYear();
const yearRange = api.recapYearRange(2027);
const stats = api.recapAnalyze(log, { start: yearRange.start, end: yearRange.end, now: NOW });

test("registro: solo se guardan escuchas desde 2027 y el log queda compacto", () => {
  assert.equal(log.events.length, 83);
  assert.equal(log.events[0].length, 6);
  assert.equal(log.tracks["8"].t, "Otra");
  assert.equal(log.playlists["42"], "Favoritas de siempre");
  assert.equal(log.events.some((event) => event[0] < api.recapStartTime()), false);
});

test("análisis anual: totales, ranking, racha y meses", () => {
  assert.equal(stats.kind, "year");
  assert.equal(stats.year, 2027);
  assert.equal(stats.plays, 83);
  assert.equal(stats.chartPlays, 71);
  assert.equal(stats.listenedMs, 71 * 180000);
  assert.equal(stats.completed, 71);
  assert.equal(stats.skipped, 12);
  assert.equal(stats.skipRate, 14);
  assert.ok(Math.abs(stats.avgCompletion - 0.9) < 1e-9);
  assert.equal(stats.topTracks[0].id, 8);
  assert.equal(stats.topTracks[0].plays, 16);
  assert.equal(stats.topTracks[1].id, 1);
  assert.equal(stats.topArtists[0].name, "Rayo");
  assert.equal(stats.months.length, 12);
  assert.equal(stats.months.every((month) => month.plays > 0), true);
  assert.equal(stats.months[6].topTrack.id, 8);
  assert.equal(stats.months[3].topTrack.id, 7);
  assert.equal(stats.months[9].topTrack.id, 7);
  assert.equal(stats.longestStreak, 14);
  assert.equal(stats.daysActive, 71);
  assert.equal(stats.peakHour, 19);
  assert.equal(stats.blocks.night.share, 83);
  assert.equal(stats.blocks.morning.share, 17);
  assert.equal(stats.persona.name, "En bucle");
  assert.ok(stats.avgBpm > 110 && stats.avgBpm < 135);
  assert.equal(stats.bpmBands.reduce((sum, band) => sum + band.plays, 0), 71);
  assert.equal(stats.topPlaylists[0].name, "Favoritas de siempre");
  assert.ok(stats.topPlaylists[0].plays >= 20);
  assert.equal(stats.gems.length, 3);
  assert.equal(stats.discoveries.artistCount, stats.artistsPlayed);
});

test("mazo anual: 21 capítulos, 12 campeones mensuales y cierre", () => {
  const deck = api.recapDeckFor(log, { kind: "year", year: 2027, now: NOW });
  assert.equal(deck.length, api.RECAP_YEAR_CHAPTERS);
  assert.deepEqual(Array.from(deck, (chapter) => chapter.no), Array.from({ length: 21 }, (_, index) => index + 1));
  assert.equal(deck[0].kind, "cover");
  assert.equal(deck[19].kind, "finale");
  assert.equal(deck[20].kind, "outro");
  assert.equal(deck[20].title, "Eso es Todo");
  assert.equal(deck[20].data.years.length, 0);
  assert.equal(deck.every((chapter) => chapter.title && chapter.lead), true);
  assert.deepEqual(Array.from(deck[4].data.covers, (cover) => cover.id), [8, 7]);
  assert.equal(deck[4].data.topTrack.id, 8);

  const months = deck[8];
  assert.equal(months.kind, "months");
  assert.equal(months.data.months.length, 12);
  assert.deepEqual(Array.from(months.data.months, (month) => month.track.id), [1, 3, 4, 7, 5, 2, 8, 6, 1, 7, 3, 4]);
  assert.equal(months.data.months[6].plays, 15);
  assert.equal(months.data.bestMonth.label, "julio");
  assert.equal(months.data.months.every((month) => month.hasData), true);

  assert.equal(deck[3].data.items.length, 5);
  assert.equal(deck[5].data.items.length, 4);
  assert.equal(deck[9].data.bands.length, 3);
  assert.equal(deck[10].data.hours.length, 24);
  assert.equal(deck[12].data.longestStreak, 14);
  assert.equal(deck[12].data.months.length, 12);
  assert.equal(deck[18].data.mode, "halves");
  assert.equal(deck[19].data.persona.name, "En bucle");
});

test("volver en el tiempo: el cierre recuerda los años anteriores", () => {
  const withPast = seedYear();
  const added = api.recapImportPlays(
    withPast,
    {
      "1": {
        count: 2,
        events: [new Date(2026, 10, 12, 20).getTime(), new Date(2026, 10, 20, 21).getTime()]
      },
      "3": {
        count: 4,
        events: [
          new Date(2026, 10, 13, 20).getTime(),
          new Date(2026, 10, 21, 21).getTime(),
          new Date(2026, 11, 2, 22).getTime(),
          new Date(2026, 11, 3, 23).getTime()
        ]
      }
    },
    TRACKS,
    { now: NOW }
  );
  assert.equal(added, 6);

  const deck = api.recapDeckFor(withPast, { kind: "year", year: 2027, now: NOW });
  const outro = deck[20];
  assert.equal(outro.kind, "outro");
  assert.deepEqual(Array.from(outro.data.years, (entry) => entry.year), [2026]);
  assert.equal(outro.data.years[0].topArtist, "Los Vetos");
  assert.equal(outro.data.years[0].topTrack.id, 3);
  assert.equal(outro.data.years[0].topTrack.title, "Motor");
});

test("mazo mensual: 10 capítulos y calendario real", () => {
  const march = api.recapMonthRange(2027, 2);
  const marchStats = api.recapAnalyze(log, { start: march.start, end: march.end, now: NOW });
  const deck = api.recapBuildMonthDeck(marchStats);
  assert.equal(deck.length, api.RECAP_MONTH_CHAPTERS);
  assert.deepEqual(Array.from(deck, (chapter) => chapter.no), Array.from({ length: 10 }, (_, index) => index + 1));
  assert.equal(deck[0].title, "marzo de 2027");
  assert.equal(deck[5].kind, "month-calendar");
  assert.equal(deck[5].data.calendar.length, 31);
  assert.equal(deck[5].data.daysActive, 6);
  assert.equal(deck[2].data.track.id, 4);
  assert.equal(deck[9].data.label, "marzo");

  const july = api.recapDeckFor(log, { kind: "month", year: 2027, month: 6, now: NOW });
  assert.equal(july.length, api.RECAP_MONTH_CHAPTERS + 1);
  assert.equal(july[0].title, "julio de 2027");
  assert.equal(july[2].data.track.id, 8);
  assert.equal(july[2].data.plays, 14);
  assert.equal(july[9].kind, "month-compare");
  assert.equal(july[10].kind, "month-finale");
  assert.equal(july[10].no, api.RECAP_MONTH_CHAPTERS + 1);

  const decemberRange = api.recapMonthRange(2027, 11);
  const decemberStats = api.recapAnalyze(log, { start: decemberRange.start, end: decemberRange.end, now: NOW });
  assert.equal(decemberStats.month, 11);
  assert.equal(decemberStats.isYear, false);
  const december = api.recapDeckFor(log, { kind: "month", year: 2027, month: 11, now: NOW });
  assert.equal(december.length, api.RECAP_MONTH_CHAPTERS + 1);
  assert.equal(december[0].title, "diciembre de 2027");
  assert.equal(december[0].data.label, "diciembre");
  assert.equal(december[0].data.topTrack.id, 4);
  assert.equal(december[10].data.label, "diciembre");
});

test("mazo mensual: compara el mes con los anteriores cuando hay datos", () => {
  const july = api.recapDeckFor(log, { kind: "month", year: 2027, month: 6, now: NOW });
  const compare = july[9];
  assert.equal(compare.kind, "month-compare");
  assert.equal(compare.data.months, 5);
  assert.deepEqual(
    Array.from(compare.data.items, (item) => item.key),
    ["2027-02", "2027-03", "2027-04", "2027-05", "2027-06", "2027-07"]
  );
  assert.equal(compare.data.items.at(-1).current, true);
  assert.equal(compare.data.previous.key, "2027-06");
  assert.equal(compare.data.current.key, "2027-07");
  assert.equal(compare.data.items.every((item) => item.plays > 0), true);
});

test("mazo mensual: sin meses anteriores no agrega la comparación", () => {
  const solo = api.recapEmptyLog();
  api.recapAppendEvent(solo, baseEvent(2, 10, 19, TRACKS[0]));
  const deck = api.recapDeckFor(solo, { kind: "month", year: 2027, month: 2, now: NOW });
  assert.equal(deck.length, api.RECAP_MONTH_CHAPTERS);
  assert.equal(deck.at(-1).kind, "month-finale");
  assert.equal(deck.at(-1).no, api.RECAP_MONTH_CHAPTERS);
});

test("mazo mensual: enero compara con diciembre del año anterior", () => {
  const cross = api.recapEmptyLog();
  assert.equal(api.recapImportPlays(cross, {
    "1": { count: 1, events: [new Date(2026, 11, 20, 21).getTime()] }
  }, TRACKS, { now: NOW }), 1);
  assert.equal(api.recapAppendEvent(cross, baseEvent(0, 10, 20, TRACKS[0])), true);

  const deck = api.recapDeckFor(cross, { kind: "month", year: 2027, month: 0, now: NOW });
  const compare = deck.find((chapter) => chapter.kind === "month-compare");
  assert.ok(compare);
  assert.deepEqual(Array.from(compare.data.items, (item) => item.key), ["2026-12", "2027-01"]);
  assert.equal(compare.data.items[0].year, 2026);
  assert.equal(compare.data.items[1].current, true);
});

test("disponibilidad: el año se abre el 31 de diciembre y cada mes al terminar", () => {
  assert.equal(api.recapYearReady(2027, new Date(2027, 6, 15).getTime()), false);
  assert.equal(api.recapYearReady(2027, new Date(2027, 11, 30, 23, 59).getTime()), false);
  assert.equal(api.recapYearReady(2027, new Date(2027, 11, 31, 0, 1).getTime()), true);
  assert.equal(api.recapYearReady(2026, new Date(2027, 0, 1).getTime()), true);

  assert.equal(api.recapMonthReady(2027, 5, new Date(2027, 5, 30, 23, 59).getTime()), false);
  assert.equal(api.recapMonthReady(2027, 5, new Date(2027, 6, 1, 0, 1).getTime()), true);
  assert.equal(api.recapMonthReady(2027, 11, new Date(2027, 11, 30).getTime()), false);
  assert.equal(api.recapMonthReady(2027, 11, new Date(2027, 11, 31, 8).getTime()), true);
  assert.equal(api.recapMonthReady(2028, 0, new Date(2027, 11, 31).getTime()), false);
});

test("sin datos no rompe: mazos completos y métricas en cero", () => {
  const empty = api.recapEmptyLog();
  const deck = api.recapDeckFor(empty, { kind: "year", year: 2027, now: NOW });
  assert.equal(deck.length, api.RECAP_YEAR_CHAPTERS);
  assert.equal(deck[20].kind, "outro");
  assert.equal(deck[0].data.plays, 0);
  assert.equal(deck[8].data.months.length, 12);
  assert.equal(deck[18].data.mode, "halves");

  const month = api.recapDeckFor(empty, { kind: "month", year: 2027, month: 0, now: NOW });
  assert.equal(month.length, 10);
  assert.equal(month[5].data.calendar.length, 31);
  assert.equal(month[2].data.track, null);
});

test("eventos huérfanos y log inválido se ignoran sin explotar", () => {
  const broken = api.recapNormalizeLog({
    events: [[new Date(2027, 3, 3).getTime(), 999, 180000, 200000, "lib", 1], null, "x"],
    tracks: {},
    playlists: null
  });
  const result = api.recapAnalyze(broken, { start: new Date(2027, 0, 1).getTime(), end: new Date(2028, 0, 1).getTime() });
  assert.equal(result.plays, 0);
  assert.equal(result.topTracks.length, 0);
  assert.equal(api.recapYearOverview(broken).length, 0);
});

test("el resumen general lista años y doce meses", () => {
  const years = api.recapYearOverview(log, NOW);
  assert.equal(years.length, 1);
  assert.equal(years[0].year, 2027);
  assert.equal(years[0].months.length, 12);
  assert.equal(years[0].ready, true);
  assert.equal(years[0].months.every((month) => month.ready), true);
  assert.equal(years[0].months[6].topTrack.id, 8);
  assert.equal(years[0].topArtist, "Rayo");
});

test("el registro se recorta a 30000 eventos y conserva los últimos", () => {
  const big = api.recapEmptyLog();
  big.tracks["1"] = { t: "Tema", a: "Artista", al: "Disco", g: "Pop", d: 200000, b: 0, added: 0 };
  const start = new Date(2027, 0, 1).getTime();
  for (let index = 0; index < 30005; index += 1) {
    big.events.push([start + index * 1000, 1, 180000, 200000, "lib", 1]);
  }
  api.recapTrimLog(big, NOW);
  assert.equal(big.events.length, 30000);
  assert.equal(big.events[big.events.length - 1][0], start + 30004 * 1000);
});

test("los artistas múltiples se separan y compactan", () => {
  assert.deepEqual([...api.recapArtistsOf({ a: "Cala & Los Vetos" })], ["Cala", "Los Vetos"]);
  assert.deepEqual([...api.recapArtistsOf({ a: "Nina Sombra feat. Cala" })], ["Nina Sombra", "Cala"]);
  assert.deepEqual([...api.recapArtistsOf({ a: "CHAXZER/DJ FKU" })], ["CHAXZER", "DJ FKU"]);
  assert.deepEqual([...api.recapArtistsOf({ a: "Dhruv Vajasi featuring NOIXES" })], ["Dhruv Vajasi", "NOIXES"]);
  assert.deepEqual([...api.recapArtistsOf({ a: "Rayo, Rayo" })], ["Rayo"]);
  assert.deepEqual([...api.recapArtistsOf({ a: "" })], ["Artista desconocido"]);
});

test("un colaborador también suma como artista y conserva sus portadas", () => {
  const mini = api.recapEmptyLog();
  const track = {
    id: 99,
    title: "Puente",
    artist: "Principal/Invitado",
    album: "Encuentro",
    genre: "Pop",
    duration: 200000,
    bpm: 100
  };
  api.recapAppendEvent(mini, {
    track,
    at: new Date(2027, 5, 1, 20, 0, 0).getTime(),
    listenedMs: 180000,
    durationMs: 200000
  });

  const range = api.recapYearRange(2027);
  const miniStats = api.recapAnalyze(mini, { start: range.start, end: range.end, now: NOW });
  assert.deepEqual(
    Array.from(miniStats.topArtists, (artist) => artist.name).sort(),
    ["Invitado", "Principal"]
  );

  const guest = miniStats.topArtists.find((artist) => artist.name === "Invitado");
  assert.equal(guest.trackCount, 1);
  assert.equal(guest.topTrack.id, 99);
  assert.deepEqual(Array.from(guest.covers, (item) => item.id), [99]);
});

test("historial real: importa escuchas anteriores al recap sin duplicar", () => {
  const now = new Date(2026, 11, 2, 23, 0, 0).getTime();
  const plays = {
    "1": {
      count: 2,
      events: [new Date(2026, 10, 12, 1, 58).getTime(), new Date(2026, 10, 20, 20, 0).getTime()]
    },
    "3": { count: 1, events: [new Date(2026, 11, 2, 21, 38).getTime()] }
  };
  const fresh = api.recapEmptyLog();
  assert.equal(api.recapTracked(now), false, "sin historial el recap arranca en 2027");

  assert.equal(api.recapImportPlays(fresh, plays, TRACKS, { now }), 3);
  assert.equal(fresh.events.length, 3);
  assert.equal(fresh.since, "2026-11-12");
  assert.equal(fresh.events.every((event) => event[5] & api.RECAP_FLAGS.history), true);
  // Sin duración real por escucha se asume la canción completa.
  assert.equal(fresh.events.every((event) => event[5] & api.RECAP_FLAGS.completed), true);
  assert.equal(fresh.tracks["1"].t, "Luces de enero");
  assert.equal(api.recapTracked(now, fresh), true);
  assert.equal(api.recapStartYear(fresh), 2026);

  // Volver a importar el mismo historial no suma nada.
  assert.equal(api.recapImportPlays(fresh, plays, TRACKS, { now }), 0);

  const overview = api.recapYearOverview(fresh, now);
  assert.equal(overview.length, 1);
  assert.equal(overview[0].year, 2026);
  assert.equal(overview[0].months[10].plays, 2);
  assert.equal(overview[0].months[11].plays, 1);

  const november = api.recapAnalyze(fresh, {
    start: api.recapMonthRange(2026, 10).start,
    end: api.recapMonthRange(2026, 10).end,
    now
  });
  assert.equal(november.plays, 2);
  assert.equal(november.completed, 2);
  assert.equal(november.daysActive, 2);
  assert.equal(november.avgDailyMs, 200000);

  const deck = api.recapDeckFor(fresh, { kind: "month", year: 2026, month: 10, now });
  assert.equal(deck.length, 10);
  assert.equal(deck[0].title, "noviembre de 2026");
  assert.equal(deck[0].data.plays, 2);
});

test("historial real: no reimporta lo que ya registró el reproductor", () => {
  const now = new Date(2026, 11, 3, 23, 0, 0).getTime();
  const first = new Date(2026, 10, 12, 1, 58).getTime();
  const liveAt = new Date(2026, 11, 3, 20, 0, 0).getTime();
  const log = api.recapEmptyLog();

  assert.equal(api.recapImportPlays(log, { "1": { count: 1, events: [first] } }, TRACKS, { now }), 1);
  assert.equal(api.recapAppendEvent(log, {
    track: TRACKS[0],
    at: liveAt,
    listenedMs: 180000,
    durationMs: 200000,
    flags: api.RECAP_FLAGS.completed
  }), true);

  const latePlays = {
    "1": { count: 2, events: [first, liveAt + 180000] }
  };
  assert.equal(api.recapImportPlays(log, latePlays, TRACKS, { now: now + 60000 }), 0);
  assert.equal(log.events.filter((event) => event[1] === 1).length, 2);
  assert.equal(log.events.at(-1)[0], liveAt);
});

test("semana: lunes a domingo y se abre el domingo", () => {
  const monday = new Date(2027, 0, 4).getTime();
  assert.equal(new Date(monday).getDay(), 1);
  assert.equal(api.recapWeekStart(new Date(2027, 0, 10, 15).getTime()), monday);
  assert.equal(api.recapWeekStart(monday + 3600000), monday);
  assert.equal(api.recapWeekKey(new Date(2027, 0, 17).getTime()), "2027-01-11");
  const range = api.recapWeekRange(monday);
  assert.equal(range.sunday, new Date(2027, 0, 10).getTime());
  assert.equal(range.end, new Date(2027, 0, 11).getTime());
  assert.equal(api.recapWeekReady(monday, new Date(2027, 0, 9, 23, 59).getTime()), false);
  assert.equal(api.recapWeekReady(monday, new Date(2027, 0, 10).getTime()), true);
  assert.equal(api.recapWeekReady(monday, new Date(2027, 5, 1).getTime()), true);
});

test("mazo semanal: siempre 15 capítulos, con comparación contra la semana anterior", () => {
  const weekStart = new Date(2027, 0, 11).getTime();
  const deck = api.recapDeckFor(log, { kind: "week", weekStart, now: NOW });
  assert.equal(api.RECAP_WEEK_CHAPTERS, 15);
  assert.equal(deck.length, 15);
  assert.deepEqual(Array.from(deck, (chapter) => chapter.no), Array.from({ length: 15 }, (_, index) => index + 1));
  assert.equal(deck.every((chapter) => chapter.total === 15), true);
  assert.equal(deck[0].kind, "week-cover");
  assert.equal(deck[14].kind, "week-finale");
  assert.equal(deck[0].data.plays, 5);
  assert.equal(deck[2].data.track.id, 1);
  assert.equal(deck[2].data.plays, 5);
  const compare = deck[13];
  assert.equal(compare.kind, "week-compare");
  assert.equal(compare.data.previous.plays, 1);
  assert.equal(compare.data.current.plays, 5);
  assert.equal(compare.data.weeks.at(-1).current, true);
});

test("mazo semanal: sin datos igual tiene los 15 capítulos", () => {
  const empty = api.recapEmptyLog();
  const deck = api.recapDeckFor(empty, { kind: "week", weekStart: new Date(2027, 0, 11).getTime(), now: NOW });
  assert.equal(deck.length, 15);
  assert.equal(deck[0].data.plays, 0);
  assert.equal(deck[13].data.previous, null);
});

test("semana: el hub lista semanas con datos, la actual cerrada hasta el domingo", () => {
  const saturday = new Date(2027, 0, 16, 12).getTime();
  const overview = api.recapWeekOverview(log, saturday);
  assert.equal(overview[0].start, new Date(2027, 0, 11).getTime());
  assert.equal(overview[0].isCurrent, true);
  assert.equal(overview[0].ready, false);
  assert.equal(overview[0].plays, 5);
  assert.equal(overview[0].hasData, true);

  const sunday = api.recapWeekOverview(log, new Date(2027, 0, 17).getTime());
  assert.equal(sunday[0].ready, true);

  const history = api.recapWeekHistory(log, new Date(2027, 0, 18).getTime());
  assert.deepEqual(Array.from(history, (week) => week.plays), [1, 5]);

  const limited = api.recapWeekOverview(log, NOW, { limit: 3 });
  assert.equal(limited.length, 3);
  assert.equal(limited.every((week) => new Date(week.start).getDay() === 1), true);
});
