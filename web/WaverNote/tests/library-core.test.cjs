const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source =
  fs.readFileSync(path.join(__dirname, "..", "core.js"), "utf8") +
  "\n;globalThis.__core = { allAlbums, albumTracks, sortLibraryTracks, shuffleTracksByArtist, state, rebuildIndexes, albumIdOfKey, albumKeyFromParts, bulkEditPayload, bulkEditOfflineFields, bulkEditYearValid };";

const store = new Map();
const noop = () => {};
const sandbox = {
  console,
  localStorage: {
    getItem: (key) => (store.has(key) ? store.get(key) : null),
    setItem: (key, value) => store.set(key, String(value)),
    removeItem: (key) => store.delete(key)
  },
  document: {
    documentElement: { dataset: {} },
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: noop,
    body: { classList: { toggle: noop, add: noop, remove: noop } }
  },
  navigator: { onLine: true, userAgent: "node", vibrate: noop },
  performance: { now: () => Date.now() },
  getComputedStyle: () => ({ getPropertyValue: () => "" }),
  requestAnimationFrame: (fn) => fn(0),
  cancelAnimationFrame: noop,
  setTimeout,
  clearTimeout,
  setInterval,
  clearInterval,
  URL,
  fetch: async () => {
    throw new Error("offline");
  },
  location: { origin: "https://example.com" },
  history: { replaceState: noop, pushState: noop },
  matchMedia: () => ({ matches: false, addEventListener: noop, removeEventListener: noop }),
  addEventListener: noop,
  removeEventListener: noop,
  dispatchEvent: noop
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(source, sandbox, { filename: "core.js" });

const core = sandbox.__core;

const seed = () => {
  core.state.tracks = [
    { id: 1, title: "Uno", artist: "A", album: "Disco", albumArtist: "A", year: 2001, trackNo: 2, discNo: 1, createdAt: "2024-01-01T00:00:00Z" },
    { id: 2, title: "Dos", artist: "A", album: "Disco", albumArtist: "A", year: 2001, trackNo: 1, discNo: 1, createdAt: "2024-01-02T00:00:00Z" },
    { id: 3, title: "Tres", artist: "B", album: "Disco", albumArtist: "B", year: 1999, trackNo: 1, discNo: 1, createdAt: "2024-01-03T00:00:00Z" },
    { id: 4, title: "Cuatro", artist: "C", album: "Otro", albumArtist: "C", year: 2010, trackNo: 1, discNo: 1, createdAt: "2024-01-04T00:00:00Z" },
    { id: 5, title: "Cinco", artist: "C", album: "Sin año", albumArtist: "C", year: 0, trackNo: 0, discNo: 0, createdAt: "2024-01-05T00:00:00Z" }
  ];
  core.rebuildIndexes();
};

test("agrupa discos homónimos por artista y ordena por año", () => {
  seed();
  const albums = core.allAlbums();
  assert.equal(albums.length, 4);
  assert.equal(albums[0].title, "Otro");
  assert.equal(albums[0].year, 2010);
  assert.equal(albums[albums.length - 1].title, "Sin año");
  assert.equal(albums[albums.length - 1].year, null);

  const discoA = albums.find((album) => album.title === "Disco" && album.albumArtist === "A");
  const discoB = albums.find((album) => album.title === "Disco" && album.albumArtist === "B");
  assert.ok(discoA);
  assert.ok(discoB);
  assert.notEqual(discoA.id, discoB.id);
});

test("ordena las pistas del álbum por disco y número", () => {
  seed();
  const discoA = core.allAlbums().find((album) => album.title === "Disco" && album.albumArtist === "A");
  assert.deepEqual(
    core.albumTracks(discoA.id).map((track) => track.title),
    ["Dos", "Uno"]
  );
});

test("un id de álbum viejo (solo título) sigue resolviendo", () => {
  seed();
  const legacyId = encodeURIComponent("Disco");
  assert.equal(core.albumTracks(legacyId).length, 3);
});

test("el orden de la biblioteca es solo de vista", () => {
  seed();
  const byTitle = core.sortLibraryTracks(core.state.tracks, "title");
  assert.deepEqual(
    byTitle.map((track) => track.title),
    ["Cinco", "Cuatro", "Dos", "Tres", "Uno"]
  );
  assert.deepEqual(
    core.sortLibraryTracks(core.state.tracks, "added").map((track) => track.id),
    [1, 2, 3, 4, 5]
  );
  const byYear = core.sortLibraryTracks(core.state.tracks, "year");
  assert.equal(byYear[0].title, "Cuatro");
  assert.equal(byYear[byYear.length - 1].title, "Cinco");
});

test("el aleatorio evita dos canciones seguidas del mismo artista cuando puede", () => {
  seed();
  const shuffled = core.shuffleTracksByArtist([1, 2, 3]);
  assert.equal(shuffled.length, 3);
  assert.deepEqual(new Set(shuffled), new Set([1, 2, 3]));
  assert.notEqual(shuffled[0], shuffled[1]);
});

test("edición en lote: solo viajan los campos marcados y el vacío limpia", () => {
  assert.deepEqual(
    { ...core.bulkEditPayload(
      { artist: "  Nueva artista ", album: "", genre: "Rock", year: "2024" },
      { artist: true, album: true, year: true }
    ) },
    { artist: "Nueva artista", album: "", year: "2024" }
  );
  assert.deepEqual({ ...core.bulkEditPayload({ artist: "X" }, {}) }, {});
  assert.deepEqual(
    { ...core.bulkEditOfflineFields({ artist: "X", year: "" }) },
    { artist: "X", year: null }
  );
  assert.deepEqual({ ...core.bulkEditOfflineFields({ genre: "Pop" }) }, { genre: "Pop" });
  assert.equal(core.bulkEditYearValid(""), true);
  assert.equal(core.bulkEditYearValid("1999"), true);
  assert.equal(core.bulkEditYearValid("99"), false);
  assert.equal(core.bulkEditYearValid("3000"), false);
});
