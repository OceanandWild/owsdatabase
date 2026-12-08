const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const TRACKS = [
  { id: 1, title: "Uno", artist: "Alfa", album: "A1", genre: "Rock" },
  { id: 2, title: "Dos", artist: "Beta", album: "B1", genre: "Pop" },
  { id: 3, title: "Tres", artist: "Gamma", album: "C1", genre: "Indie" },
  { id: 4, title: "Cuatro", artist: "Delta", album: "D1", genre: "Rock" },
  { id: 5, title: "Cinco", artist: "Épsilon", album: "E1", genre: "Pop" },
  { id: 6, title: "Seis", artist: "Zeta", album: "F1", genre: "Indie" }
];

const byId = new Map(TRACKS.map((track) => [track.id, track]));
const sandbox = {
  console,
  Date,
  Math,
  JSON,
  Number,
  String,
  Array,
  Object,
  Set,
  Map,
  Intl,
  state: { plays: {}, tracks: TRACKS, trendSets: [], trendActiveSet: "all" },
  STORAGE: { trends: "wavernote.trends.v1" },
  trackById: (id) => byId.get(Number(id)) || null,
  trackArtists: (track) => (track?.artist ? [track.artist] : []),
  isLiked: () => false,
  catalogGroupSubtitle: () => "",
  catalogArtHTML: () => "",
  dateLabel: () => "",
  plural: (n, one, many) => n + " " + (n === 1 ? one : many),
  normalize: (value) => String(value || "").trim().toLowerCase(),
  cleanPlayEvent: (value) => {
    const time = typeof value === "number" ? value : new Date(value).getTime();
    return Number.isFinite(time) && time > 0 ? time : 0;
  },
  readJSON: () => null,
  writeJSON: () => {}
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "trends.js"), "utf8"), sandbox, {
  filename: "trends.js"
});
const api = vm.runInContext(
  "({ trendWeekRange, trendQueueForTrack, trendRankingTrackIds, trendTrackIds })",
  sandbox
);

const seedPlays = () => {
  const start = api.trendWeekRange().start;
  const counts = { 2: 6, 3: 5, 4: 4, 5: 3, 1: 2, 6: 1 };
  sandbox.state.plays = {};
  Object.entries(counts).forEach(([id, count]) => {
    sandbox.state.plays[id] = {
      count,
      lastPlayedAt: new Date(start + count * 3600000).toISOString(),
      events: Array.from({ length: count }, (_, index) => start + (index + 1) * 3600000)
    };
  });
};

test("podio: tocar cualquier puesto del Top 5 reproduce esa canción", () => {
  seedPlays();
  assert.deepEqual(api.trendRankingTrackIds(5), [2, 3, 4, 5, 1]);

  for (const id of [1, 2, 3, 4, 5]) {
    const queue = api.trendQueueForTrack(id, "ranking");
    assert.equal(queue.ids[queue.startIndex], id, "puesto de la canción " + id);
  }

  const fourth = api.trendQueueForTrack(5, "ranking");
  assert.deepEqual(fourth.ids, [2, 3, 4, 5, 1]);
  assert.equal(fourth.startIndex, 3);
});

test("podio: sin pista de contexto tampoco cae al primer puesto del set", () => {
  seedPlays();
  for (const track of TRACKS) {
    const queue = api.trendQueueForTrack(track.id);
    assert.equal(queue.ids[queue.startIndex], track.id);
  }
  assert.equal(api.trendQueueForTrack(999), null);
});
