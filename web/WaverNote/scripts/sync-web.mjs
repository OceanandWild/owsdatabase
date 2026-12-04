// Copia el frontend estático de WaverNote a ./dist para que Tauri lo empaquete.
// No hay bundler: la app es HTML + CSS + JS sin paso de compilación.
import { cp, mkdir, readdir, rm } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const out = path.join(root, "dist");

const FILES = [
  "index.html",
  "app-icon.png",
  "styles.css",
  "library.css",
  "player.css",
  "app.css",
  "recommend.css",
  "trends.css",
  "recap.css",
  "catalog.css",
  "android.css",
  "revamp.css",
  "audio-engine.js",
  "offline.js",
  "core.js",
  "import-core.js",
  "cloud.js",
  "updater.js",
  "metadata.js",
  "vendor/lame.min.js",
  "vendor/lamejs-LICENSE.txt",
  "vendor/README.txt",
  "video.js",
  "watch-core.js",
  "watched-folder.js",
  "recommend.js",
  "catalog.js",
  "trends.js",
  "recap-core.js",
  "recap.js",
  "notifications-core.js",
  "notifications.js",
  "views.js",
  "import.js",
  "player.js",
  "app.js",
  "sw.js"
];

await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });

for (const file of FILES) {
  const target = path.join(out, file);
  await mkdir(path.dirname(target), { recursive: true });
  await cp(path.join(root, file), target);
}

// Recursos opcionales (portadas locales, fuentes, etc.) si algún día se suman.
for (const dir of ["assets", "img", "fonts"]) {
  try {
    await readdir(path.join(root, dir));
    await cp(path.join(root, dir), path.join(out, dir), { recursive: true });
  } catch {
    /* no existe: nada que copiar */
  }
}

console.log(`WaverNote: frontend copiado a ${out}`);
