/**
 * OWS — programación de disponibilidad de builds.
 *
 * Una release puede publicarse antes de tiempo: queda visible en OWS Hub,
 * pero su descarga se habilita recién en `available_at`. La ausencia de
 * `available_at` significa "disponible ya" (comportamiento histórico).
 *
 * Este módulo es puro a propósito: el backend, el panel y las pruebas usan
 * las mismas reglas sin depender de la base de datos ni del reloj del server.
 */

function toDate(value) {
  if (value instanceof Date) return value;
  if (typeof value === 'number') return new Date(value);
  if (typeof value === 'string' && value.trim()) return new Date(value);
  return null;
}

export function releaseAvailableAtMs(release) {
  if (!release || typeof release !== 'object') return null;
  const raw = release.available_at !== undefined ? release.available_at : release.availableAt;
  const date = toDate(raw);
  if (!date || Number.isNaN(date.getTime())) return null;
  return date.getTime();
}

export function isReleaseAvailable(release, now = Date.now()) {
  const at = releaseAvailableAtMs(release);
  return at === null || at <= Number(now);
}

export function isReleaseScheduled(release, now = Date.now()) {
  const at = releaseAvailableAtMs(release);
  return at !== null && at > Number(now);
}

export function describeReleaseSchedule(release, now = Date.now()) {
  const at = releaseAvailableAtMs(release);
  const scheduled = at !== null && at > Number(now);
  return {
    availableAtMs: at,
    isAvailable: at === null || at <= Number(now),
    scheduled,
    status: release && release.is_active === false
      ? 'inactive'
      : (scheduled ? 'scheduled' : 'available')
  };
}

// Clave de orden para una release: la fecha en la que realmente se puede
// descargar. Las filas históricas sin available_at usan released_at.
export function releaseSortMs(release) {
  const at = releaseAvailableAtMs(release);
  if (at !== null) return at;
  if (!release || typeof release !== 'object') return 0;
  const fallback = toDate(release.released_at !== undefined ? release.released_at : release.releasedAt)
    || toDate(release.created_at !== undefined ? release.created_at : release.createdAt);
  return fallback && !Number.isNaN(fallback.getTime()) ? fallback.getTime() : 0;
}

function newerFirst(a, b) {
  const keyA = releaseSortMs(a);
  const keyB = releaseSortMs(b);
  if (keyA !== keyB) return keyB - keyA;
  return Number(b && b.id || 0) - Number(a && a.id || 0);
}

// La última release descargable AHORA. Nunca devuelve una programada.
export function pickLatestAvailableRelease(rows, now = Date.now()) {
  const list = Array.isArray(rows) ? rows : [];
  return list
    .filter((row) => row && row.is_active !== false && isReleaseAvailable(row, now))
    .sort(newerFirst)[0] || null;
}

// La próxima release programada, la más cercana en el tiempo.
export function pickNextScheduledRelease(rows, now = Date.now()) {
  const list = Array.isArray(rows) ? rows : [];
  return list
    .filter((row) => row && row.is_active !== false && isReleaseScheduled(row, now))
    .sort((a, b) => {
      const atA = releaseAvailableAtMs(a);
      const atB = releaseAvailableAtMs(b);
      if (atA !== atB) return atA - atB;
      return Number(b && b.id || 0) - Number(a && a.id || 0);
    })[0] || null;
}

// La release más nueva sin importar si ya está disponible. La usa el panel
// para mostrar la fila recién programada como la última cargada.
export function pickNewestRelease(rows) {
  const list = Array.isArray(rows) ? rows : [];
  return list
    .filter((row) => row && row.is_active !== false)
    .sort(newerFirst)[0] || null;
}

export function redactScheduledReleaseFields(release, now = Date.now()) {
  if (!release || typeof release !== 'object') return release;
  if (!isReleaseScheduled(release, now)) return release;
  return {
    ...release,
    installer_url: '',
    installerUrl: '',
    itch_url: '',
    itchUrl: '',
    download: null,
    download_locked: true
  };
}

// Acepta ISO completo (con hora). Una fecha sin hora es ambigua para una
// disponibilidad programada, así que se rechaza.
export function parseReleaseAvailability(value) {
  if (value === undefined) return { missing: true };
  if (value === null) return { empty: true };
  const raw = typeof value === 'string' ? value.trim() : value;
  if (raw === '') return { empty: true };
  if (typeof raw === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(raw)) {
    return { error: 'Indicá fecha y hora para programar la disponibilidad.' };
  }
  const date = toDate(raw);
  if (!date || Number.isNaN(date.getTime())) {
    return { error: 'Fecha de disponibilidad inválida.' };
  }
  return { value: date.toISOString() };
}
