import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseReleaseAvailability,
  releaseAvailableAtMs,
  isReleaseAvailable,
  isReleaseScheduled,
  describeReleaseSchedule,
  pickLatestAvailableRelease,
  pickNextScheduledRelease,
  pickNewestRelease,
  redactScheduledReleaseFields
} from '../ows-release-scheduling.js';

const NOW = Date.parse('2026-12-03T15:00:00.000Z');
const row = (id, version, availableAt, extra = {}) => ({
  id,
  version,
  available_at: availableAt,
  released_at: new Date(NOW - id * 86400000).toISOString(),
  is_active: true,
  installer_url: 'https://cdn.example/' + version + '.zip',
  itch_url: 'https://itch.example/' + version,
  ...extra
});

test('parseReleaseAvailability: vacío limpia la programación', () => {
  assert.deepEqual(parseReleaseAvailability(null), { empty: true });
  assert.deepEqual(parseReleaseAvailability(''), { empty: true });
});

test('parseReleaseAvailability: exige hora y acepta ISO', () => {
  assert.equal(parseReleaseAvailability('2026-12-03').error, 'Indicá fecha y hora para programar la disponibilidad.');
  assert.equal(parseReleaseAvailability('no-es-fecha').error, 'Fecha de disponibilidad inválida.');
  assert.deepEqual(parseReleaseAvailability('2026-12-03T18:30:00.000Z'), { value: '2026-12-03T18:30:00.000Z' });
});

test('disponibilidad: sin fecha = disponible; fecha futura = programada', () => {
  assert.equal(isReleaseAvailable(row(1, '1.0.0', null), NOW), true);
  assert.equal(isReleaseScheduled(row(1, '1.0.0', null), NOW), false);
  assert.equal(isReleaseAvailable(row(1, '1.1.0', '2026-12-03T18:00:00.000Z'), NOW), false);
  assert.equal(isReleaseScheduled(row(1, '1.1.0', '2026-12-03T18:00:00.000Z'), NOW), true);
  assert.equal(isReleaseAvailable(row(1, '1.1.0', '2026-12-03T14:59:59.000Z'), NOW), true);
});

test('estado inactivo manda sobre la fecha', () => {
  const state = describeReleaseSchedule(row(1, '1.0.0', null, { is_active: false }), NOW);
  assert.equal(state.status, 'inactive');
});

test('última descargable ignora la build programada', () => {
  const rows = [
    row(1, '1.0.0', null),
    row(2, '2.0.0', '2026-12-04T18:00:00.000Z')
  ];
  assert.equal(pickLatestAvailableRelease(rows, NOW).version, '1.0.0');
  assert.equal(pickNextScheduledRelease(rows, NOW).version, '2.0.0');
});

test('si la única build está programada, no hay descargable', () => {
  const rows = [row(1, '1.0.0', '2026-12-04T18:00:00.000Z')];
  assert.equal(pickLatestAvailableRelease(rows, NOW), null);
  assert.equal(pickNextScheduledRelease(rows, NOW).version, '1.0.0');
});

test('la programada más cercana gana', () => {
  const rows = [
    row(1, '1.0.0', '2026-12-05T18:00:00.000Z'),
    row(2, '2.0.0', '2026-12-04T18:00:00.000Z')
  ];
  assert.equal(pickNextScheduledRelease(rows, NOW).version, '2.0.0');
});

test('el panel ve la fila programada como la última cargada', () => {
  const rows = [
    row(1, '1.0.0', null),
    row(2, '2.0.0', '2026-12-04T18:00:00.000Z')
  ];
  assert.equal(pickNewestRelease(rows).version, '2.0.0');
});

test('las URLs de una build programada no salen en público', () => {
  const scheduled = row(1, '1.0.0', '2026-12-04T18:00:00.000Z');
  const redacted = redactScheduledReleaseFields(scheduled, NOW);
  assert.equal(redacted.installer_url, '');
  assert.equal(redacted.itch_url, '');
  assert.equal(redacted.download_locked, true);
  const available = redactScheduledReleaseFields(row(2, '2.0.0', null), NOW);
  assert.equal(available.installer_url, 'https://cdn.example/2.0.0.zip');
});
