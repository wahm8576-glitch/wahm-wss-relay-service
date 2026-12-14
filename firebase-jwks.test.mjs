import test from 'node:test';
import assert from 'node:assert/strict';
import { firebaseRestReader } from './firebase-jwks.mjs';

test('Realtime Database reads authenticate with a Firebase ID-token auth query', async () => {
  let captured;
  const reader = firebaseRestReader({
    databaseUrl: 'https://sample-default-rtdb.firebaseio.com/',
    fetchImpl: async (input, init) => {
      captured = { url: new URL(input), init };
      return { ok: true, status: 200, json: async () => ({ active: true }) };
    },
  });

  const result = await reader.get('pairingInvites/abc', 'header.payload.signature');

  assert.deepEqual(result, { active: true });
  assert.equal(captured.url.origin, 'https://sample-default-rtdb.firebaseio.com');
  assert.equal(captured.url.pathname, '/pairingInvites/abc.json');
  assert.equal(captured.url.searchParams.get('auth'), 'header.payload.signature');
  assert.equal(captured.init.headers.authorization, undefined);
});
