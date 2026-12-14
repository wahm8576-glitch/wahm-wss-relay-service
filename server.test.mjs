import test from 'node:test';
import assert from 'node:assert/strict';
import WebSocket from 'ws';
import { createRelayServer } from './server.mjs';

const CODE = 'A'.repeat(43);
const ID = 'request_id_123456789012';
const HASH = 'b'.repeat(64);

function nextMessage(ws) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('message_timeout')), 3000);
    ws.once('message', (data, binary) => { clearTimeout(timer); resolve({ data, binary }); });
  });
}
async function connect(port, role) {
  const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { Authorization: 'Bearer test-token' } });
  await new Promise((resolve, reject) => { ws.once('open', resolve); ws.once('error', reject); });
  ws.send(JSON.stringify({ type: 'join', pairCode: CODE, role }));
  const joined = await nextMessage(ws);
  assert.equal(JSON.parse(joined.data.toString()).type, 'joined');
  return ws;
}

let relay, port;
test.before(async () => {
  relay = createRelayServer({
    projectId: 'unit-test-project',
    verifyToken: async () => ({ uid: 'test-uid' }),
    authorizePeer: async ({ code, role }) => { if (code !== CODE || !['admin', 'companion'].includes(role)) throw new Error('pair_role_denied'); },
  });
  await new Promise(resolve => relay.listen(0, '127.0.0.1', resolve));
  port = relay.server.address().port;
});
test.after(async () => new Promise(resolve => relay.close(resolve)));

test('relays bounded chunks and drops transfer metadata only after Admin verifies and acknowledges', async () => {
  const companion = await connect(port, 'companion');
  const admin = await connect(port, 'admin');
  const hello = await nextMessage(companion);
  assert.equal(JSON.parse(hello.data.toString()).connected, true);

  companion.send(`W2|FILE_META|${ID}|5|${Buffer.from('text/plain').toString('base64url')}|${Buffer.from('a.txt').toString('base64url')}|${HASH}`);
  const meta = await nextMessage(admin);
  assert.equal(meta.data.toString().split('|')[1], 'FILE_META');
  companion.send(Buffer.from('hello'));
  const chunk = await nextMessage(admin);
  assert.equal(chunk.binary, true);
  assert.equal(chunk.data.toString(), 'hello');
  companion.send(`W2|FILE_DONE|${ID}|5|${HASH}`);
  await nextMessage(admin);
  const room = relay.rooms.get(CODE);
  assert.equal(room.currentTransfer.done, true);
  assert.equal(room.transfers.size, 1);
  admin.send(`W2|FILE_COMMIT|${ID}|5|${HASH}`);
  const adminAck = await nextMessage(admin);
  assert.match(adminAck.data.toString(), /FILE_COMMIT_ACK/);
  const companionAck = await nextMessage(companion);
  assert.match(companionAck.data.toString(), /FILE_COMMIT_ACK/);
  assert.equal(room.currentTransfer, null);
  assert.equal(room.transfers.size, 0);
  admin.close(); companion.close();
});

test('does not accept unjoined or unauthorized connections', async () => {
  const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`);
  const closed = new Promise(resolve => ws.once('unexpected-response', (_req, res) => resolve(res.statusCode)));
  assert.equal(await closed, 401);
});
