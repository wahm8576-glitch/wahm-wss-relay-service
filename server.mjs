import http from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import { verifyFirebaseIdToken, firebaseRestReader } from './firebase-jwks.mjs';

const PAIR_CODE = /^[A-Za-z0-9_-]{43}$/;
const REQUEST_ID = /^[A-Za-z0-9_-]{16,64}$/;
const MAX_FRAME = 16 * 1024;
const MAX_TEXT = 24 * 1024;
const MAX_TRANSFER = 2 * 1024 * 1024 * 1024;
const TRANSFER_TTL_MS = 10 * 60 * 1000;
const ALLOWED = new Set([
  'MEDIA_LIST_REQ', 'MEDIA_BEGIN', 'MEDIA_ITEM', 'MEDIA_DONE', 'MEDIA_ERROR',  'DELETE_REQ', 'DELETE_RESULT', 'FILE_ACK', 'FILE_META', 'FILE_DONE', 'FILE_ERROR',
  'RTC_FALLBACK', 'RTC_FALLBACK_ACK', 'CLOUD_READY', 'CLOUD_ERROR',
  'FILE_COMMIT', 'FILE_COMMIT_ACK', 'SMS_CONSENT_REQ', 'SMS_CONSENT', 'SMS_READ',
  'SMS_ITEM', 'SMS_DONE', 'SMS_ERROR', 'WALLPAPER_META', 'WALLPAPER_DONE', 'WALLPAPER_OK', 'WALLPAPER_ERROR'
]);

const json = (res, status, body) => {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
};

export function createRelayServer({
  projectId = process.env.FIREBASE_PROJECT_ID,
  databaseUrl = process.env.FIREBASE_DATABASE_URL,
  verifyToken = verifyFirebaseIdToken,
  authorizePeer,
  now = () => Date.now(),
  maxTransferBytes = MAX_TRANSFER,
} = {}) {
  const server = http.createServer((req, res) => {
    if (req.url === '/healthz' && req.method === 'GET') return json(res, 200, { ok: true, service: 'wahm-ws-relay' });
    json(res, 404, { error: 'not_found' });
  });
  const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_TEXT });
  const rooms = new Map();
  const rest = databaseUrl ? firebaseRestReader({ databaseUrl }) : null;

  async function authorize({ code, role, token, uid }) {
    if (authorizePeer) return authorizePeer({ code, role, token, uid });
    if (!projectId || !rest) throw new Error('relay_not_configured');
    const pair = await rest.get(`pairingInvites/${encodeURIComponent(code)}`, token);
    const redemption = pair?.redemption;
    if (!pair || pair.revokedAt || redemption?.status !== 'active' || redemption?.consent !== true) throw new Error('pair_not_active');
    if (role === 'admin' && pair.ownerUid === uid) return true;
    if (role === 'companion' && redemption.companionUid === uid) return true;
    throw new Error('pair_role_denied');
  }

  server.on('upgrade', async (req, socket, head) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      if (url.pathname !== '/ws') throw new Error('bad_path');
      const match = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
      if (!match) throw new Error('auth_required');
      const principal = await verifyToken(match[1], { projectId });
      wss.handleUpgrade(req, socket, head, ws => {
        ws.principal = principal;
        ws.firebaseToken = match[1];
        wss.emit('connection', ws, req);
      });
    } catch (error) {
      const code = error?.message === 'auth_required' ? 401 : error?.message === 'bad_path' ? 404 : 403;
      socket.write(`HTTP/1.1 ${code} ${code === 401 ? 'Unauthorized' : code === 404 ? 'Not Found' : 'Forbidden'}\r\nConnection: close\r\n\r\n`);
      socket.destroy();
    }
  });

  function sendJson(ws, value) {
    if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(value));
  }
  function cleanupRoom(code) {
    const room = rooms.get(code);
    if (!room) return;
    for (const [id, transfer] of room.transfers) if (now() - transfer.createdAt > TRANSFER_TTL_MS) room.transfers.delete(id);
    if (room.currentTransfer && now() - room.currentTransfer.createdAt > TRANSFER_TTL_MS) room.currentTransfer = null;
    if (!room.admin && !room.companion && room.transfers.size === 0) rooms.delete(code);
  }
  function fail(ws, reason) { sendJson(ws, { type: 'error', error: reason }); ws.close(1008, reason); }

  wss.on('connection', ws => {
    ws.roomCode = null;
    ws.role = null;
    ws.on('message', async (raw, isBinary) => {
      try {
        if (isBinary) {
          const room = rooms.get(ws.roomCode);
          if (!room) return fail(ws, 'no_active_transfer');
          if (ws.role === 'admin' && room.currentWallpaper && room.companion) {
            const transfer = room.currentWallpaper;
            if (raw.length === 0 || raw.length > 8 * 1024 || transfer.received + raw.length > transfer.expected) return fail(ws, 'invalid_wallpaper_chunk');
            if (room.companion.bufferedAmount > 4 * 1024 * 1024) return fail(ws, 'receiver_backpressure');
            transfer.received += raw.length;
            room.companion.send(raw, { binary: true });
            return;
          }
          if (ws.role !== 'companion' || !room.admin || !room.currentTransfer) return fail(ws, 'no_active_transfer');
          const transfer = room.currentTransfer;
          if (raw.length === 0 || raw.length > MAX_FRAME || transfer.received + raw.length > transfer.expected) return fail(ws, 'invalid_chunk');
          if (room.admin.bufferedAmount > 4 * 1024 * 1024) return fail(ws, 'receiver_backpressure');
          transfer.received += raw.length;
          room.admin.send(raw, { binary: true });
          return;
        }
        if (raw.length > MAX_TEXT) return fail(ws, 'text_too_large');
        const text = raw.toString('utf8');
        if (!ws.roomCode) {
          const message = JSON.parse(text);
          if (message.type !== 'join' || !PAIR_CODE.test(message.pairCode || '') || !['admin', 'companion'].includes(message.role)) return fail(ws, 'invalid_join');
          await authorize({ code: message.pairCode, role: message.role, token: ws.firebaseToken, uid: ws.principal.uid });
          const room = rooms.get(message.pairCode) || { admin: null, companion: null, currentTransfer: null, currentWallpaper: null, transfers: new Map() };
          const slot = message.role;
          if (room[slot] && room[slot].readyState === WebSocket.OPEN) room[slot].close(1012, 'replaced');
          room[slot] = ws;
          rooms.set(message.pairCode, room);
          ws.roomCode = message.pairCode;
          ws.role = message.role;
          sendJson(ws, { type: 'joined', role: ws.role, paired: !!(room.admin && room.companion) });
          if (room.admin && room.companion) {
            sendJson(room.admin, { type: 'peer', connected: true });
            sendJson(room.companion, { type: 'peer', connected: true });
          }
          return;
        }
        const message = text.startsWith('W2|') ? text.split('|') : null;
        const room = rooms.get(ws.roomCode);
        if (!room) return fail(ws, 'pair_room_missing');
        if (message && message[1] === 'WALLPAPER_META') {
          const size = Number(message[2]), mime = message[3] || '';
          if (ws.role !== 'admin' || message.length !== 4 || !Number.isSafeInteger(size) || size < 1 || size > 5 * 1024 * 1024 || !/^image\/[A-Za-z0-9.+-]+$/.test(mime) || room.currentWallpaper || !room.companion) return fail(ws, 'invalid_wallpaper_meta');
          room.currentWallpaper = { expected: size, received: 0, createdAt: now() };
          room.companion.send(text);
          return;
        }
        if (message && message[1] === 'WALLPAPER_DONE') {
          if (ws.role !== 'admin' || message.length !== 2 || !room.currentWallpaper || room.currentWallpaper.received !== room.currentWallpaper.expected || !room.companion) return fail(ws, 'wallpaper_integrity_mismatch');
          room.currentWallpaper = null;
          room.companion.send(text);
          return;
        }
        if (message && ['WALLPAPER_OK', 'WALLPAPER_ERROR'].includes(message[1])) {
          if (ws.role !== 'companion' || !room.admin) return fail(ws, 'invalid_wallpaper_result');
          room.admin.send(text);
          return;
        }
        if (!message || message.length < 3 || !ALLOWED.has(message[1])) return fail(ws, 'message_not_allowed');
        const id = message[2];
        if (!REQUEST_ID.test(id || '')) return fail(ws, 'invalid_request_id');
        if (message[1] === 'FILE_META') {
          if (ws.role !== 'companion' || message.length !== 7 || room.currentTransfer) return fail(ws, 'invalid_file_meta');
          const size = Number(message[3]);
          if (!Number.isSafeInteger(size) || size < 0 || size > maxTransferBytes) return fail(ws, 'transfer_too_large');
          const digest = message[6];
          if (!/^[a-f0-9]{64}$/.test(digest)) return fail(ws, 'invalid_digest');
          room.currentTransfer = { id, expected: size, received: 0, digest, createdAt: now(), done: false };
          room.transfers.set(id, room.currentTransfer);
        } else if (message[1] === 'FILE_DONE') {
          const transfer = room.currentTransfer;
          if (ws.role !== 'companion' || !transfer || transfer.id !== id || Number(message[3]) !== transfer.expected || transfer.received !== transfer.expected || message[4] !== transfer.digest) return fail(ws, 'file_integrity_mismatch');
          transfer.done = true;
        } else if (message[1] === 'FILE_COMMIT') {
          const transfer = room.currentTransfer;
          if (ws.role !== 'admin' || !transfer || !transfer.done || transfer.id !== id || Number(message[3]) !== transfer.expected || message[4] !== transfer.digest) return fail(ws, 'invalid_commit');
          room.currentTransfer = null;
          room.transfers.delete(id);
          const ack = `W2|FILE_COMMIT_ACK|${id}|${transfer.expected}|${transfer.digest}`;
          if (room.admin.readyState === WebSocket.OPEN) room.admin.send(ack);
          if (room.companion.readyState === WebSocket.OPEN) room.companion.send(ack);
          return;
        }
        const target = ws.role === 'admin' ? room.companion : room.admin;
        if (!target || target.readyState !== WebSocket.OPEN) return fail(ws, 'peer_offline');
        if (target.bufferedAmount > 4 * 1024 * 1024) return fail(ws, 'receiver_backpressure');
        target.send(text);
      } catch (error) {
        fail(ws, error?.message === 'pair_not_active' || error?.message === 'pair_role_denied' ? error.message : 'relay_error');
      }
    });
    ws.on('close', () => {
      const code = ws.roomCode;
      const room = code && rooms.get(code);
      if (!room) return;
      if (room[ws.role] === ws) room[ws.role] = null;
      if (room.currentTransfer && room.currentTransfer.id) room.transfers.delete(room.currentTransfer.id);
      room.currentTransfer = null;
      const other = ws.role === 'admin' ? room.companion : room.admin;
      sendJson(other, { type: 'peer', connected: false });
      cleanupRoom(code);
    });
  });

  const sweeper = setInterval(() => { for (const code of rooms.keys()) cleanupRoom(code); }, 60_000);
  sweeper.unref?.();
  return { server, wss, rooms, listen: (...args) => server.listen(...args), close: cb => { clearInterval(sweeper); wss.close(); server.close(cb); } };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT || 8999);
  const app = createRelayServer();
  app.listen(port, '0.0.0.0', () => console.log(`WAHM WebSocket relay listening on :${port}`));
}
