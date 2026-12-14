# WAHM WebSocket relay

This private repository contains only the WebSocket relay and the Firebase ID-token verifier it needs. Firebase remains the pairing and identity authority; the relay validates the caller's Firebase token and checks the active, consented pairing in Realtime Database before joining an Admin or Companion socket.

File bytes pass through bounded binary WebSocket frames and are not written to disk or object storage. The relay keeps transfer metadata in memory and clears it after Admin verifies the file and sends `FILE_COMMIT`, on disconnect, or after the ten-minute expiry. SMS frames are read-only and depend on the Companion's visible Android permission/consent flow.

## Render deployment

Use a Node web service with:

- Build command: `npm ci`
- Start command: `npm start`
- Health check path: `/healthz`
- Plan: `free`

Set these environment variables:

- `FIREBASE_PROJECT_ID=<your-firebase-project-id>`
- `FIREBASE_DATABASE_URL=<your-firebase-realtime-database-url>`

Render supplies `PORT`; locally the server defaults to port `8999`. The WebSocket endpoint is `/ws`, and Render's HTTPS service URL is used by clients as `wss://<service-host>/ws`.

## Local checks

```bash
npm ci
npm test
node --check server.mjs
npm start
```

`GET /healthz` should return `{"ok":true,"service":"wahm-ws-relay"}`.
