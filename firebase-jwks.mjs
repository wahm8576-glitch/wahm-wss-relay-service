import { httpError } from './policy.mjs';

const DEFAULT_JWKS = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const cache = new Map();
const b64u = s => Uint8Array.from(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4), 'base64'));
const text = b => new TextDecoder().decode(b);

export async function verifyFirebaseIdToken(token, { projectId, jwksUrl = DEFAULT_JWKS, fetchImpl = fetch, clock = () => Math.floor(Date.now() / 1000) }) {
  if (!projectId || typeof token !== 'string') throw httpError(401, 'FIREBASE_AUTH_REQUIRED', 'Firebase project and bearer token are required');
  const parts = token.split('.'); if (parts.length !== 3) throw httpError(401, 'INVALID_FIREBASE_TOKEN', 'Malformed JWT');
  let header, payload; try { header = JSON.parse(text(b64u(parts[0]))); payload = JSON.parse(text(b64u(parts[1]))); } catch { throw httpError(401, 'INVALID_FIREBASE_TOKEN', 'Malformed JWT'); }
  if (header.alg !== 'RS256' || !header.kid || payload.aud !== projectId || payload.iss !== `https://securetoken.google.com/${projectId}` || typeof payload.sub !== 'string' || !payload.sub || payload.sub.length > 128) throw httpError(401, 'INVALID_FIREBASE_TOKEN', 'Invalid Firebase claims');
  const now = clock(); if (!Number.isInteger(payload.exp) || payload.exp <= now || !Number.isInteger(payload.iat) || payload.iat > now + 300) throw httpError(401, 'INVALID_FIREBASE_TOKEN', 'Expired or future Firebase token');
  let keys = cache.get(jwksUrl); if (!keys || keys.expires < Date.now()) { const r = await fetchImpl(jwksUrl); if (!r.ok) throw httpError(503, 'JWKS_UNAVAILABLE', 'Firebase signing keys unavailable'); keys = { data: await r.json(), expires: Date.now() + 3600000 }; cache.set(jwksUrl, keys); }
  const jwk = (keys.data.keys || []).find(k => k.kid === header.kid && k.kty === 'RSA' && k.alg === 'RS256'); if (!jwk) throw httpError(401, 'INVALID_FIREBASE_TOKEN', 'Unknown Firebase signing key');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64u(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  if (!valid) throw httpError(401, 'INVALID_FIREBASE_TOKEN', 'Invalid Firebase signature');
  return { uid: payload.sub, claims: payload };
}

export function firebaseRestReader({ databaseUrl, fetchImpl = fetch }) {
  if (!databaseUrl) throw new Error('FIREBASE_DATABASE_URL is required');
  const get = async (path, token) => {
    if (!token) throw httpError(401, 'CALLER_TOKEN_REQUIRED', 'Caller Firebase token required');
    const url = new URL(`${databaseUrl.replace(/\/$/, '')}/${path}.json`);
    url.searchParams.set('auth', token);
    const r = await fetchImpl(url.toString(), { headers: { accept: 'application/json' } });
    if (r.status === 401 || r.status === 403) throw httpError(403, 'FIREBASE_RULES_DENIED', 'Firebase rules denied caller');
    if (!r.ok) throw httpError(503, 'FIREBASE_READ_FAILED', 'Firebase read failed');
    return r.status === 404 ? null : await r.json();
  };
  return { get };
}
