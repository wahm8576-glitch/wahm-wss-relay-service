export const MAX_BYTES = 20 * 1024 * 1024;
export const REQUEST_TTL_MS = 2 * 60 * 1000;
export const OBJECT_TTL_MS = 10 * 60 * 1000;

export function httpError(status, code, message) {
  const e = new Error(message); e.status = status; e.code = code; return e;
}

export function requireFirebasePrincipal(principal) {
  if (!principal || typeof principal.uid !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(principal.uid))
    throw httpError(401, 'FIREBASE_AUTH_REQUIRED', 'A verified Firebase principal is required');
  return principal;
}

/** An invite expires only before redemption. A redeemed active pairing remains
 * active until revoked; the original ten-minute invite TTL must not terminate it. */
export function requireActivePair(pair, principal, request, now = Date.now()) {
  requireFirebasePrincipal(principal);
  const redeemed = pair?.redemption?.status === 'active' || pair?.status === 'active';
  const consented = pair?.redemption?.consent === true;
  const revoked = pair?.revokedAt || pair?.redemption?.status === 'revoked';
  if (!pair || revoked || !redeemed || !consented || (pair.expiresAt != null && pair.expiresAt <= now && !pair.redemption))
    throw httpError(403, 'PAIR_NOT_ACTIVE', 'The Firebase pairing is not active');
  if (![pair.ownerUid, pair.companionUid, pair.redemption?.companionUid].includes(principal.uid))
    throw httpError(403, 'PAIR_MEMBER_REQUIRED', 'The caller is not a member of this pairing');
  if (request?.usedAt)
    throw httpError(410, 'REQUEST_EXPIRED_OR_USED', 'The selected request is expired or already used');
  if (!request || !['selected', 'uploading', 'uploaded', 'downloadable'].includes(request.status) || request.selectedBy !== pair.ownerUid)
    throw httpError(403, 'EXPLICIT_REQUEST_REQUIRED', 'A selected one-time request is required');
  if (request.expiresAt <= now)
    throw httpError(410, 'REQUEST_EXPIRED_OR_USED', 'The selected request is expired or already used');
  if (request.transferExpiresAt != null && request.transferExpiresAt <= now)
    throw httpError(410, 'TRANSFER_EXPIRED', 'The transfer has expired');
  if (request.status === 'downloadable' && request.downloadExpiresAt != null && request.downloadExpiresAt <= now)
    throw httpError(410, 'TRANSFER_EXPIRED', 'The download has expired');
  if (!request.objectId || request.objectId !== request.requestedObjectId)
    throw httpError(400, 'OBJECT_MISMATCH', 'The object does not match the selected request');
  return true;
}

export function validateTransferInput(input) {
  if (!input || !/^[A-Za-z0-9_-]{20,80}$/.test(input.requestId || ''))
    throw httpError(400, 'INVALID_REQUEST_ID', 'Invalid request id');
  if (!/^[A-Za-z0-9_-]{20,80}$/.test(input.objectId || ''))
    throw httpError(400, 'INVALID_OBJECT_ID', 'Invalid object id');
  if (!Number.isInteger(input.size) || input.size < 0 || input.size > MAX_BYTES)
    throw httpError(413, 'SIZE_LIMIT', 'Object exceeds the 20 MiB limit');
  if (typeof input.mimeType !== 'string' || !/^[A-Za-z0-9.+-]+\/[A-Za-z0-9.+-]+$/.test(input.mimeType) || input.mimeType.length > 127)
    throw httpError(400, 'INVALID_MIME', 'Invalid MIME type');
}

export function objectPath({ pair, requestId, objectId }) {
  if (!pair || !pair.ownerUid || !pair.companionUid || !pair.code) throw httpError(400, 'PAIR_CONTEXT_REQUIRED', 'Pair context is required');
  return `pairings/${pair.code}/${pair.ownerUid}/${pair.companionUid}/transfers/${requestId}/${objectId}`;
}

export function completeState({ request, actualBytes, actualSha256, adminUid, now = Date.now() }) {
  if (!request || request.status !== 'downloadable') throw httpError(409, 'NOT_DOWNLOADABLE', 'Prepare-download must succeed first');
  if (request.expiresAt <= now || request.downloadExpiresAt <= now || (request.transferExpiresAt != null && request.transferExpiresAt <= now)) throw httpError(410, 'TRANSFER_EXPIRED', 'The transfer has expired');
  if (request.adminUid !== adminUid) throw httpError(403, 'ADMIN_MISMATCH', 'Only the selected Admin may complete this transfer');
  if (!Number.isInteger(actualBytes) || actualBytes !== request.size) throw httpError(409, 'SIZE_MISMATCH', 'Received byte count does not match');
  if (typeof actualSha256 !== 'string' || actualSha256 !== request.sha256) throw httpError(409, 'DIGEST_MISMATCH', 'Received digest does not match');
  return { status: 'completed', completedAt: now, usedAt: now, deletedAfterAck: true };
}
