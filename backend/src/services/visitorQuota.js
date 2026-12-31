import crypto from 'crypto';
import path from 'path';
import QuotaEvent from '../models/QuotaEvent.js';

export const DEFAULT_VISITOR_QUOTAS = Object.freeze({
  uploadsPerMinute: 2,
  uploadsPerHour: 5,
  uploadsPerDay: 15,
  maxFileSizeBytes: 5 * 1024 * 1024, // 5 MB
  blockchainTxPerDay: 3,
  demoCasesPerDay: 5,
  sessionDurationMinutes: 60,
});

export const ALLOWED_VISITOR_EXTENSIONS = new Set([
  '.pdf',
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.gif',
  '.txt',
  '.csv',
  '.json',
  '.mp4',
  '.webm',
  '.mp3',
  '.wav',
]);

function readPositiveEnvInt(name, fallback) {
  const raw = Number(process.env[name]);
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : fallback;
}

export function getGlobalDemoLimits() {
  return {
    uploadsPerDay: readPositiveEnvInt('GLOBAL_DEMO_UPLOADS_PER_DAY', 50),
    blockchainTxPerDay: readPositiveEnvInt('GLOBAL_DEMO_BLOCKCHAIN_TX_PER_DAY', 15),
    casesPerDay: readPositiveEnvInt('GLOBAL_DEMO_CASES_PER_DAY', 25),
  };
}

export function resolveVisitorQuotas(user) {
  const q = user?.visitorQuotas || {};
  return {
    uploadsPerMinute: q.uploadsPerMinute ?? DEFAULT_VISITOR_QUOTAS.uploadsPerMinute,
    uploadsPerHour: q.uploadsPerHour ?? DEFAULT_VISITOR_QUOTAS.uploadsPerHour,
    uploadsPerDay: q.uploadsPerDay ?? DEFAULT_VISITOR_QUOTAS.uploadsPerDay,
    maxFileSizeBytes: q.maxFileSizeBytes ?? DEFAULT_VISITOR_QUOTAS.maxFileSizeBytes,
    blockchainTxPerDay: q.blockchainTxPerDay ?? DEFAULT_VISITOR_QUOTAS.blockchainTxPerDay,
    demoCasesPerDay: q.demoCasesPerDay ?? DEFAULT_VISITOR_QUOTAS.demoCasesPerDay,
    sessionDurationMinutes: q.sessionDurationMinutes ?? DEFAULT_VISITOR_QUOTAS.sessionDurationMinutes,
  };
}

export function generateVisitorPassword() {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%^&*-_=+';
  const all = upper + lower + digits + symbols;

  const pick = (charset) => charset[crypto.randomInt(charset.length)];
  const chars = [pick(upper), pick(lower), pick(digits), pick(symbols)];
  for (let i = chars.length; i < 16; i++) {
    chars.push(pick(all));
  }
  // Fisher-Yates shuffle
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

export function isAllowedVisitorFile(fileName) {
  const ext = path.extname(String(fileName || '')).toLowerCase();
  return Boolean(ext && ALLOWED_VISITOR_EXTENSIONS.has(ext));
}

function makeQuotaError({ status = 429, scope, metric, limit, current, windowLabel, message }) {
  const err = new Error(message);
  err.statusCode = status;
  err.payload = {
    error: message,
    code: status === 413 ? 'VISITOR_FILE_TOO_LARGE' : 'QUOTA_EXCEEDED',
    scope,
    metric,
    limit,
    current,
    window: windowLabel,
  };
  return err;
}

export async function checkVisitorUploadQuota(user, { fileCount = 1, files = [], now = new Date() } = {}) {
  const quotas = resolveVisitorQuotas(user);
  const globalLimits = getGlobalDemoLimits();
  const userId = user._id || user.id;

  for (const file of files) {
    if (!isAllowedVisitorFile(file.originalname || file.fileName)) {
      const err = new Error('File type is not permitted for SPECIAL_VISITOR demo uploads.');
      err.statusCode = 400;
      err.payload = { error: err.message, code: 'VISITOR_FILE_TYPE_DENIED' };
      throw err;
    }
    const size = Number(file.size || 0);
    if (size > quotas.maxFileSizeBytes) {
      throw makeQuotaError({
        status: 413,
        scope: 'user',
        metric: 'maxFileSizeBytes',
        limit: quotas.maxFileSizeBytes,
        current: size,
        windowLabel: 'per_file',
        message: `Demo file exceeds maximum allowed size of ${quotas.maxFileSizeBytes} bytes.`,
      });
    }
  }

  const nowMs = now.getTime();
  const oneMinAgo = new Date(nowMs - 60 * 1000);
  const oneHourAgo = new Date(nowMs - 60 * 60 * 1000);
  const oneDayAgo = new Date(nowMs - 24 * 60 * 60 * 1000);

  const [perMin, perHour, perDay, globalPerDay] = await Promise.all([
    QuotaEvent.countDocuments({ userId, scope: 'user', eventType: 'UPLOAD', createdAt: { $gte: oneMinAgo } }),
    QuotaEvent.countDocuments({ userId, scope: 'user', eventType: 'UPLOAD', createdAt: { $gte: oneHourAgo } }),
    QuotaEvent.countDocuments({ userId, scope: 'user', eventType: 'UPLOAD', createdAt: { $gte: oneDayAgo } }),
    QuotaEvent.countDocuments({ scope: 'global', eventType: 'UPLOAD', createdAt: { $gte: oneDayAgo } }),
  ]);

  if (perMin + fileCount > quotas.uploadsPerMinute) {
    throw makeQuotaError({
      scope: 'user',
      metric: 'uploadsPerMinute',
      limit: quotas.uploadsPerMinute,
      current: perMin,
      windowLabel: '1m',
      message: `Upload quota exceeded: maximum ${quotas.uploadsPerMinute} upload(s) per minute for SPECIAL_VISITOR accounts.`,
    });
  }
  if (perHour + fileCount > quotas.uploadsPerHour) {
    throw makeQuotaError({
      scope: 'user',
      metric: 'uploadsPerHour',
      limit: quotas.uploadsPerHour,
      current: perHour,
      windowLabel: '1h',
      message: `Upload quota exceeded: maximum ${quotas.uploadsPerHour} upload(s) per hour for SPECIAL_VISITOR accounts.`,
    });
  }
  if (perDay + fileCount > quotas.uploadsPerDay) {
    throw makeQuotaError({
      scope: 'user',
      metric: 'uploadsPerDay',
      limit: quotas.uploadsPerDay,
      current: perDay,
      windowLabel: '24h',
      message: `Upload quota exceeded: maximum ${quotas.uploadsPerDay} upload(s) per day for SPECIAL_VISITOR accounts.`,
    });
  }
  if (globalPerDay + fileCount > globalLimits.uploadsPerDay) {
    throw makeQuotaError({
      scope: 'global',
      metric: 'globalUploadsPerDay',
      limit: globalLimits.uploadsPerDay,
      current: globalPerDay,
      windowLabel: '24h',
      message: `Global demo upload quota exceeded (${globalLimits.uploadsPerDay}/day). Please try again later.`,
    });
  }

  return { quotas, globalLimits };
}

export async function checkVisitorCaseQuota(user, { now = new Date() } = {}) {
  const quotas = resolveVisitorQuotas(user);
  const globalLimits = getGlobalDemoLimits();
  const userId = user._id || user.id;
  const oneDayAgo = new Date(now.getTime() - 24 * 60 * 60 * 1000);

  const [perDay, globalPerDay] = await Promise.all([
    QuotaEvent.countDocuments({ userId, scope: 'user', eventType: 'CASE_CREATE', createdAt: { $gte: oneDayAgo } }),
    QuotaEvent.countDocuments({ scope: 'global', eventType: 'CASE_CREATE', createdAt: { $gte: oneDayAgo } }),
  ]);

  if (perDay + 1 > quotas.demoCasesPerDay) {
    throw makeQuotaError({
      scope: 'user',
      metric: 'demoCasesPerDay',
      limit: quotas.demoCasesPerDay,
      current: perDay,
      windowLabel: '24h',
      message: `Demo case quota exceeded: maximum ${quotas.demoCasesPerDay} demo case(s) per day.`,
    });
  }
  if (globalPerDay + 1 > globalLimits.casesPerDay) {
    throw makeQuotaError({
      scope: 'global',
      metric: 'globalCasesPerDay',
      limit: globalLimits.casesPerDay,
      current: globalPerDay,
      windowLabel: '24h',
      message: `Global demo case quota exceeded (${globalLimits.casesPerDay}/day). Please try again later.`,
    });
  }

  return { quotas, globalLimits };
}

export async function canVisitorSubmitBlockchainTx(user, { now = new Date() } = {}) {
  const quotas = resolveVisitorQuotas(user);
  const globalLimits = getGlobalDemoLimits();
  const userId = user._id || user.id;
  const oneDayAgo = new Date(now.getTime() - 24 * 60 * 60 * 1000);

  const [perDay, globalPerDay] = await Promise.all([
    QuotaEvent.countDocuments({ userId, scope: 'user', eventType: 'BLOCKCHAIN_TX', createdAt: { $gte: oneDayAgo } }),
    QuotaEvent.countDocuments({ scope: 'global', eventType: 'BLOCKCHAIN_TX', createdAt: { $gte: oneDayAgo } }),
  ]);

  if (perDay >= quotas.blockchainTxPerDay) {
    return {
      allowed: false,
      reason: `Visitor blockchain transaction quota reached (${quotas.blockchainTxPerDay}/day).`,
      scope: 'user',
      limit: quotas.blockchainTxPerDay,
      current: perDay,
    };
  }
  if (globalPerDay >= globalLimits.blockchainTxPerDay) {
    return {
      allowed: false,
      reason: `Global demo blockchain transaction quota reached (${globalLimits.blockchainTxPerDay}/day).`,
      scope: 'global',
      limit: globalLimits.blockchainTxPerDay,
      current: globalPerDay,
    };
  }
  return { allowed: true };
}

export async function recordVisitorQuotaEvent({ userId, eventType, details = null }) {
  await Promise.all([
    QuotaEvent.create({ userId, scope: 'user', eventType, namespace: 'demo', details }),
    QuotaEvent.create({ userId, scope: 'global', eventType, namespace: 'demo', details }),
  ]);
}

// Serializes check-and-reserve operations within the Node.js process to prevent
// concurrent TOCTOU quota bypasses (e.g., Promise.all simultaneous uploads).
// NOTE: Multi-instance deployments require a MongoDB atomic counter/transaction layer.
let quotaLockChain = Promise.resolve();

export function withQuotaLock(fn) {
  const run = quotaLockChain.then(fn, fn);
  quotaLockChain = run.catch(() => {});
  return run;
}

export async function reserveVisitorUploadQuota(user, { fileCount = 1, files = [], details = null, now = new Date() } = {}) {
  return withQuotaLock(async () => {
    const result = await checkVisitorUploadQuota(user, { fileCount, files, now });
    const userId = user._id || user.id;
    for (let i = 0; i < fileCount; i++) {
      await recordVisitorQuotaEvent({ userId, eventType: 'UPLOAD', details });
    }
    return result;
  });
}

export async function reserveVisitorCaseQuota(user, { details = null, now = new Date() } = {}) {
  return withQuotaLock(async () => {
    const result = await checkVisitorCaseQuota(user, { now });
    const userId = user._id || user.id;
    await recordVisitorQuotaEvent({ userId, eventType: 'CASE_CREATE', details });
    return result;
  });
}

export async function reserveVisitorBlockchainTxQuota(user, { details = null, now = new Date() } = {}) {
  return withQuotaLock(async () => {
    const check = await canVisitorSubmitBlockchainTx(user, { now });
    if (!check.allowed) {
      return check;
    }
    const userId = user._id || user.id;
    await recordVisitorQuotaEvent({ userId, eventType: 'BLOCKCHAIN_TX', details });
    return { allowed: true };
  });
}

export async function getVisitorUsageSummary(user, { now = new Date() } = {}) {
  const userId = user._id || user.id;
  const nowMs = now.getTime();
  const oneMinAgo = new Date(nowMs - 60 * 1000);
  const oneHourAgo = new Date(nowMs - 60 * 60 * 1000);
  const oneDayAgo = new Date(nowMs - 24 * 60 * 60 * 1000);

  const [uploadsLastMinute, uploadsLastHour, uploadsLastDay, blockchainTxLastDay, casesLastDay] = await Promise.all([
    QuotaEvent.countDocuments({ userId, scope: 'user', eventType: 'UPLOAD', createdAt: { $gte: oneMinAgo } }),
    QuotaEvent.countDocuments({ userId, scope: 'user', eventType: 'UPLOAD', createdAt: { $gte: oneHourAgo } }),
    QuotaEvent.countDocuments({ userId, scope: 'user', eventType: 'UPLOAD', createdAt: { $gte: oneDayAgo } }),
    QuotaEvent.countDocuments({ userId, scope: 'user', eventType: 'BLOCKCHAIN_TX', createdAt: { $gte: oneDayAgo } }),
    QuotaEvent.countDocuments({ userId, scope: 'user', eventType: 'CASE_CREATE', createdAt: { $gte: oneDayAgo } }),
  ]);

  return {
    uploadsLastMinute,
    uploadsLastHour,
    uploadsLastDay,
    blockchainTxLastDay,
    casesLastDay,
    quotas: resolveVisitorQuotas(user),
  };
}
