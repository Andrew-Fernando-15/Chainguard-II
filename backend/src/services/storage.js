import fs from 'fs';
import { Readable } from 'stream';
import { isPlaceholderSecret } from '../utils/secrets.js';

export class StorageTimeoutError extends Error {
  constructor(message = 'Storage request timed out') {
    super(message);
    this.name = 'StorageTimeoutError';
    this.statusCode = 504;
  }
}

export class StorageNotFoundError extends Error {
  constructor(message = 'Encrypted evidence object not found in storage') {
    super(message);
    this.name = 'StorageNotFoundError';
    this.statusCode = 404;
  }
}

export function normalizeStorageKey(rawKey) {
  if (typeof rawKey !== 'string') {
    throw new Error('Storage key must be a string');
  }
  const normalized = rawKey
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/^\/+/, '')
    .replace(/\/{2,}/g, '/')
    .trim();

  if (!normalized || normalized.split('/').some((seg) => seg === '..' || seg === '.')) {
    throw new Error('Invalid storage key');
  }
  return normalized;
}

function encodeObjectKey(normalizedKey) {
  return normalizedKey.split('/').map(encodeURIComponent).join('/');
}

export function validateStorageConfig(env = process.env) {
  const url = (env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
  const secretKey = (env.SUPABASE_SECRET_KEY || '').trim();
  const bucket = (env.SUPABASE_STORAGE_BUCKET || '').trim();

  if (!url) {
    throw new Error('SUPABASE_URL environment variable is required.');
  }
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('SUPABASE_URL must be a valid URL.');
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('SUPABASE_URL must use http or https protocol.');
  }
  if (parsed.hostname === 'your-project-ref.supabase.co' || parsed.hostname.includes('your-project-ref')) {
    throw new Error('SUPABASE_URL must not be a placeholder value.');
  }
  if (!secretKey || isPlaceholderSecret(secretKey)) {
    throw new Error('SUPABASE_SECRET_KEY environment variable is required and must not be a placeholder.');
  }
  if (!bucket) {
    throw new Error('SUPABASE_STORAGE_BUCKET environment variable is required.');
  }

  const parsedTimeout = Number(env.SUPABASE_REQUEST_TIMEOUT_MS);
  const timeoutMs = Number.isFinite(parsedTimeout) && parsedTimeout > 0 ? parsedTimeout : 30000;

  return { url, secretKey, bucket, timeoutMs };
}

function createSemaphore(maxConcurrent) {
  const limit = Math.max(1, Number(maxConcurrent) || 2);
  let active = 0;
  const queue = [];

  async function acquire() {
    if (active < limit) {
      active += 1;
      return;
    }
    await new Promise((resolve) => queue.push(resolve));
    active += 1;
  }

  function release() {
    active = Math.max(0, active - 1);
    const next = queue.shift();
    if (next) next();
  }

  return { acquire, release, getActiveCount: () => active };
}

export function createSupabaseStorage({
  url,
  secretKey,
  bucket,
  fetchImpl = globalThis.fetch,
  maxConcurrent = Number(process.env.MAX_CONCURRENT_STORAGE_TRANSFERS) || 2,
  timeoutMs = Number(process.env.SUPABASE_REQUEST_TIMEOUT_MS) || 30000,
} = {}) {
  const baseUrl = String(url || '').trim().replace(/\/+$/, '');
  const keySecret = String(secretKey || '').trim();
  const bucketName = String(bucket || '').trim();
  const requestTimeoutMs = Math.max(50, Number(timeoutMs) || 30000);
  const semaphore = createSemaphore(maxConcurrent);

  if (!baseUrl || !keySecret || !bucketName) {
    throw new Error('Storage adapter requires url, secretKey, and bucket.');
  }
  if (typeof fetchImpl !== 'function') {
    throw new Error('A Fetch API implementation is required for Supabase Storage.');
  }

  const encodedBucket = encodeURIComponent(bucketName);
  const authHeaders = {
    Authorization: `Bearer ${keySecret}`,
    apikey: keySecret,
  };

  async function uploadFileStream(rawKey, filePath, { contentType = 'application/octet-stream', upsert = false } = {}) {
    const key = normalizeStorageKey(rawKey);
    const stat = fs.statSync(filePath);
    await semaphore.acquire();
    let fileStream = null;
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort(new StorageTimeoutError(`Supabase upload timed out after ${requestTimeoutMs}ms`));
    }, requestTimeoutMs);
    timer.unref?.();

    try {
      fileStream = fs.createReadStream(filePath);
      const webBody = Readable.toWeb(fileStream);
      const endpoint = `${baseUrl}/storage/v1/object/${encodedBucket}/${encodeObjectKey(key)}`;

      const response = await fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          ...authHeaders,
          'Content-Type': contentType,
          'Content-Length': String(stat.size),
          'x-upsert': String(Boolean(upsert)),
        },
        body: webBody,
        duplex: 'half',
        signal: controller.signal,
      });

      if (!response.ok) {
        const errBody = await response.text().catch(() => '');
        const err = new Error(`Supabase upload failed (${response.status}): ${errBody || response.statusText}`);
        err.statusCode = response.status;
        throw err;
      }

      await response.body?.cancel?.().catch(() => {});
      return { key, sizeBytes: stat.size };
    } catch (err) {
      if (timedOut || err?.name === 'AbortError' || err instanceof StorageTimeoutError) {
        throw err instanceof StorageTimeoutError
          ? err
          : new StorageTimeoutError(`Supabase upload timed out after ${requestTimeoutMs}ms`);
      }
      throw err;
    } finally {
      clearTimeout(timer);
      if (fileStream && !fileStream.destroyed) {
        fileStream.destroy();
      }
      semaphore.release();
    }
  }

  async function downloadObjectStream(rawKey) {
    const key = normalizeStorageKey(rawKey);
    await semaphore.acquire();
    let released = false;
    const controller = new AbortController();
    let timedOut = false;
    let nodeStream = null;
    let timer = null;

    const clearTimer = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    };

    const releaseOnce = () => {
      clearTimer();
      if (!released) {
        released = true;
        semaphore.release();
      }
    };

    const armInactivityTimer = () => {
      clearTimer();
      timer = setTimeout(() => {
        timedOut = true;
        const timeoutErr = new StorageTimeoutError(`Supabase download timed out after ${requestTimeoutMs}ms`);
        controller.abort(timeoutErr);
        if (nodeStream && !nodeStream.destroyed) {
          nodeStream.destroy(timeoutErr);
        }
      }, requestTimeoutMs);
      timer.unref?.();
    };

    armInactivityTimer();

    try {
      const endpoint = `${baseUrl}/storage/v1/object/authenticated/${encodedBucket}/${encodeObjectKey(key)}`;
      const response = await fetchImpl(endpoint, {
        method: 'GET',
        headers: { ...authHeaders },
        signal: controller.signal,
      });

      if (response.status === 404) {
        await response.body?.cancel?.().catch(() => {});
        throw new StorageNotFoundError();
      }
      if (!response.ok) {
        const errBody = await response.text().catch(() => '');
        if (response.status === 400 && /not\s*found/i.test(errBody)) {
          throw new StorageNotFoundError();
        }
        const err = new Error(`Supabase download failed (${response.status}): ${errBody || response.statusText}`);
        err.statusCode = response.status;
        throw err;
      }
      if (!response.body) {
        throw new Error('Supabase download returned an empty response body');
      }

      const rawStream = Readable.fromWeb(response.body);
      let completedCleanly = false;
      let abortedOrDestroyed = false;

      // Attach an error handler to rawStream immediately upon creation so pre-consumer
      // timeouts, aborts, or upstream errors never emit an unhandled 'error' event.
      rawStream.on('error', (err) => {
        abortedOrDestroyed = true;
        controller.abort(err);
        if (nodeStream && !nodeStream.destroyed) {
          nodeStream.destroy(err);
        }
        releaseOnce();
      });

      async function* monitoredChunks() {
        try {
          for await (const chunk of rawStream) {
            armInactivityTimer();
            yield chunk;
          }
          if (!abortedOrDestroyed) {
            completedCleanly = true;
          }
        } finally {
          clearTimer();
          if (!completedCleanly && !abortedOrDestroyed) {
            abortedOrDestroyed = true;
            controller.abort();
            if (!rawStream.destroyed) {
              rawStream.destroy();
            }
            releaseOnce();
          }
        }
      }

      nodeStream = Readable.from(monitoredChunks(), { objectMode: false });
      nodeStream.once('end', releaseOnce);
      nodeStream.on('error', (err) => {
        abortedOrDestroyed = true;
        if (!completedCleanly) {
          controller.abort(err);
        }
        if (!rawStream.destroyed) {
          rawStream.destroy();
        }
        releaseOnce();
      });
      nodeStream.once('close', () => {
        if (!completedCleanly) {
          abortedOrDestroyed = true;
          controller.abort();
        }
        if (!rawStream.destroyed) {
          rawStream.destroy();
        }
        releaseOnce();
      });
      return nodeStream;
    } catch (err) {
      releaseOnce();
      if (timedOut || err?.name === 'AbortError' || err instanceof StorageTimeoutError) {
        throw err instanceof StorageTimeoutError
          ? err
          : new StorageTimeoutError(`Supabase download timed out after ${requestTimeoutMs}ms`);
      }
      throw err;
    }
  }

  async function objectExists(rawKey) {
    const key = normalizeStorageKey(rawKey);
    const endpoint = `${baseUrl}/storage/v1/object/authenticated/${encodedBucket}/${encodeObjectKey(key)}`;
    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new StorageTimeoutError(`Supabase HEAD timed out after ${requestTimeoutMs}ms`)),
      requestTimeoutMs
    );
    timer.unref?.();
    try {
      const response = await fetchImpl(endpoint, {
        method: 'HEAD',
        headers: { ...authHeaders },
        signal: controller.signal,
      });
      await response.body?.cancel?.().catch(() => {});
      if (response.ok) return true;
      if (response.status === 404 || response.status === 400) return false;
      const err = new Error(`Supabase HEAD check failed (${response.status})`);
      err.statusCode = response.status;
      throw err;
    } catch (err) {
      if (err?.name === 'AbortError' || err instanceof StorageTimeoutError) {
        throw err instanceof StorageTimeoutError
          ? err
          : new StorageTimeoutError(`Supabase HEAD timed out after ${requestTimeoutMs}ms`);
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  async function deleteObject(rawKey) {
    const key = normalizeStorageKey(rawKey);
    const endpoint = `${baseUrl}/storage/v1/object/${encodedBucket}/${encodeObjectKey(key)}`;
    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new StorageTimeoutError(`Supabase DELETE timed out after ${requestTimeoutMs}ms`)),
      requestTimeoutMs
    );
    timer.unref?.();
    try {
      const response = await fetchImpl(endpoint, {
        method: 'DELETE',
        headers: { ...authHeaders },
        signal: controller.signal,
      });
      if (!response.ok && response.status !== 404) {
        const errBody = await response.text().catch(() => '');
        const err = new Error(`Supabase delete failed (${response.status}): ${errBody || response.statusText}`);
        err.statusCode = response.status;
        throw err;
      }
      await response.body?.cancel?.().catch(() => {});
    } catch (err) {
      if (err?.name === 'AbortError' || err instanceof StorageTimeoutError) {
        throw err instanceof StorageTimeoutError
          ? err
          : new StorageTimeoutError(`Supabase DELETE timed out after ${requestTimeoutMs}ms`);
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    baseUrl,
    bucket: bucketName,
    timeoutMs: requestTimeoutMs,
    uploadFileStream,
    downloadObjectStream,
    objectExists,
    deleteObject,
    getActiveTransfers: () => semaphore.getActiveCount(),
  };
}

let defaultStorage = null;

export function getStorageAdapter() {
  if (!defaultStorage) {
    const cfg = validateStorageConfig();
    defaultStorage = createSupabaseStorage(cfg);
  }
  return defaultStorage;
}

export function resetStorageAdapterForTests() {
  defaultStorage = null;
}
