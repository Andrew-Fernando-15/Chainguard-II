import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { pipeline } from 'stream/promises';
import {
  createSupabaseStorage,
  validateStorageConfig,
  normalizeStorageKey,
  StorageNotFoundError,
} from '../src/services/storage.js';

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

describe('Isolated Supabase Storage streaming compatibility (local mock HTTP server)', () => {
  let server;
  let baseUrl;
  let tempDir;
  const bucket = 'chainguard-evidence';
  const secretKey = 'test_supabase_secret_key_for_isolated_streaming_001';
  const objectStore = new Map();
  const requestLog = [];
  let maxObservedConcurrentRequests = 0;
  let currentActiveRequests = 0;
  let artificialDelayMs = 0;
  let forceNextStatus = null;

  before(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-storage-test-'));

    server = http.createServer(async (req, res) => {
      currentActiveRequests += 1;
      if (currentActiveRequests > maxObservedConcurrentRequests) {
        maxObservedConcurrentRequests = currentActiveRequests;
      }

      const finishTracking = () => {
        currentActiveRequests = Math.max(0, currentActiveRequests - 1);
      };
      res.once('finish', finishTracking);
      res.once('close', finishTracking);

      const authHeader = req.headers.authorization;
      const apiKeyHeader = req.headers.apikey;
      requestLog.push({
        method: req.method,
        url: req.url,
        hasBearer: authHeader === `Bearer ${secretKey}`,
        hasApiKey: apiKeyHeader === secretKey,
        contentLength: req.headers['content-length'] || null,
        xUpsert: req.headers['x-upsert'] || null,
      });

      if (authHeader !== `Bearer ${secretKey}` || apiKeyHeader !== secretKey) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }

      if (forceNextStatus) {
        const status = forceNextStatus;
        forceNextStatus = null;
        req.resume();
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: status === 400 ? 'Object not found' : 'Forced storage error' }));
        return;
      }

      if (artificialDelayMs > 0) {
        await new Promise((r) => setTimeout(r, artificialDelayMs));
      }

      const urlPath = (req.url || '').split('?')[0];
      const authPrefix = `/storage/v1/object/authenticated/${encodeURIComponent(bucket)}/`;
      const objPrefix = `/storage/v1/object/${encodeURIComponent(bucket)}/`;

      if (req.method === 'POST' && urlPath.startsWith(objPrefix)) {
        const key = decodeURIComponent(urlPath.slice(objPrefix.length));
        const chunks = [];
        for await (const chunk of req) {
          chunks.push(chunk);
        }
        const buf = Buffer.concat(chunks);
        if (req.headers['content-length'] !== undefined && Number(req.headers['content-length']) !== buf.length) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Content-Length mismatch' }));
          return;
        }
        objectStore.set(key, buf);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ Key: `${bucket}/${key}` }));
        return;
      }

      if ((req.method === 'GET' || req.method === 'HEAD') && urlPath.startsWith(authPrefix)) {
        const key = decodeURIComponent(urlPath.slice(authPrefix.length));
        if (!objectStore.has(key)) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(req.method === 'HEAD' ? '' : JSON.stringify({ error: 'Not found' }));
          return;
        }
        const buf = objectStore.get(key);
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(buf.length),
        });
        if (req.method === 'HEAD') {
          res.end();
          return;
        }
        // Stream back in chunks to verify Readable.fromWeb streaming
        const chunkSize = 64 * 1024;
        for (let offset = 0; offset < buf.length; offset += chunkSize) {
          res.write(buf.subarray(offset, offset + chunkSize));
        }
        res.end();
        return;
      }

      if (req.method === 'DELETE' && urlPath.startsWith(objPrefix)) {
        const key = decodeURIComponent(urlPath.slice(objPrefix.length));
        objectStore.delete(key);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: 'Deleted' }));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('validates storage config and rejects placeholders', () => {
    assert.throws(() => validateStorageConfig({}), /SUPABASE_URL/);
    assert.throws(
      () => validateStorageConfig({
        SUPABASE_URL: 'https://your-project-ref.supabase.co',
        SUPABASE_SECRET_KEY: secretKey,
        SUPABASE_STORAGE_BUCKET: bucket,
      }),
      /placeholder/i
    );
    assert.throws(
      () => validateStorageConfig({
        SUPABASE_URL: baseUrl,
        SUPABASE_SECRET_KEY: 'replace-with-supabase-secret-key',
        SUPABASE_STORAGE_BUCKET: bucket,
      }),
      /placeholder/i
    );
    assert.throws(
      () => validateStorageConfig({
        SUPABASE_URL: baseUrl,
        SUPABASE_SECRET_KEY: secretKey,
        SUPABASE_STORAGE_BUCKET: '',
      }),
      /SUPABASE_STORAGE_BUCKET/
    );

    const cfg = validateStorageConfig({
      SUPABASE_URL: `${baseUrl}/`,
      SUPABASE_SECRET_KEY: secretKey,
      SUPABASE_STORAGE_BUCKET: bucket,
    });
    assert.equal(cfg.url, baseUrl);
    assert.equal(cfg.bucket, bucket);
  });

  it('normalizes storage keys and blocks path traversal', () => {
    assert.equal(normalizeStorageKey('\\uploads//test_1.enc'), 'uploads/test_1.enc');
    assert.equal(normalizeStorageKey('./uploads/file.enc'), 'uploads/file.enc');
    assert.throws(() => normalizeStorageKey('../secret.enc'), /Invalid storage key/);
    assert.throws(() => normalizeStorageKey('uploads/../secret.enc'), /Invalid storage key/);
    assert.throws(() => normalizeStorageKey(''), /Invalid storage key/);
  });

  it('streams 0-byte, small, and multi-MB binary files via Node fetch without buffering loss', async () => {
    const storage = createSupabaseStorage({ url: baseUrl, secretKey, bucket, maxConcurrent: 2 });

    for (const [label, buf] of [
      ['empty.enc', Buffer.alloc(0)],
      ['small.enc', Buffer.from('ChainGuard streaming test payload 12345')],
      ['large_3mb.enc', crypto.randomBytes(3 * 1024 * 1024 + 777)],
    ]) {
      const localPath = path.join(tempDir, label);
      fs.writeFileSync(localPath, buf);
      const key = `uploads/${label}`;

      const uploadRes = await storage.uploadFileStream(key, localPath);
      assert.equal(uploadRes.key, key);
      assert.equal(uploadRes.sizeBytes, buf.length);
      assert.equal(await storage.objectExists(key), true);

      const stream = await storage.downloadObjectStream(key);
      const chunks = [];
      for await (const chunk of stream) {
        chunks.push(chunk);
      }
      const downloaded = Buffer.concat(chunks);
      assert.equal(downloaded.length, buf.length);
      assert.equal(sha256(downloaded), sha256(buf));

      await storage.deleteObject(key);
      assert.equal(await storage.objectExists(key), false);
    }

    assert.ok(requestLog.every((r) => r.hasBearer && r.hasApiKey));
    assert.ok(requestLog.some((r) => r.url.includes('/storage/v1/object/authenticated/')));
    assert.equal(storage.getActiveTransfers(), 0);
  });

  it('maps 404 and 400-not-found to StorageNotFoundError and releases semaphore on errors', async () => {
    const storage = createSupabaseStorage({ url: baseUrl, secretKey, bucket, maxConcurrent: 2 });

    await assert.rejects(
      () => storage.downloadObjectStream('uploads/does-not-exist.enc'),
      (err) => err instanceof StorageNotFoundError && err.statusCode === 404
    );

    forceNextStatus = 400;
    await assert.rejects(
      () => storage.downloadObjectStream('uploads/missing-400.enc'),
      (err) => err instanceof StorageNotFoundError && err.statusCode === 404
    );

    forceNextStatus = 500;
    await assert.rejects(
      () => storage.downloadObjectStream('uploads/server-error.enc'),
      (err) => err.statusCode === 500
    );

    assert.equal(storage.getActiveTransfers(), 0);
  });

  it('enforces bounded concurrency across parallel uploads and releases files cleanly', async () => {
    const storage = createSupabaseStorage({ url: baseUrl, secretKey, bucket, maxConcurrent: 2 });
    maxObservedConcurrentRequests = 0;
    artificialDelayMs = 40;

    try {
      const files = [];
      for (let i = 0; i < 6; i++) {
        const p = path.join(tempDir, `concurrent_${i}.enc`);
        fs.writeFileSync(p, crypto.randomBytes(64 * 1024));
        files.push({ key: `uploads/concurrent_${i}.enc`, path: p });
      }

      await Promise.all(files.map((f) => storage.uploadFileStream(f.key, f.path)));
      assert.ok(maxObservedConcurrentRequests <= 2, `Expected <= 2 concurrent requests, got ${maxObservedConcurrentRequests}`);
      assert.equal(storage.getActiveTransfers(), 0);

      // Verify local files are not locked and can be unlinked immediately
      for (const f of files) {
        fs.unlinkSync(f.path);
      }

      // Also verify pipe download cleanup releases semaphore
      const outPath = path.join(tempDir, 'piped.enc');
      const downStream = await storage.downloadObjectStream(files[0].key);
      await pipeline(downStream, fs.createWriteStream(outPath));
      assert.equal(storage.getActiveTransfers(), 0);
    } finally {
      artificialDelayMs = 0;
    }
  });
});
