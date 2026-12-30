import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  createSupabaseStorage,
  normalizeStorageKey,
  validateStorageConfig,
  StorageNotFoundError,
} from '../src/services/storage.js';

test('normalizeStorageKey normalizes Windows paths and rejects traversal', () => {
  assert.equal(normalizeStorageKey('uploads\\123_abc.enc'), 'uploads/123_abc.enc');
  assert.equal(normalizeStorageKey('/uploads//123_abc.enc'), 'uploads/123_abc.enc');
  assert.throws(() => normalizeStorageKey('../secret.txt'), /Invalid storage key/);
  assert.throws(() => normalizeStorageKey('uploads/../../etc/passwd'), /Invalid storage key/);
  assert.throws(() => normalizeStorageKey(''), /Invalid storage key/);
});

test('validateStorageConfig fails closed on missing or placeholder credentials', () => {
  assert.throws(
    () => validateStorageConfig({ SUPABASE_URL: '', SUPABASE_SECRET_KEY: 'abc', SUPABASE_STORAGE_BUCKET: 'b' }),
    /SUPABASE_URL/
  );
  assert.throws(
    () =>
      validateStorageConfig({
        SUPABASE_URL: 'https://example.supabase.co',
        SUPABASE_SECRET_KEY: 'replace-with-supabase-secret-key',
        SUPABASE_STORAGE_BUCKET: 'chainguard-evidence',
      }),
    /placeholder/
  );
  assert.throws(
    () =>
      validateStorageConfig({
        SUPABASE_URL: 'https://example.supabase.co',
        SUPABASE_SECRET_KEY: 'test-non-placeholder-key-value-1234',
        SUPABASE_STORAGE_BUCKET: '',
      }),
    /SUPABASE_STORAGE_BUCKET/
  );
});

test('storage streaming upload, download, HEAD, DELETE, and concurrency cap work over HTTP', async () => {
  const store = new Map();
  const observedRequests = [];

  const server = http.createServer((req, res) => {
    observedRequests.push({
      method: req.method,
      url: req.url,
      auth: req.headers.authorization,
      apikey: req.headers.apikey,
      upsert: req.headers['x-upsert'],
    });

    if (req.method === 'POST' && req.url.startsWith('/storage/v1/object/chainguard-evidence/')) {
      const key = decodeURIComponent(req.url.replace('/storage/v1/object/chainguard-evidence/', ''));
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        store.set(key, Buffer.concat(chunks));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ Key: key }));
      });
      return;
    }

    if (req.method === 'GET' && req.url.startsWith('/storage/v1/object/authenticated/chainguard-evidence/')) {
      const key = decodeURIComponent(req.url.replace('/storage/v1/object/authenticated/chainguard-evidence/', ''));
      if (!store.has(key)) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'not_found' }));
        return;
      }
      const data = store.get(key);
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(data.length) });
      // Stream in small chunks to verify incremental Readable.fromWeb piping
      let offset = 0;
      const chunkSize = 64 * 1024;
      function pushNext() {
        while (offset < data.length) {
          const slice = data.subarray(offset, offset + chunkSize);
          offset += chunkSize;
          if (!res.write(slice)) {
            res.once('drain', pushNext);
            return;
          }
        }
        res.end();
      }
      pushNext();
      return;
    }

    if (req.method === 'HEAD' && req.url.startsWith('/storage/v1/object/authenticated/chainguard-evidence/')) {
      const key = decodeURIComponent(req.url.replace('/storage/v1/object/authenticated/chainguard-evidence/', ''));
      res.writeHead(store.has(key) ? 200 : 404);
      res.end();
      return;
    }

    if (req.method === 'DELETE' && req.url.startsWith('/storage/v1/object/chainguard-evidence/')) {
      const key = decodeURIComponent(req.url.replace('/storage/v1/object/chainguard-evidence/', ''));
      store.delete(key);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ deleted: true }));
      return;
    }

    res.writeHead(400);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-storage-test-'));

  try {
    const payload = crypto.randomBytes(1024 * 1024 + 321); // >1 MiB test stream
    const expectedSha = crypto.createHash('sha256').update(payload).digest('hex');
    const localFile = path.join(tmpDir, 'sample.enc');
    fs.writeFileSync(localFile, payload);

    let maxObservedConcurrentFetch = 0;
    let currentFetch = 0;
    const wrappedFetch = async (url, init) => {
      assert.equal(init.method === 'POST' ? init.duplex : undefined, init.method === 'POST' ? 'half' : undefined);
      currentFetch++;
      maxObservedConcurrentFetch = Math.max(maxObservedConcurrentFetch, currentFetch);
      try {
        return await globalThis.fetch(url, init);
      } finally {
        currentFetch--;
      }
    };

    const storage = createSupabaseStorage({
      url: `http://127.0.0.1:${port}`,
      secretKey: 'local-mock-test-key-not-a-real-secret',
      bucket: 'chainguard-evidence',
      fetchImpl: wrappedFetch,
      maxConcurrent: 2,
    });

    const uploadRes = await storage.uploadFileStream('uploads\\stream_test.enc', localFile);
    assert.equal(uploadRes.key, 'uploads/stream_test.enc');
    assert.equal(uploadRes.sizeBytes, payload.length);
    assert.equal(await storage.objectExists('uploads/stream_test.enc'), true);
    assert.equal(await storage.objectExists('uploads/missing.enc'), false);

    // Download stream and verify SHA-256 without buffering via Blob
    const dlStream = await storage.downloadObjectStream('uploads\\stream_test.enc');
    const chunks = [];
    for await (const c of dlStream) chunks.push(c);
    const downloadedBuf = Buffer.concat(chunks);
    assert.equal(crypto.createHash('sha256').update(downloadedBuf).digest('hex'), expectedSha);
    assert.equal(storage.getActiveTransfers(), 0);

    // Missing object raises StorageNotFoundError (404) and releases slot
    await assert.rejects(() => storage.downloadObjectStream('uploads/missing.enc'), StorageNotFoundError);
    assert.equal(storage.getActiveTransfers(), 0);

    // Semaphore caps concurrent uploads to 2
    await Promise.all([
      storage.uploadFileStream('uploads/c1.enc', localFile),
      storage.uploadFileStream('uploads/c2.enc', localFile),
      storage.uploadFileStream('uploads/c3.enc', localFile),
      storage.uploadFileStream('uploads/c4.enc', localFile),
    ]);
    assert.ok(maxObservedConcurrentFetch <= 2, `Expected max 2 concurrent fetches, got ${maxObservedConcurrentFetch}`);
    assert.equal(storage.getActiveTransfers(), 0);

    await storage.deleteObject('uploads/stream_test.enc');
    assert.equal(await storage.objectExists('uploads/stream_test.enc'), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});
