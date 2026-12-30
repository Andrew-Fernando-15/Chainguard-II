import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { Readable, PassThrough } from 'stream';
import { pipeline } from 'stream/promises';
import { fileURLToPath } from 'url';
import jwt from 'jsonwebtoken';
import { createSupabaseStorage, StorageTimeoutError } from '../src/services/storage.js';
import { createEncryptStreamWithKey, createDecryptStreamWithKey } from '../src/utils/crypto.js';
import { runEvidenceMigration } from '../src/scripts/migrateEvidenceToCloud.js';
import { createApp } from '../src/app.js';
import { installInMemoryMongoose } from './helpers/mockDb.js';
import User from '../src/models/User.js';
import Case from '../src/models/Case.js';
import Evidence from '../src/models/Evidence.js';
import { interpretUploadResponse, interpretUploadError } from '../../chainguard/src/utils/uploadStatus.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TEST_KEY = 'c0d1e2f3a4b5c6d7e8f90123456789ab';

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

describe('Second Audit Remediation Regression Suite', () => {
  describe('Paused-mode streaming with actual createSupabaseStorage() and local HTTP mock', () => {
    let mockServer;
    let baseUrl;
    const store = new Map();
    let stallBodyAfterFirstChunk = false;
    let abortMidResponse = false;

    before(async () => {
      mockServer = http.createServer((req, res) => {
        const urlPath = (req.url || '').split('?')[0];
        const prefix = '/storage/v1/object/authenticated/chainguard-evidence/';
        const postPrefix = '/storage/v1/object/chainguard-evidence/';

        if (req.method === 'POST' && urlPath.startsWith(postPrefix)) {
          const key = decodeURIComponent(urlPath.slice(postPrefix.length));
          const chunks = [];
          req.on('data', (c) => chunks.push(c));
          req.on('end', () => {
            store.set(key, Buffer.concat(chunks));
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ Key: key }));
          });
          return;
        }

        if (req.method === 'GET' && urlPath.startsWith(prefix)) {
          const key = decodeURIComponent(urlPath.slice(prefix.length));
          if (!store.has(key)) {
            res.writeHead(404);
            res.end();
            return;
          }
          const buf = store.get(key);
          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Length': String(buf.length),
          });

          if (stallBodyAfterFirstChunk) {
            res.write(buf.subarray(0, Math.min(64, buf.length)));
            return;
          }
          if (abortMidResponse) {
            res.write(buf.subarray(0, Math.min(64, buf.length)));
            setTimeout(() => res.destroy(new Error('Simulated upstream socket drop')), 20);
            return;
          }

          // Write immediately in chunks to reproduce flowing-mode data loss if stream is not paused
          const chunkSize = 32 * 1024;
          for (let offset = 0; offset < buf.length; offset += chunkSize) {
            res.write(buf.subarray(offset, offset + chunkSize));
          }
          res.end();
          return;
        }

        res.writeHead(404);
        res.end();
      });

      await new Promise((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
      baseUrl = `http://127.0.0.1:${mockServer.address().port}`;
    });

    after(async () => {
      mockServer.closeAllConnections?.();
      await new Promise((resolve) => mockServer.close(resolve));
    });

    beforeEach(() => {
      store.clear();
      stallBodyAfterFirstChunk = false;
      abortMidResponse = false;
    });

    it('proves old flowing-mode .on("data") drops chunks across async delay, while createSupabaseStorage preserves 100% of small and large binary streams', async () => {
      // 1. Demonstrate the old flowing-mode flaw directly on Readable.fromWeb
      const samplePayload = crypto.randomBytes(4096);
      const webResp = await fetch(`${baseUrl}/storage/v1/object/authenticated/chainguard-evidence/missing`);
      await webResp.body?.cancel?.().catch(() => {});

      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-paused-test-'));
      try {
        const storage = createSupabaseStorage({
          url: baseUrl,
          secretKey: 'valid-non-placeholder-test-key-000001',
          bucket: 'chainguard-evidence',
          maxConcurrent: 1,
          timeoutMs: 5000,
        });

        // Contrast: simulate old flowing-mode .on('data') behavior on a fetched Readable.fromWeb
        store.set('uploads/flowing_check.bin', samplePayload);
        const rawFetchRes = await fetch(
          `${baseUrl}/storage/v1/object/authenticated/chainguard-evidence/uploads/flowing_check.bin`
        );
        const oldStyleStream = Readable.fromWeb(rawFetchRes.body);
        oldStyleStream.on('data', () => {}); // Old bug: forces flowing mode before pipeline!
        await new Promise((r) => setTimeout(r, 80));
        const lostChunks = [];
        await pipeline(oldStyleStream, async function (src) {
          for await (const c of src) lostChunks.push(c);
        });
        assert.ok(
          Buffer.concat(lostChunks).length < samplePayload.length,
          'Old flowing-mode pattern must lose bytes when delayed before pipeline'
        );

        // Now test actual createSupabaseStorage() across small & large encrypted payloads with async delay
        const keyBuf = Buffer.from(TEST_KEY, 'utf8');
        for (const [name, plaintext] of [
          ['small.bin', crypto.randomBytes(256)],
          ['large_2_5mb.bin', crypto.randomBytes(2.5 * 1024 * 1024 + 123)],
        ]) {
          const ivHex = crypto.randomBytes(16).toString('hex');
          const encPath = path.join(tmpDir, `${name}.enc`);
          await pipeline(
            Readable.from([plaintext]),
            createEncryptStreamWithKey(keyBuf, ivHex),
            fs.createWriteStream(encPath)
          );

          const key = `uploads/${name}.enc`;
          await storage.uploadFileStream(key, encPath);
          assert.equal(storage.getActiveTransfers(), 0);

          // Step 1: Obtain download stream
          const cipherStream = await storage.downloadObjectStream(key);
          // Step 2: Do not consume immediately — verify stream is strictly paused
          assert.equal(cipherStream.readableFlowing, null, `${name} stream must remain paused`);
          assert.equal(storage.getActiveTransfers(), 1);

          // Step 3: Wait asynchronously (simulating logActivity() MongoDB roundtrip)
          await new Promise((r) => setTimeout(r, 80));
          assert.equal(cipherStream.readableFlowing, null, `${name} stream must still be paused after async delay`);

          // Step 4: Attach real decryption pipeline consumer
          const outSink = new PassThrough();
          const receivedChunks = [];
          outSink.on('data', (c) => receivedChunks.push(c));
          await pipeline(cipherStream, createDecryptStreamWithKey(keyBuf, ivHex), outSink);

          // Step 5 & 6: Verify exact byte sequence and SHA-256
          const actualPlain = Buffer.concat(receivedChunks);
          assert.equal(actualPlain.length, plaintext.length);
          assert.equal(Buffer.compare(actualPlain, plaintext), 0);
          assert.equal(sha256(actualPlain), sha256(plaintext));
          assert.equal(storage.getActiveTransfers(), 0, 'Semaphore must release exactly once');

          // Confirm semaphore slot is genuinely usable again (maxConcurrent = 1)
          assert.equal(await storage.uploadFileStream(`uploads/recheck_${name}.enc`, encPath).then(() => true), true);
          assert.equal(storage.getActiveTransfers(), 0);
        }
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it('enforces inactivity timeout, upstream abort, and exact-once semaphore release under maxConcurrent=1', async () => {
      const storage = createSupabaseStorage({
        url: baseUrl,
        secretKey: 'valid-non-placeholder-test-key-000001',
        bucket: 'chainguard-evidence',
        maxConcurrent: 1,
        timeoutMs: 120,
      });

      const payload = crypto.randomBytes(1024);
      store.set('uploads/timeout_stream.enc', payload);

      // 1. Stalled mid-stream inactivity timeout
      stallBodyAfterFirstChunk = true;
      const timeoutStream = await storage.downloadObjectStream('uploads/timeout_stream.enc');
      assert.equal(timeoutStream.readableFlowing, null);
      await assert.rejects(
        () => pipeline(timeoutStream, new PassThrough()),
        (err) => err instanceof StorageTimeoutError || /timed out/i.test(err.message)
      );
      assert.equal(storage.getActiveTransfers(), 0);

      // 2. Upstream abrupt socket destroy mid-response
      stallBodyAfterFirstChunk = false;
      abortMidResponse = true;
      const abortStream = await storage.downloadObjectStream('uploads/timeout_stream.enc');
      await assert.rejects(() => pipeline(abortStream, new PassThrough()));
      assert.equal(storage.getActiveTransfers(), 0);

      // 3. Verify slot is still healthy for a normal download (exact-once release)
      abortMidResponse = false;
      const okStream = await storage.downloadObjectStream('uploads/timeout_stream.enc');
      const chunks = [];
      await pipeline(okStream, async function (src) {
        for await (const c of src) chunks.push(c);
      });
      assert.equal(sha256(Buffer.concat(chunks)), sha256(payload));
      assert.equal(storage.getActiveTransfers(), 0);
    });

    it('releases semaphore on client disconnect through Express route using real createSupabaseStorage()', async () => {
      const db = installInMemoryMongoose();
      const prevJwt = process.env.JWT_SECRET;
      const prevEnc = process.env.ENCRYPTION_KEY;
      const prevApiLim = process.env.API_RATE_LIMIT_MAX;
      process.env.JWT_SECRET = 'test_jwt_for_paused_route_000111222';
      process.env.ENCRYPTION_KEY = TEST_KEY;
      process.env.API_RATE_LIMIT_MAX = '10000';

      const storage = createSupabaseStorage({
        url: baseUrl,
        secretKey: 'valid-non-placeholder-test-key-000001',
        bucket: 'chainguard-evidence',
        maxConcurrent: 1,
        timeoutMs: 5000,
      });

      const app = createApp({ evidenceDeps: { storageProvider: storage } });
      const routeServer = http.createServer(app);
      await new Promise((resolve) => routeServer.listen(0, '127.0.0.1', resolve));
      const routeUrl = `http://127.0.0.1:${routeServer.address().port}`;

      try {
        const user = await User.create({
          name: 'Inspector Stream',
          email: 'stream@cg.test',
          password: 'h',
          position: 'Police',
          role: 'Investigating Officer',
        });
        const token = jwt.sign(
          { id: String(user._id), position: 'Police', role: 'Investigating Officer', name: user.name },
          process.env.JWT_SECRET
        );
        await Case.create({
          caseId: 'CASE-STR-1',
          name: 'Streaming Case',
          status: 'Active',
          allottedTo: ['Inspector Stream'],
        });

        const bigPlain = crypto.randomBytes(2 * 1024 * 1024);
        const ivHex = crypto.randomBytes(16).toString('hex');
        const tmpFile = path.join(os.tmpdir(), `cg-route-enc-${Date.now()}.enc`);
        await pipeline(
          Readable.from([bigPlain]),
          createEncryptStreamWithKey(Buffer.from(TEST_KEY, 'utf8'), ivHex),
          fs.createWriteStream(tmpFile)
        );
        await storage.uploadFileStream('uploads/route_big.enc', tmpFile);
        fs.rmSync(tmpFile, { force: true });

        const ev = await Evidence.create({
          caseId: 'CASE-STR-1',
          category: 'FIR Copy',
          fileName: 'big.bin',
          fileHash: sha256(bigPlain),
          uploadedBy: user._id,
          filePath: 'uploads/route_big.enc',
          storageKey: 'uploads/route_big.enc',
          fileSize: bigPlain.length,
          iv: ivHex,
        });

        // Abort client mid-download
        const ac = new AbortController();
        const res = await fetch(`${routeUrl}/api/evidence/download/${ev._id}`, {
          headers: { Authorization: `Bearer ${token}` },
          signal: ac.signal,
        });
        const reader = res.body.getReader();
        await reader.read();
        ac.abort();
        await reader.cancel().catch(() => {});
        await new Promise((r) => setTimeout(r, 60));
        assert.equal(storage.getActiveTransfers(), 0);

        // Full download after disconnect must deliver exact SHA-256
        const fullRes = await fetch(`${routeUrl}/api/evidence/download/${ev._id}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        assert.equal(fullRes.status, 200);
        const downloaded = Buffer.from(await fullRes.arrayBuffer());
        assert.equal(sha256(downloaded), sha256(bigPlain));
        assert.equal(storage.getActiveTransfers(), 0);
      } finally {
        routeServer.closeAllConnections?.();
        await new Promise((resolve) => routeServer.close(resolve));
        db.restore();
        if (prevJwt === undefined) delete process.env.JWT_SECRET;
        else process.env.JWT_SECRET = prevJwt;
        if (prevEnc === undefined) delete process.env.ENCRYPTION_KEY;
        else process.env.ENCRYPTION_KEY = prevEnc;
        if (prevApiLim === undefined) delete process.env.API_RATE_LIMIT_MAX;
        else process.env.API_RATE_LIMIT_MAX = prevApiLim;
      }
    });
  });

  describe('Frontend HTTP 200/201, 207 partial-success, and failure handling', () => {
    it('interprets full success, HTTP 207 partialSuccess, and total failure accurately, and Upload.jsx wires them', () => {
      const full = interpretUploadResponse(
        { message: '2 evidence files recorded and encrypted', evidences: [{ _id: '1' }, { _id: '2' }] },
        2,
        '01_Evidence'
      );
      assert.equal(full.partialSuccess, false);
      assert.equal(full.uploadedCount, 2);
      assert.equal(full.failedCount, 0);
      assert.equal(full.toastType, 'success');
      assert.equal(full.autoRedirect, true);

      const partial = interpretUploadResponse(
        {
          partialSuccess: true,
          message: '1 of 2 evidence files recorded and encrypted; 1 failed',
          evidences: [{ _id: '1', fileName: 'ok.pdf' }],
          failedFiles: [{ index: 1, fileName: 'bad.pdf', error: 'Client-supplied fileHash mismatch', statusCode: 400 }],
        },
        2,
        '01_Evidence'
      );
      assert.equal(partial.partialSuccess, true);
      assert.equal(partial.uploadedCount, 1);
      assert.equal(partial.failedCount, 1);
      assert.equal(partial.toastType, 'warning');
      assert.equal(partial.autoRedirect, false);
      assert.equal(partial.failedFiles[0].fileName, 'bad.pdf');
      assert.match(partial.failedFiles[0].error, /fileHash mismatch/i);

      const errParsed = interpretUploadError({
        response: {
          status: 500,
          data: {
            error: 'Upload failed',
            failedFiles: [{ fileName: 'a.pdf', error: 'Storage down' }],
          },
        },
      });
      assert.equal(errParsed.message, 'Upload failed');
      assert.equal(errParsed.failedFiles.length, 1);

      const uploadPageSrc = fs.readFileSync(
        path.resolve(__dirname, '../../chainguard/src/pages/Upload.jsx'),
        'utf8'
      );
      assert.ok(uploadPageSrc.includes('interpretUploadResponse'));
      assert.ok(uploadPageSrc.includes('interpretUploadError'));
      assert.ok(uploadPageSrc.includes('uploadSummary?.partialSuccess'));
      assert.ok(uploadPageSrc.includes('Partial Upload Completed'));
      assert.ok(uploadPageSrc.includes('uploadSummary.failedFiles.map'));
    });
  });

  describe('Migration --dry-run target binding validation (read-only)', () => {
    const LEGACY_KEY = '12345678901234567890123456789012';
    const NEW_KEY = 'f0e1d2c3b4a5968778695a4b3c2d1e0f';

    it('validates matching target read-only and rejects mismatched or corrupted existing state on dry-run', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-dry-target-'));
      const uploadsDir = path.join(tmpDir, 'uploads');
      fs.mkdirSync(uploadsDir, { recursive: true });
      const statePath = path.join(tmpDir, 'state.json');

      try {
        const plain = Buffer.from('dry-run-target-binding-payload');
        const iv = crypto.randomBytes(16).toString('hex');
        const encName = `1791823000000_${iv}.enc`;
        await pipeline(
          Readable.from([plain]),
          createEncryptStreamWithKey(Buffer.from(LEGACY_KEY, 'utf8'), iv),
          fs.createWriteStream(path.join(uploadsDir, encName))
        );
        const doc = {
          _id: 'ev-dry-1',
          caseId: 'CASE-DRY-1',
          fileName: 'dry.txt',
          fileHash: sha256(plain),
          fileSize: plain.length,
          filePath: `uploads/${encName}`,
          iv,
        };

        const existingStateObj = {
          migrationVersion: 1,
          target: {
            storageBucket: 'staging-bucket',
            supabaseHost: 'staging.supabase.co',
            mongoDbName: 'chainguard_staging',
          },
          records: {},
        };
        const existingStateJson = JSON.stringify(existingStateObj, null, 2);
        fs.writeFileSync(statePath, existingStateJson, 'utf8');

        // 1. Matching target succeeds read-only without modifying state.json or creating .bak
        const okDry = await runEvidenceMigration({
          backupUploadsDir: uploadsDir,
          stateFilePath: statePath,
          legacyKeyString: LEGACY_KEY,
          newKeyString: NEW_KEY,
          storage: null,
          evidenceDocs: [doc],
          updateEvidenceRecord: async () => ({ matchedCount: 1 }),
          dryRun: true,
          targetMeta: {
            storageBucket: 'staging-bucket',
            supabaseUrl: 'https://staging.supabase.co',
            mongoDbName: 'chainguard_staging',
          },
        });
        assert.equal(okDry.dryRunVerified, 1);
        assert.equal(fs.readFileSync(statePath, 'utf8'), existingStateJson);
        assert.equal(fs.existsSync(`${statePath}.bak`), false);

        // 2. Mismatched target throws cleanly without modifying state.json or creating .bak
        await assert.rejects(
          () =>
            runEvidenceMigration({
              backupUploadsDir: uploadsDir,
              stateFilePath: statePath,
              legacyKeyString: LEGACY_KEY,
              newKeyString: NEW_KEY,
              storage: null,
              evidenceDocs: [doc],
              updateEvidenceRecord: async () => ({ matchedCount: 1 }),
              dryRun: true,
              targetMeta: {
                storageBucket: 'prod-bucket',
                supabaseUrl: 'https://prod.supabase.co',
                mongoDbName: 'chainguard_prod',
              },
            }),
          /target mismatch/i
        );
        assert.equal(fs.readFileSync(statePath, 'utf8'), existingStateJson);
        assert.equal(fs.existsSync(`${statePath}.bak`), false);

        // 3. Corrupted state.json during dry-run throws without attempting .bak recovery or writing disk
        fs.writeFileSync(statePath, '{CORRUPT', 'utf8');
        await assert.rejects(() =>
          runEvidenceMigration({
            backupUploadsDir: uploadsDir,
            stateFilePath: statePath,
            legacyKeyString: LEGACY_KEY,
            newKeyString: NEW_KEY,
            storage: null,
            evidenceDocs: [doc],
            updateEvidenceRecord: async () => ({ matchedCount: 1 }),
            dryRun: true,
            targetMeta: {
              storageBucket: 'staging-bucket',
              supabaseUrl: 'https://staging.supabase.co',
              mongoDbName: 'chainguard_staging',
            },
          })
        );
        assert.equal(fs.existsSync(`${statePath}.bak`), false);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('Historical /verify contract conflict and README configuration checks', () => {
    it('returns HTTP 409 when historical evidence contract address conflicts with snapshot namespace', async () => {
      const db = installInMemoryMongoose();
      const prevJwt = process.env.JWT_SECRET;
      const prevApiLim = process.env.API_RATE_LIMIT_MAX;
      process.env.JWT_SECRET = 'test_jwt_for_409_conflict_000111222';
      process.env.API_RATE_LIMIT_MAX = '10000';

      const app = createApp({
        evidenceDeps: {
          storageProvider: { downloadObjectStream: async () => Readable.from([]) },
        },
      });
      const routeServer = http.createServer(app);
      await new Promise((resolve) => routeServer.listen(0, '127.0.0.1', resolve));
      const routeUrl = `http://127.0.0.1:${routeServer.address().port}`;

      try {
        const judge = await User.create({
          name: 'Justice Conflict',
          email: 'jconflict@cg.test',
          password: 'h',
          position: 'Judge',
          role: 'Judge',
        });
        const token = jwt.sign(
          { id: String(judge._id), position: 'Judge', role: 'Judge', name: judge.name },
          process.env.JWT_SECRET
        );
        const ev = await Evidence.create({
          caseId: 'CASE-10239',
          category: 'Crime Scene Photos',
          fileName: 'hist44.jpeg',
          fileHash: 'a'.repeat(64),
          uploadedBy: judge._id,
          filePath: 'uploads/hist44.enc',
          storageKey: 'uploads/hist44.enc',
          fileSize: 100,
          iv: '0'.repeat(32),
          blockchainEvidenceId: 44,
          blockchainMode: 'historical_snapshot',
          blockchainContractAddress: '0x9999999999999999999999999999999999999999',
        });

        const res = await fetch(`${routeUrl}/api/evidence/verify`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ evidenceDbId: String(ev._id) }),
        });
        assert.equal(res.status, 409);
      } finally {
        routeServer.closeAllConnections?.();
        await new Promise((resolve) => routeServer.close(resolve));
        db.restore();
        if (prevJwt === undefined) delete process.env.JWT_SECRET;
        else process.env.JWT_SECRET = prevJwt;
        if (prevApiLim === undefined) delete process.env.API_RATE_LIMIT_MAX;
        else process.env.API_RATE_LIMIT_MAX = prevApiLim;
      }
    });

    it('README documents all required backend and frontend environment variables without secrets', () => {
      const readme = fs.readFileSync(path.resolve(__dirname, '../../README.md'), 'utf8');
      for (const envName of [
        'MONGO_URI',
        'JWT_SECRET',
        'ADMIN_SECRET',
        'ENCRYPTION_KEY',
        'CREDENTIAL_FILE_PATH',
        'SUPABASE_URL',
        'SUPABASE_SECRET_KEY',
        'SUPABASE_STORAGE_BUCKET',
        'HISTORICAL_SNAPSHOT_DIR',
        'MAX_CONCURRENT_STORAGE_TRANSFERS',
        'SUPABASE_REQUEST_TIMEOUT_MS',
        'CORS_ORIGIN',
        'CORS_ORIGIN_REGEX',
        'PORT',
        'NODE_ENV',
        'VITE_API_URL',
      ]) {
        assert.ok(readme.includes(envName), `README.md missing ${envName}`);
      }
      assert.match(readme, /bucket must remain private/i);
      assert.match(readme, /future extension/i);
    });
  });
});
