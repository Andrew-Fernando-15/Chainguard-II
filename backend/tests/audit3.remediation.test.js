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
import { ethers } from 'ethers';
import { createSupabaseStorage, StorageTimeoutError } from '../src/services/storage.js';
import { createEncryptStreamWithKey, createDecryptStreamWithKey } from '../src/utils/crypto.js';
import { runEvidenceMigration } from '../src/scripts/migrateEvidenceToCloud.js';
import { HISTORICAL_CONTRACT_ADDRESS, resetHistoricalSnapshotForTests } from '../src/services/historicalChain.js';
import { addEvidenceOnChain, resetBlockchainCacheForTests } from '../src/services/blockchain.js';
import { createApp } from '../src/app.js';
import { installInMemoryMongoose } from './helpers/mockDb.js';
import User from '../src/models/User.js';
import Case from '../src/models/Case.js';
import Evidence from '../src/models/Evidence.js';
import { interpretUploadResponse, interpretUploadError } from '../../chainguard/src/utils/uploadStatus.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONTRACT_JSON_PATH = path.resolve(__dirname, '../src/data/evidence-contract.json');
const TEST_KEY = 'd0e1f2a3b4c5d6e7f8091a2b3c4d5e6f';

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

describe('Audit #3 Remediation Regression Suite', () => {
  describe('1. Pre-consumer stream error safety, timeouts, and paused-mode streaming (createSupabaseStorage)', () => {
    let mockServer;
    let baseUrl;
    const store = new Map();
    let mode = 'ok'; // 'ok' | 'stall_headers' | 'stall_body' | 'upstream_drop_early' | 'upstream_drop_after_chunk'

    before(async () => {
      mockServer = http.createServer((req, res) => {
        const urlPath = (req.url || '').split('?')[0];
        const getPrefix = '/storage/v1/object/authenticated/chainguard-evidence/';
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

        if (req.method === 'GET' && urlPath.startsWith(getPrefix)) {
          const key = decodeURIComponent(urlPath.slice(getPrefix.length));
          if (!store.has(key)) {
            res.writeHead(404);
            res.end();
            return;
          }
          const buf = store.get(key);

          if (mode === 'stall_headers') {
            return; // Intentionally never write headers
          }

          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Length': String(buf.length),
          });

          if (mode === 'stall_body') {
            res.write(buf.subarray(0, Math.min(32, buf.length)));
            return;
          }

          if (mode === 'upstream_drop_early') {
            res.write(buf.subarray(0, Math.min(32, buf.length)));
            setTimeout(() => req.socket?.destroy(new Error('Early TCP reset')), 15);
            return;
          }

          if (mode === 'upstream_drop_after_chunk') {
            res.write(buf.subarray(0, Math.min(32, buf.length)));
            setTimeout(() => req.socket?.destroy(new Error('Mid-stream TCP reset')), 40);
            return;
          }

          const chunkSize = 32 * 1024;
          for (let i = 0; i < buf.length; i += chunkSize) {
            res.write(buf.subarray(i, i + chunkSize));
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
      mode = 'ok';
    });

    it('survives pre-consumer timeout, upstream error, and downstream abort without crashing Node, and recovers for subsequent downloads', async () => {
      const storageFastTimeout = createSupabaseStorage({
        url: baseUrl,
        secretKey: 'valid-non-placeholder-audit3-key-0001',
        bucket: 'chainguard-evidence',
        maxConcurrent: 1,
        timeoutMs: 80,
      });

      const payload = crypto.randomBytes(1024);
      store.set('uploads/audit3_pre.enc', payload);

      // 1. Timeout AFTER downloadObjectStream() resolves and BEFORE consumer attaches (previously crashed Node!)
      mode = 'stall_body';
      const timedStream = await storageFastTimeout.downloadObjectStream('uploads/audit3_pre.enc');
      assert.equal(timedStream.readableFlowing, null);
      await new Promise((r) => setTimeout(r, 150)); // Let inactivity timer fire while consumer is still unattached
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);
      await assert.rejects(
        () => pipeline(timedStream, new PassThrough()),
        (err) => err instanceof StorageTimeoutError && err.statusCode === 504
      );
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);

      // Verify slot works cleanly right after #1
      mode = 'ok';
      const okAfter1 = [];
      await pipeline(await storageFastTimeout.downloadObjectStream('uploads/audit3_pre.enc'), async (src) => {
        for await (const c of src) okAfter1.push(c);
      });
      assert.equal(sha256(Buffer.concat(okAfter1)), sha256(payload));
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);

      // 2. Upstream stream error BEFORE consumer attaches
      mode = 'upstream_drop_early';
      const upstreamErrStream = await storageFastTimeout.downloadObjectStream('uploads/audit3_pre.enc');
      await new Promise((r) => setTimeout(r, 60));
      await assert.rejects(() => pipeline(upstreamErrStream, new PassThrough()));
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);

      mode = 'ok';
      const okAfter2 = [];
      await pipeline(await storageFastTimeout.downloadObjectStream('uploads/audit3_pre.enc'), async (src) => {
        for await (const c of src) okAfter2.push(c);
      });
      assert.equal(sha256(Buffer.concat(okAfter2)), sha256(payload));
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);

      // 3. Downstream abort BEFORE consumer attaches (both plain destroy and destroy with error)
      mode = 'stall_body';
      const downAbortPlain = await storageFastTimeout.downloadObjectStream('uploads/audit3_pre.enc');
      downAbortPlain.destroy();
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);

      const downAbortErr = await storageFastTimeout.downloadObjectStream('uploads/audit3_pre.enc');
      downAbortErr.destroy(new Error('Simulated client cancel before pipeline'));
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);
      await assert.rejects(() => pipeline(downAbortErr, new PassThrough()), /Simulated client cancel/i);

      mode = 'ok';
      const okAfter3 = [];
      await pipeline(await storageFastTimeout.downloadObjectStream('uploads/audit3_pre.enc'), async (src) => {
        for await (const c of src) okAfter3.push(c);
      });
      assert.equal(sha256(Buffer.concat(okAfter3)), sha256(payload));
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);

      // 4. Timeout waiting for initial response headers
      mode = 'stall_headers';
      await assert.rejects(
        () => storageFastTimeout.downloadObjectStream('uploads/audit3_pre.enc'),
        (err) => err instanceof StorageTimeoutError && err.statusCode === 504
      );
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);

      // 5. Mid-body inactivity timeout while consumer is attached
      mode = 'stall_body';
      const midStallStream = await storageFastTimeout.downloadObjectStream('uploads/audit3_pre.enc');
      await assert.rejects(
        () => pipeline(midStallStream, new PassThrough()),
        (err) => err instanceof StorageTimeoutError && err.statusCode === 504
      );
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);

      mode = 'ok';
      const okAfter5 = [];
      await pipeline(await storageFastTimeout.downloadObjectStream('uploads/audit3_pre.enc'), async (src) => {
        for await (const c of src) okAfter5.push(c);
      });
      assert.equal(sha256(Buffer.concat(okAfter5)), sha256(payload));
      assert.equal(storageFastTimeout.getActiveTransfers(), 0);
    });

    it('6. preserves small and large encrypted payloads across delayed consumer attachment with exact bytes & SHA-256', async () => {
      const storage = createSupabaseStorage({
        url: baseUrl,
        secretKey: 'valid-non-placeholder-audit3-key-0001',
        bucket: 'chainguard-evidence',
        maxConcurrent: 1,
        timeoutMs: 5000,
      });
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-audit3-str-'));
      const keyBuf = Buffer.from(TEST_KEY, 'utf8');

      try {
        for (const [label, plain] of [
          ['small.bin', crypto.randomBytes(256)],
          ['large.bin', crypto.randomBytes(2.5 * 1024 * 1024 + 77)],
        ]) {
          const ivHex = crypto.randomBytes(16).toString('hex');
          const encFile = path.join(tmpDir, `${label}.enc`);
          await pipeline(
            Readable.from([plain]),
            createEncryptStreamWithKey(keyBuf, ivHex),
            fs.createWriteStream(encFile)
          );
          const key = `uploads/${label}.enc`;
          await storage.uploadFileStream(key, encFile);
          assert.equal(storage.getActiveTransfers(), 0);

          const cipherStream = await storage.downloadObjectStream(key);
          assert.equal(cipherStream.readableFlowing, null);
          await new Promise((r) => setTimeout(r, 80));
          assert.equal(cipherStream.readableFlowing, null);

          const outChunks = [];
          await pipeline(cipherStream, createDecryptStreamWithKey(keyBuf, ivHex), async (src) => {
            for await (const c of src) outChunks.push(c);
          });
          const actual = Buffer.concat(outChunks);
          assert.equal(actual.length, plain.length);
          assert.equal(Buffer.compare(actual, plain), 0);
          assert.equal(sha256(actual), sha256(plain));
          assert.equal(storage.getActiveTransfers(), 0);
        }
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('2. Strict upload response & malformed 2xx fail-closed checks', () => {
    it('accepts valid 200/201 and 207 responses and fails closed on every malformed or inconsistent 2xx body', () => {
      // Valid single 201
      const okSingle = interpretUploadResponse(
        { message: 'ok', evidence: { _id: '1', fileName: 'a.pdf' }, chainInfo: { txHash: '0xabc' } },
        1,
        '01_Folder'
      );
      assert.equal(okSingle.valid, true);
      assert.equal(okSingle.partialSuccess, false);
      assert.equal(okSingle.toastType, 'success');
      assert.equal(okSingle.autoRedirect, true);
      assert.equal(okSingle.safeChainInfo?.txHash, '0xabc');

      // Valid multi 200/201 with snapshot-only null chainInfo
      const okMulti = interpretUploadResponse(
        { evidences: [{ _id: '1' }, { _id: '2' }], chainInfo: null },
        2,
        'Root'
      );
      assert.equal(okMulti.valid, true);
      assert.equal(okMulti.partialSuccess, false);
      assert.equal(okMulti.safeChainInfo, null);
      assert.equal(okMulti.autoRedirect, true);

      // Valid 207 partial success
      const okPartial = interpretUploadResponse(
        {
          partialSuccess: true,
          evidences: [{ _id: '1', fileName: 'ok.pdf' }],
          failedFiles: [{ fileName: 'bad.pdf', error: 'Hash mismatch' }],
        },
        2,
        'Root'
      );
      assert.equal(okPartial.valid, true);
      assert.equal(okPartial.partialSuccess, true);
      assert.equal(okPartial.toastType, 'warning');
      assert.equal(okPartial.autoRedirect, false);

      // Valid records with malformed chainInfo sanitize chainInfo safely without false failure
      const malformedChain = interpretUploadResponse(
        { evidence: { _id: '1' }, chainInfo: 'bad-chain-string' },
        1,
        'Root'
      );
      assert.equal(malformedChain.valid, true);
      assert.equal(malformedChain.safeChainInfo, null);

      const malformedChainObj = interpretUploadResponse(
        { evidence: { _id: '1' }, chainInfo: { blockNumber: 5 } },
        1,
        'Root'
      );
      assert.equal(malformedChainObj.valid, true);
      assert.equal(malformedChainObj.safeChainInfo, null);

      // Invalid / malformed 2xx bodies MUST fail closed
      const invalidBodies = [
        null,
        undefined,
        '<html><body>502 Proxy</body></html>',
        {},
        [],
        { message: 'ok' },
        { evidences: [] },
        { evidences: 'not-array' },
        { evidences: [null] },
        { evidence: 'not-object' },
        { evidences: [{ _id: '1' }], failedFiles: 'not-array' },
        { evidences: [{ _id: '1' }] }, // totalSelected=2 inconsistent count!
        { partialSuccess: true, evidences: [{ _id: '1' }], failedFiles: [] },
        { partialSuccess: false, evidences: [{ _id: '1' }], failedFiles: [{ fileName: 'b.pdf', error: 'err' }] },
      ];
      for (const badBody of invalidBodies) {
        const res = interpretUploadResponse(badBody, 2, 'Root');
        assert.equal(res.valid, false, `Expected invalid for ${JSON.stringify(badBody)}`);
        assert.equal(res.toastType, 'warning');
        assert.equal(res.autoRedirect, false);
        assert.notEqual(res.toastType, 'success');
      }

      // Error handling: all-failed, timeout, and network error
      const allFailed = interpretUploadError({
        response: { status: 500, data: { error: 'Upload failed', failedFiles: [{ fileName: 'a.pdf', error: 'Disk err' }] } },
      });
      assert.equal(allFailed.message, 'Upload failed');
      assert.equal(allFailed.failedFiles.length, 1);

      const timeoutErr = interpretUploadError({ code: 'ECONNABORTED', message: 'timeout of 60000ms exceeded' });
      assert.match(timeoutErr.message, /timed out/i);

      const netErr = interpretUploadError({ message: 'Network Error' });
      assert.match(netErr.message, /Network Error/i);
    });
  });

  describe('3. Strict migration target binding and --dry-run negative tests', () => {
    const LEGACY_KEY = '12345678901234567890123456789012';
    const NEW_KEY = 'f1e2d3c4b5a69788796a5b4c3d2e1f00';
    const VALID_TARGET = {
      storageBucket: 'staging-bucket',
      supabaseUrl: 'https://staging.supabase.co',
      mongoDbName: 'chainguard_staging',
    };

    it('rejects every malformed, missing, null, unsupported, or mismatched manifest and keeps dry-run files byte-for-byte unchanged', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-strict-target-'));
      const uploadsDir = path.join(tmpDir, 'uploads');
      fs.mkdirSync(uploadsDir, { recursive: true });
      const statePath = path.join(tmpDir, 'state.json');
      const bakPath = `${statePath}.bak`;

      try {
        const plain = Buffer.from('strict-target-binding-test');
        const iv = crypto.randomBytes(16).toString('hex');
        const encName = `1791824000000_${iv}.enc`;
        await pipeline(
          Readable.from([plain]),
          createEncryptStreamWithKey(Buffer.from(LEGACY_KEY, 'utf8'), iv),
          fs.createWriteStream(path.join(uploadsDir, encName))
        );
        const doc = {
          _id: 'ev-strict-1',
          caseId: 'CASE-STRICT-1',
          fileName: 'strict.txt',
          fileHash: sha256(plain),
          fileSize: plain.length,
          filePath: `uploads/${encName}`,
          iv,
        };

        const sentinelBak = Buffer.from('SENTINEL_BAK_DO_NOT_TOUCH\n');
        fs.writeFileSync(bakPath, sentinelBak);

        const badManifests = [
          JSON.stringify({ migrationVersion: 1, records: {} }), // missing target
          JSON.stringify({ migrationVersion: 1, target: null, records: {} }), // target: null
          JSON.stringify({ migrationVersion: 1, target: 'staging', records: {} }), // target string
          JSON.stringify({ migrationVersion: 1, target: ['staging'], records: {} }), // target array
          JSON.stringify({ target: { storageBucket: 'staging-bucket', supabaseHost: 'staging.supabase.co', mongoDbName: 'chainguard_staging' }, records: {} }), // missing migrationVersion
          JSON.stringify({ migrationVersion: 99, target: { storageBucket: 'staging-bucket', supabaseHost: 'staging.supabase.co', mongoDbName: 'chainguard_staging' }, records: {} }), // unsupported version
          JSON.stringify({ migrationVersion: 1, target: { supabaseHost: 'staging.supabase.co', mongoDbName: 'chainguard_staging' }, records: {} }), // missing storageBucket
          JSON.stringify({ migrationVersion: 1, target: { storageBucket: 'staging-bucket', mongoDbName: 'chainguard_staging' }, records: {} }), // missing supabaseHost
          JSON.stringify({ migrationVersion: 1, target: { storageBucket: 'staging-bucket', supabaseHost: 'staging.supabase.co' }, records: {} }), // missing mongoDbName
          JSON.stringify({ migrationVersion: 1, target: { storageBucket: '', supabaseHost: null, mongoDbName: 'chainguard_staging' }, records: {} }), // empty/null fields
          JSON.stringify({ migrationVersion: 1, target: { storageBucket: 'other-bucket', supabaseHost: 'staging.supabase.co', mongoDbName: 'chainguard_staging' }, records: {} }), // explicit mismatch
          '{CORRUPT_JSON', // corrupt manifest
        ];

        for (const rawManifest of badManifests) {
          const manifestBuf = Buffer.from(rawManifest, 'utf8');
          fs.writeFileSync(statePath, manifestBuf);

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
              targetMeta: VALID_TARGET,
            })
          );

          assert.equal(Buffer.compare(fs.readFileSync(statePath), manifestBuf), 0, 'state.json must be byte-for-byte unchanged on dry-run');
          assert.equal(Buffer.compare(fs.readFileSync(bakPath), sentinelBak), 0, '.bak must be byte-for-byte unchanged on dry-run');
        }

        // Current target missing required env/config must fail closed on both dryRun and normal mode
        fs.rmSync(statePath, { force: true });
        for (const incompleteTarget of [
          null,
          { storageBucket: 'staging-bucket', supabaseUrl: 'https://staging.supabase.co' }, // missing mongoDbName
          { storageBucket: '', supabaseUrl: 'https://staging.supabase.co', mongoDbName: 'chainguard_staging' },
          { storageBucket: 'staging-bucket', supabaseUrl: 'not-a-url', mongoDbName: 'chainguard_staging' },
        ]) {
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
                targetMeta: incompleteTarget,
              }),
            /Invalid migration currentTarget/i
          );
          assert.equal(fs.existsSync(statePath), false);
        }
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('4. Blockchain pre-submit historical contract guard', () => {
    it('rejects live write targeting HISTORICAL_CONTRACT_ADDRESS before submitting any eth_sendRawTransaction', async () => {
      const artifact = JSON.parse(fs.readFileSync(CONTRACT_JSON_PATH, 'utf8'));
      const wallet = ethers.Wallet.createRandom();
      const methodsCalled = [];

      const rpcServer = http.createServer(async (req, res) => {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const batch = Array.isArray(body) ? body : [body];
        const replies = batch.map((r) => {
          methodsCalled.push(r.method);
          let result = null;
          if (r.method === 'eth_chainId') result = '0x539';
          else if (r.method === 'net_version') result = '1337';
          return { jsonrpc: '2.0', id: r.id, result };
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(Array.isArray(body) ? replies : replies[0]));
      });

      const tmpContract = path.join(os.tmpdir(), `cg-hist-guard-${Date.now()}.json`);
      fs.writeFileSync(tmpContract, JSON.stringify({ address: HISTORICAL_CONTRACT_ADDRESS, abi: artifact.abi }));
      const prevRpc = process.env.BLOCKCHAIN_RPC;
      const prevContract = process.env.DEPLOYED_CONTRACT_PATH;
      const prevPriv = process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY;

      try {
        await new Promise((resolve) => rpcServer.listen(0, '127.0.0.1', resolve));
        process.env.BLOCKCHAIN_RPC = `http://127.0.0.1:${rpcServer.address().port}`;
        process.env.DEPLOYED_CONTRACT_PATH = tmpContract;
        process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY = wallet.privateKey;
        resetHistoricalSnapshotForTests();
        resetBlockchainCacheForTests();

        await assert.rejects(
          () => addEvidenceOnChain('CASE-LIVE-GUARD', 'b'.repeat(64)),
          /archived historical Ganache contract address/i
        );
        assert.equal(methodsCalled.includes('eth_sendRawTransaction'), false, 'Must reject BEFORE sending transaction');
      } finally {
        rpcServer.closeAllConnections?.();
        await new Promise((resolve) => rpcServer.close(resolve));
        fs.rmSync(tmpContract, { force: true });
        if (prevRpc === undefined) delete process.env.BLOCKCHAIN_RPC;
        else process.env.BLOCKCHAIN_RPC = prevRpc;
        if (prevContract === undefined) delete process.env.DEPLOYED_CONTRACT_PATH;
        else process.env.DEPLOYED_CONTRACT_PATH = prevContract;
        if (prevPriv === undefined) delete process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY;
        else process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY = prevPriv;
        resetBlockchainCacheForTests();
      }
    });
  });

  describe('5. HTTP 504 timeout preservation & sanitized 500 error handling on evidence routes', () => {
    it('returns HTTP 504 on StorageTimeoutError without leaking secrets/details, and sanitized 500 on unexpected errors', async () => {
      const db = installInMemoryMongoose();
      const prevEnv = {
        NODE_ENV: process.env.NODE_ENV,
        JWT_SECRET: process.env.JWT_SECRET,
        ENCRYPTION_KEY: process.env.ENCRYPTION_KEY,
        API_RATE_LIMIT_MAX: process.env.API_RATE_LIMIT_MAX,
        UPLOAD_RATE_LIMIT_MAX: process.env.UPLOAD_RATE_LIMIT_MAX,
      };
      process.env.NODE_ENV = 'production';
      process.env.JWT_SECRET = 'test_jwt_for_http_504_route_000111222';
      process.env.ENCRYPTION_KEY = TEST_KEY;
      process.env.API_RATE_LIMIT_MAX = '10000';
      process.env.UPLOAD_RATE_LIMIT_MAX = '10000';

      let storageBehavior = 'timeout'; // 'timeout' | 'unexpected_secret_err'
      const mockStorage = {
        async uploadFileStream() {
          if (storageBehavior === 'timeout') {
            throw new StorageTimeoutError('https://internal-secret-supabase.local timed out after 100ms');
          }
          throw new Error('Unhandled upstream token=SUPERSECRET_TOKEN at https://internal.local');
        },
        async downloadObjectStream() {
          if (storageBehavior === 'timeout') {
            throw new StorageTimeoutError('https://internal-secret-supabase.local timed out after 100ms');
          }
          throw new Error('Unhandled upstream token=SUPERSECRET_TOKEN at https://internal.local');
        },
        async deleteObject() {},
      };

      const app = createApp({ evidenceDeps: { storageProvider: mockStorage } });
      const routeServer = http.createServer(app);
      await new Promise((resolve) => routeServer.listen(0, '127.0.0.1', resolve));
      const routeUrl = `http://127.0.0.1:${routeServer.address().port}`;

      try {
        const officer = await User.create({
          name: 'Officer Timeout',
          email: 'timeout@cg.test',
          password: 'h',
          position: 'Police',
          role: 'Investigating Officer',
        });
        const token = jwt.sign(
          { id: String(officer._id), position: 'Police', role: 'Investigating Officer', name: officer.name },
          process.env.JWT_SECRET
        );
        await Case.create({
          caseId: 'CASE-504-1',
          name: 'Timeout Test Case',
          status: 'Active',
          allottedTo: ['Officer Timeout'],
        });
        const ev = await Evidence.create({
          caseId: 'CASE-504-1',
          category: 'FIR Copy',
          fileName: 'doc.pdf',
          fileHash: 'a'.repeat(64),
          uploadedBy: officer._id,
          filePath: 'uploads/doc.enc',
          storageKey: 'uploads/doc.enc',
          fileSize: 64,
          iv: '0'.repeat(32),
        });

        // 1. StorageTimeoutError -> HTTP 504, sanitized in production
        storageBehavior = 'timeout';
        for (const ep of [`/api/evidence/download/${ev._id}`, `/api/evidence/view/${ev._id}`]) {
          const res = await fetch(`${routeUrl}${ep}`, { headers: { Authorization: `Bearer ${token}` } });
          assert.equal(res.status, 504);
          const body = await res.json();
          assert.equal(body.error, 'Storage request timed out');
          assert.equal(body.details, undefined);
          assert.equal(JSON.stringify(body).includes('internal-secret-supabase'), false);
        }

        const timeoutForm = new FormData();
        timeoutForm.append('caseId', 'CASE-504-1');
        timeoutForm.append('category', 'FIR Copy');
        timeoutForm.append('file', new Blob(['timeout'], { type: 'text/plain' }), 't.txt');
        const up504 = await fetch(`${routeUrl}/api/evidence/upload`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}` },
          body: timeoutForm,
        });
        assert.equal(up504.status, 504);
        const upBody504 = await up504.json();
        assert.equal(upBody504.details, undefined);

        // 2. Unexpected internal error -> sanitized HTTP 500 without leaking secrets or URLs
        storageBehavior = 'unexpected_secret_err';
        const dl500 = await fetch(`${routeUrl}/api/evidence/download/${ev._id}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        assert.equal(dl500.status, 500);
        const body500 = await dl500.json();
        assert.equal(body500.error, 'Failed to download evidence');
        assert.equal(body500.details, undefined);
        assert.equal(JSON.stringify(body500).includes('SUPERSECRET_TOKEN'), false);
      } finally {
        routeServer.closeAllConnections?.();
        await new Promise((resolve) => routeServer.close(resolve));
        db.restore();
        for (const [k, v] of Object.entries(prevEnv)) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
      }
    });
  });
});
