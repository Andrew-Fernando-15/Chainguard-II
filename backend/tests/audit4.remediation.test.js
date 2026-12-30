import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { Readable } from 'stream';
import { pipeline } from 'stream/promises';
import { fileURLToPath } from 'url';
import jwt from 'jsonwebtoken';
import { createApp } from '../src/app.js';
import { installInMemoryMongoose } from './helpers/mockDb.js';
import User from '../src/models/User.js';
import Case from '../src/models/Case.js';
import Evidence from '../src/models/Evidence.js';
import { createEncryptStreamWithKey } from '../src/utils/crypto.js';
import { StorageNotFoundError, StorageTimeoutError } from '../src/services/storage.js';
import {
  clearStoredSession,
  persistStoredSession,
  readStoredSession,
  TOKEN_STORAGE_KEY,
  USER_STORAGE_KEY,
} from '../../chainguard/src/utils/authStorage.js';
import { createUnauthorizedCoordinator } from '../../chainguard/src/utils/authSession.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TEST_KEY = 'e0f1a2b3c4d5e6f708192a3b4c5d6e7f';
const TEST_JWT_SECRET = 'test_jwt_for_audit4_remediation_000111';

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function createMemoryWebStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem(k) {
      return map.has(k) ? map.get(k) : null;
    },
    setItem(k, v) {
      map.set(k, String(v));
    },
    removeItem(k) {
      map.delete(k);
    },
  };
}

describe('Audit #4 Low-Severity Remediation Suite', () => {
  describe('Finding 1 — AuthContext localStorage startup safety', () => {
    it('restores valid session and clears malformed/corrupt localStorage session cleanly without crashing', () => {
      const validStore = createMemoryWebStorage();
      persistStoredSession(validStore, { id: 'u1', name: 'Officer A', role: 'Investigating Officer' }, 'jwt.token.value');
      const restored = readStoredSession(validStore);
      assert.equal(restored.token, 'jwt.token.value');
      assert.equal(restored.user.name, 'Officer A');
      assert.equal(restored.clearedCorrupt, false);

      // Corrupted / malformed user JSON or missing fields must clear storage and return unauthenticated
      for (const badInit of [
        { [TOKEN_STORAGE_KEY]: 'jwt.token', [USER_STORAGE_KEY]: '{BROKEN_JSON' },
        { [TOKEN_STORAGE_KEY]: 'jwt.token', [USER_STORAGE_KEY]: 'null' },
        { [TOKEN_STORAGE_KEY]: 'jwt.token', [USER_STORAGE_KEY]: '[]' },
        { [TOKEN_STORAGE_KEY]: 'jwt.token', [USER_STORAGE_KEY]: '{}' },
        { [TOKEN_STORAGE_KEY]: '   ', [USER_STORAGE_KEY]: JSON.stringify({ name: 'Officer A' }) },
        { [TOKEN_STORAGE_KEY]: 'jwt.token' },
      ]) {
        const s = createMemoryWebStorage(badInit);
        const res = readStoredSession(s);
        assert.equal(res.token, null);
        assert.equal(res.user, null);
        assert.equal(res.clearedCorrupt, true);
        assert.equal(s.getItem(TOKEN_STORAGE_KEY), null);
        assert.equal(s.getItem(USER_STORAGE_KEY), null);
      }

      clearStoredSession(validStore);
      assert.equal(validStore.getItem(TOKEN_STORAGE_KEY), null);
      assert.equal(validStore.getItem(USER_STORAGE_KEY), null);

      const authCtxSrc = fs.readFileSync(
        path.resolve(__dirname, '../../chainguard/src/context/AuthContext.jsx'),
        'utf8'
      );
      assert.ok(authCtxSrc.includes('readStoredSession'));
      assert.ok(authCtxSrc.includes('clearStoredSession'));
      assert.ok(authCtxSrc.includes('setUnauthorizedHandler'));
    });
  });

  describe('Finding 2 — Evidence /verify distinguishes mismatch, missing file, timeout, and internal storage error', () => {
    let db;
    let server;
    let baseUrl;
    let savedEnv;
    let officerUser;
    let officerToken;
    let activeTransfers = 0;
    let storageMode = 'match'; // 'match' | 'tampered' | 'missing' | 'timeout_open' | 'timeout_stream' | 'storage_503' | 'stream_reset'
    const objectStore = new Map();

    const mockStorage = {
      getActiveTransfers: () => activeTransfers,
      async downloadObjectStream(key) {
        activeTransfers += 1;
        try {
          if (storageMode === 'missing') {
            throw new StorageNotFoundError();
          }
          if (storageMode === 'timeout_open') {
            throw new StorageTimeoutError('Simulated Supabase timeout before stream');
          }
          if (storageMode === 'storage_503') {
            const err = new Error('Simulated Supabase 503 outage');
            err.statusCode = 503;
            throw err;
          }
        } catch (err) {
          activeTransfers = Math.max(0, activeTransfers - 1);
          throw err;
        }

        let released = false;
        const releaseOnce = () => {
          if (!released) {
            released = true;
            activeTransfers = Math.max(0, activeTransfers - 1);
          }
        };

        if (storageMode === 'timeout_stream') {
          let emitted = false;
          const s = new Readable({
            read() {
              if (emitted) return;
              emitted = true;
              this.push(Buffer.from('partial'));
              process.nextTick(() => this.destroy(new StorageTimeoutError('Mid-stream timeout')));
            },
          });
          s.once('end', releaseOnce);
          s.once('close', releaseOnce);
          s.once('error', releaseOnce);
          return s;
        }

        if (storageMode === 'stream_reset') {
          let emitted = false;
          const s = new Readable({
            read() {
              if (emitted) return;
              emitted = true;
              this.push(Buffer.from('partial'));
              const err = Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' });
              process.nextTick(() => this.destroy(err));
            },
          });
          s.once('end', releaseOnce);
          s.once('close', releaseOnce);
          s.once('error', releaseOnce);
          return s;
        }

        const buf = objectStore.get(key);
        const s = Readable.from([buf]);
        s.once('end', releaseOnce);
        s.once('close', releaseOnce);
        s.once('error', releaseOnce);
        return s;
      },
    };

    before(async () => {
      savedEnv = {
        JWT_SECRET: process.env.JWT_SECRET,
        ENCRYPTION_KEY: process.env.ENCRYPTION_KEY,
        API_RATE_LIMIT_MAX: process.env.API_RATE_LIMIT_MAX,
      };
      process.env.JWT_SECRET = TEST_JWT_SECRET;
      process.env.ENCRYPTION_KEY = TEST_KEY;
      process.env.API_RATE_LIMIT_MAX = '10000';

      db = installInMemoryMongoose();
      const app = createApp({
        evidenceDeps: {
          storageProvider: mockStorage,
        },
      });
      server = http.createServer(app);
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      baseUrl = `http://127.0.0.1:${server.address().port}`;
    });

    after(async () => {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
      db.restore();
      for (const [k, v] of Object.entries(savedEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    });

    beforeEach(async () => {
      db.reset();
      objectStore.clear();
      activeTransfers = 0;
      storageMode = 'match';

      officerUser = await User.create({
        name: 'Inspector Verify',
        email: 'verify@cg.test',
        password: 'h',
        position: 'Police',
        role: 'Investigating Officer',
      });
      officerToken = jwt.sign(
        { id: String(officerUser._id), position: 'Police', role: 'Investigating Officer', name: officerUser.name },
        TEST_JWT_SECRET
      );
      await Case.create({
        caseId: 'CASE-10239',
        name: 'Verify Case',
        status: 'Active',
        allottedTo: ['Inspector Verify'],
      });
    });

    it('preserves verified/hash_mismatch/missing_file states and returns 504/503 without false match:false on storage failures', async () => {
      // Genuine encrypted object for historical ID #44? Use tampered vs matching hash via live-like or snapshot ID #44
      const plain = Buffer.from('tampered-test-bytes');
      const ivHex = crypto.randomBytes(16).toString('hex');
      const encChunks = [];
      await pipeline(
        Readable.from([plain]),
        createEncryptStreamWithKey(Buffer.from(TEST_KEY, 'utf8'), ivHex),
        async (s) => { for await (const c of s) encChunks.push(c); }
      );
      objectStore.set('uploads/ver.enc', Buffer.concat(encChunks));

      const ev = await Evidence.create({
        caseId: 'CASE-10239',
        category: 'Crime Scene Photos',
        fileName: 'evidence.jpeg',
        fileHash: sha256(plain),
        uploadedBy: officerUser._id,
        filePath: 'uploads/ver.enc',
        storageKey: 'uploads/ver.enc',
        fileSize: plain.length,
        iv: ivHex,
        blockchainEvidenceId: 44,
        blockchainMode: 'historical_snapshot',
      });

      // 1. Genuine integrity mismatch (plaintext differs from snapshot #44 hash) -> 200 hash_mismatch
      storageMode = 'tampered';
      const mismatchRes = await fetch(`${baseUrl}/api/evidence/verify`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${officerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ evidenceDbId: String(ev._id) }),
      });
      assert.equal(mismatchRes.status, 200);
      const mismatchBody = await mismatchRes.json();
      assert.equal(mismatchBody.match, false);
      assert.equal(mismatchBody.verificationStatus, 'hash_mismatch');
      assert.equal(mismatchBody.currentHash, sha256(plain));
      assert.equal(activeTransfers, 0);

      // 2. Missing file -> 200 missing_file with FILE_MISSING (distinct from hash_mismatch)
      storageMode = 'missing';
      const missingRes = await fetch(`${baseUrl}/api/evidence/verify`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${officerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ evidenceDbId: String(ev._id) }),
      });
      assert.equal(missingRes.status, 200);
      const missingBody = await missingRes.json();
      assert.equal(missingBody.match, false);
      assert.equal(missingBody.verificationStatus, 'missing_file');
      assert.equal(missingBody.currentHash, 'FILE_MISSING');
      assert.equal(activeTransfers, 0);

      // 3. Storage timeouts (open + mid-stream) -> 504 with storageUnavailable: true (NO match:false!)
      for (const modeName of ['timeout_open', 'timeout_stream']) {
        storageMode = modeName;
        const tRes = await fetch(`${baseUrl}/api/evidence/verify`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${officerToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ evidenceDbId: String(ev._id) }),
        });
        assert.equal(tRes.status, 504, `Expected 504 for ${modeName}`);
        const tBody = await tRes.json();
        assert.equal(tBody.storageUnavailable, true);
        assert.equal(tBody.match, undefined);
        assert.equal(activeTransfers, 0);
      }

      // 4. Internal storage outage (503) & upstream ECONNRESET -> 503 with storageUnavailable: true (NO match:false!)
      for (const modeName of ['storage_503', 'stream_reset']) {
        storageMode = modeName;
        const eRes = await fetch(`${baseUrl}/api/evidence/verify`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${officerToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ evidenceDbId: String(ev._id) }),
        });
        assert.equal(eRes.status, 503, `Expected 503 for ${modeName}`);
        const eBody = await eRes.json();
        assert.equal(eBody.storageUnavailable, true);
        assert.equal(eBody.match, undefined);
        assert.equal(activeTransfers, 0);
      }

      // Frontend BlockchainVerification.jsx renders separate storage error & missing-file states
      const verifyPageSrc = fs.readFileSync(
        path.resolve(__dirname, '../../chainguard/src/pages/BlockchainVerification.jsx'),
        'utf8'
      );
      assert.ok(verifyPageSrc.includes('Storage Unavailable'));
      assert.ok(verifyPageSrc.includes('Encrypted Evidence Object Missing in Storage'));
      assert.ok(verifyPageSrc.includes('storageUnavailable'));
    });
  });

  describe('Finding 3 — Consistent HTTP 401 expired-session coordinator', () => {
    it('deduplicates concurrent 401 responses, avoids /login loops and /auth/login interception, and preserves other errors', async () => {
      const coord = createUnauthorizedCoordinator();
      let handlerCalls = 0;
      const store = createMemoryWebStorage({ [TOKEN_STORAGE_KEY]: 'expired.jwt' });

      coord.setHandler(() => {
        handlerCalls += 1;
        store.removeItem(TOKEN_STORAGE_KEY);
      });

      // Concurrent 401s on protected endpoints trigger handler only ONCE
      assert.equal(coord.handleError({ response: { status: 401 }, config: { url: '/evidence' } }, { currentPath: '/dashboard', storage: store }), true);
      assert.equal(coord.handleError({ response: { status: 401 }, config: { url: '/cases' } }, { currentPath: '/dashboard', storage: store }), true);
      assert.equal(coord.handleError({ response: { status: 401 }, config: { url: '/ai/anomalies' } }, { currentPath: '/dashboard', storage: store }), true);
      assert.equal(handlerCalls, 1);

      // Flush microtask reset
      await new Promise((r) => queueMicrotask(r));

      // 401 from /auth/login MUST NOT trigger session expiry handler
      assert.equal(coord.handleError({ response: { status: 401 }, config: { url: '/auth/login' } }, { currentPath: '/login', storage: store }), false);
      assert.equal(handlerCalls, 1);

      // Non-401 HTTP errors (400, 403, 404, 409, 500, 503, 504) MUST NOT trigger logout
      for (const status of [400, 403, 404, 409, 500, 503, 504]) {
        assert.equal(
          coord.handleError({ response: { status }, config: { url: '/evidence/verify' } }, { currentPath: '/verify', storage: store }),
          false
        );
      }
      assert.equal(handlerCalls, 1);

      // Fallback mode without handler: clears storage and redirects unless already unauthenticated on /login
      coord.setHandler(null);
      const redirects = [];
      const fallbackStore = createMemoryWebStorage({ [TOKEN_STORAGE_KEY]: 'old.jwt', [USER_STORAGE_KEY]: '{"name":"A"}' });
      coord.handleError(
        { response: { status: 401 }, config: { url: '/cases' } },
        { currentPath: '/cases', storage: fallbackStore, redirectFallback: (p) => redirects.push(p) }
      );
      assert.equal(fallbackStore.getItem(TOKEN_STORAGE_KEY), null);
      assert.deepEqual(redirects, ['/login']);

      await new Promise((r) => queueMicrotask(r));
      // Already unauthenticated on /login -> no redirect loop!
      coord.handleError(
        { response: { status: 401 }, config: { url: '/cases' } },
        { currentPath: '/login', storage: fallbackStore, redirectFallback: (p) => redirects.push(p) }
      );
      assert.deepEqual(redirects, ['/login']);

      const apiSrc = fs.readFileSync(path.resolve(__dirname, '../../chainguard/src/services/api.js'), 'utf8');
      assert.ok(apiSrc.includes('client.interceptors.response.use'));
      assert.ok(apiSrc.includes('createUnauthorizedCoordinator'));
    });
  });
});
