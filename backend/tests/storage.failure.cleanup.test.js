import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { installInMemoryMongoose } from './helpers/mockDb.js';
import { createApp } from '../src/app.js';
import User from '../src/models/User.js';
import Case from '../src/models/Case.js';
import Evidence from '../src/models/Evidence.js';
import { StorageNotFoundError } from '../src/services/storage.js';

const TEST_JWT_SECRET = 'test_jwt_secret_for_cleanup_tests_000111222';
const TEST_ENCRYPTION_KEY = '00112233445566778899aabbccddeeff';
const TEMP_UPLOADS_DIR = path.join(os.tmpdir(), 'chainguard-uploads');

function listTempFiles() {
  if (!fs.existsSync(TEMP_UPLOADS_DIR)) return [];
  return fs.readdirSync(TEMP_UPLOADS_DIR);
}

describe('Storage failures and temporary-file cleanup', () => {
  let db;
  let server;
  let baseUrl;
  let savedEnv;
  let officerToken;
  let officerUser;
  let forensicToken;
  let activeTransfers = 0;
  let deletedKeys = [];
  let storageMode = 'ok'; // 'ok' | 'upload_fail' | 'download_404' | 'download_500'

  const controllableStorage = {
    getActiveTransfers: () => activeTransfers,
    async uploadFileStream(key, filePath) {
      activeTransfers += 1;
      try {
        if (storageMode === 'upload_fail') {
          const err = new Error('Simulated Supabase 503 outage');
          err.statusCode = 503;
          throw err;
        }
        const buf = fs.readFileSync(filePath);
        return { key, sizeBytes: buf.length };
      } finally {
        activeTransfers -= 1;
      }
    },
    async downloadObjectStream() {
      activeTransfers += 1;
      try {
        if (storageMode === 'download_404') {
          throw new StorageNotFoundError();
        }
        if (storageMode === 'download_500') {
          const err = new Error('Simulated Supabase 500 stream failure');
          err.statusCode = 500;
          throw err;
        }
        throw new StorageNotFoundError();
      } finally {
        activeTransfers -= 1;
      }
    },
    async deleteObject(key) {
      deletedKeys.push(key);
    },
  };

  before(async () => {
    savedEnv = {
      JWT_SECRET: process.env.JWT_SECRET,
      ENCRYPTION_KEY: process.env.ENCRYPTION_KEY,
      API_RATE_LIMIT_MAX: process.env.API_RATE_LIMIT_MAX,
      UPLOAD_RATE_LIMIT_MAX: process.env.UPLOAD_RATE_LIMIT_MAX,
    };
    process.env.JWT_SECRET = TEST_JWT_SECRET;
    process.env.ENCRYPTION_KEY = TEST_ENCRYPTION_KEY;
    process.env.API_RATE_LIMIT_MAX = '10000';
    process.env.UPLOAD_RATE_LIMIT_MAX = '10000';

    db = installInMemoryMongoose();
    const app = createApp({
      evidenceDeps: {
        storageProvider: controllableStorage,
        blockchain: {
          addEvidenceOnChain: async () => null,
          verifyEvidenceOnChain: async () => false,
          getEvidenceInfoOnChain: async () => ['CASE-CLN-1', '0'.repeat(64), '0x00', 1790000000],
          logCustodyOnChain: async () => null,
          getContractAddress: async () => '0x00',
          getCustodyLogFromChain: async () => [],
        },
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
    storageMode = 'ok';
    deletedKeys = [];
    for (const f of listTempFiles()) {
      fs.rmSync(path.join(TEMP_UPLOADS_DIR, f), { force: true });
    }

    officerUser = await User.create({
      name: 'Officer Cleanup',
      email: 'cleanup@cg.test',
      password: 'h',
      position: 'Police',
      role: 'Investigating Officer',
    });
    const forensicUser = await User.create({
      name: 'Forensic Cleanup',
      email: 'fcleanup@cg.test',
      password: 'h',
      position: 'Forensic',
      role: 'Forensic Expert',
    });

    officerToken = jwt.sign(
      { id: String(officerUser._id), position: 'Police', role: 'Investigating Officer', name: officerUser.name },
      TEST_JWT_SECRET
    );
    forensicToken = jwt.sign(
      { id: String(forensicUser._id), position: 'Forensic', role: 'Forensic Expert', name: forensicUser.name },
      TEST_JWT_SECRET
    );

    await Case.create({
      caseId: 'CASE-CLN-1',
      name: 'Cleanup Active',
      status: 'Active',
      allottedTo: ['Officer Cleanup', 'Forensic Cleanup'],
    });
    await Case.create({
      caseId: 'CASE-CLN-CLOSED',
      name: 'Cleanup Closed',
      status: 'Closed',
      allottedTo: ['Officer Cleanup'],
    });
  });

  it('cleans up temp plaintext and encrypted files when storage upload fails', async () => {
    storageMode = 'upload_fail';
    const form = new FormData();
    form.append('caseId', 'CASE-CLN-1');
    form.append('category', 'FIR Copy');
    form.append('file', new Blob(['secret evidence bytes'], { type: 'text/plain' }), 'fail.txt');

    const res = await fetch(`${baseUrl}/api/evidence/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${officerToken}` },
      body: form,
    });

    assert.equal(res.status, 500);
    assert.equal(activeTransfers, 0);
    // Allow close/finish cleanup callbacks a tick to settle
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(listTempFiles(), []);
  });

  it('rolls back uploaded object and cleans up temp files if DB creation fails after storage upload', async () => {
    storageMode = 'ok';
    const origCreate = Evidence.create;
    Evidence.create = async () => {
      throw new Error('Simulated Atlas write failure');
    };

    try {
      const form = new FormData();
      form.append('caseId', 'CASE-CLN-1');
      form.append('category', 'FIR Copy');
      form.append('file', new Blob(['rollback bytes'], { type: 'text/plain' }), 'rollback.txt');

      const res = await fetch(`${baseUrl}/api/evidence/upload`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${officerToken}` },
        body: form,
      });

      assert.equal(res.status, 500);
      assert.equal(deletedKeys.length, 1);
      await new Promise((r) => setTimeout(r, 30));
      assert.deepEqual(listTempFiles(), []);
    } finally {
      Evidence.create = origCreate;
    }
  });

  it('cleans up Multer temp files when checkCaseAllotment or Forensic category check rejects', async () => {
    // 1. Closed case rejection in checkCaseAllotment middleware
    const closedForm = new FormData();
    closedForm.append('caseId', 'CASE-CLN-CLOSED');
    closedForm.append('category', 'FIR Copy');
    closedForm.append('file', new Blob(['closed case upload'], { type: 'text/plain' }), 'closed.txt');

    const resClosed = await fetch(`${baseUrl}/api/evidence/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${officerToken}` },
      body: closedForm,
    });
    assert.equal(resClosed.status, 403);

    // 2. Non-existent case rejection in checkCaseAllotment middleware
    const missingForm = new FormData();
    missingForm.append('caseId', 'CASE-DOES-NOT-EXIST');
    missingForm.append('category', 'FIR Copy');
    missingForm.append('file', new Blob(['missing case upload'], { type: 'text/plain' }), 'missing.txt');

    const resMissing = await fetch(`${baseUrl}/api/evidence/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${officerToken}` },
      body: missingForm,
    });
    assert.equal(resMissing.status, 404);

    // 3. Forensic category rejection
    const forensicForm = new FormData();
    forensicForm.append('caseId', 'CASE-CLN-1');
    forensicForm.append('category', 'FIR Copy');
    forensicForm.append('file', new Blob(['forensic disallowed'], { type: 'text/plain' }), 'forensic.txt');

    const resForensic = await fetch(`${baseUrl}/api/evidence/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${forensicToken}` },
      body: forensicForm,
    });
    assert.equal(resForensic.status, 403);

    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(listTempFiles(), []);
  });

  it('handles missing/failing storage objects gracefully on download, view, and verify', async () => {
    const ev = await Evidence.create({
      caseId: 'CASE-CLN-1',
      category: 'FIR Copy',
      fileName: 'missing_in_cloud.pdf',
      fileHash: 'a'.repeat(64),
      uploadedBy: officerUser._id,
      filePath: 'uploads/missing.enc',
      storageKey: 'uploads/missing.enc',
      storageProvider: 'supabase',
      fileSize: 100,
      iv: crypto.randomBytes(16).toString('hex'),
      blockchainEvidenceId: 1,
      blockchainMode: 'live',
      status: 'verified',
    });

    storageMode = 'download_404';
    const dl404 = await fetch(`${baseUrl}/api/evidence/download/${ev._id}`, {
      headers: { Authorization: `Bearer ${officerToken}` },
    });
    assert.equal(dl404.status, 404);

    const view404 = await fetch(`${baseUrl}/api/evidence/view/${ev._id}`, {
      headers: { Authorization: `Bearer ${officerToken}` },
    });
    assert.equal(view404.status, 404);

    const verify404 = await fetch(`${baseUrl}/api/evidence/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${officerToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ evidenceDbId: String(ev._id) }),
    });
    assert.equal(verify404.status, 200);
    const verifyBody404 = await verify404.json();
    assert.equal(verifyBody404.match, false);
    assert.equal(verifyBody404.verificationStatus, 'missing_file');
    assert.equal(verifyBody404.currentHash, 'FILE_MISSING');

    storageMode = 'download_500';
    const dl500 = await fetch(`${baseUrl}/api/evidence/download/${ev._id}`, {
      headers: { Authorization: `Bearer ${officerToken}` },
    });
    assert.equal(dl500.status, 500);

    const verify500 = await fetch(`${baseUrl}/api/evidence/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${officerToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ evidenceDbId: String(ev._id) }),
    });
    assert.equal(verify500.status, 503);
    const verifyBody500 = await verify500.json();
    assert.equal(verifyBody500.storageUnavailable, true);
    assert.equal(verifyBody500.match, undefined);
    assert.equal(activeTransfers, 0);
  });
});
