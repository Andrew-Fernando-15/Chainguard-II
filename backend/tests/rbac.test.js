import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';

// Ephemeral test-only credentials (never persisted or printed)
process.env.JWT_SECRET = 'ephemeral-unit-test-jwt-secret-value-0001';
process.env.ENCRYPTION_KEY = 'ephemeral-test-32-byte-key-00001';

import { createApp } from '../src/app.js';
import User from '../src/models/User.js';
import Case from '../src/models/Case.js';
import Evidence from '../src/models/Evidence.js';
import AccessLog from '../src/models/AccessLog.js';
import { createEncryptStreamWithKey } from '../src/utils/crypto.js';
import { initHistoricalSnapshot, resetHistoricalSnapshotForTests } from '../src/services/historicalChain.js';

function makeQueryResult(val) {
  const obj = {
    select() { return obj; },
    populate() { return obj; },
    sort() { return obj; },
    lean() { return Promise.resolve(val); },
    then(resolve, reject) { return Promise.resolve(val).then(resolve, reject); },
  };
  return obj;
}

test('RBAC, authorization-before-storage, forensic restrictions, closed-case locks, and upload rollback', async () => {
  resetHistoricalSnapshotForTests();
  initHistoricalSnapshot(path.resolve('src/data/historical-snapshot'));

  const users = [
    { _id: new mongoose.Types.ObjectId(), name: 'Rahul Sharma', position: 'Police', role: 'Investigating Officer' },
    { _id: new mongoose.Types.ObjectId(), name: 'Priya Nair', position: 'Police', role: 'Normal Officer' },
    { _id: new mongoose.Types.ObjectId(), name: 'Aisha Khan', position: 'Forensic', role: 'Forensic Expert' },
    { _id: new mongoose.Types.ObjectId(), name: 'Suresh Verma', position: 'Judge', role: 'Judge' },
    { _id: new mongoose.Types.ObjectId(), name: 'Vikram Singh', position: 'CBI', role: 'CBI Officer' },
    { _id: new mongoose.Types.ObjectId(), name: 'Neha Kapoor', position: 'Investigator', role: 'Normal Officer' },
  ];

  const cases = [
    { _id: new mongoose.Types.ObjectId(), caseId: 'CASE-10231', name: 'Cyber Fraud', status: 'Active', allottedTo: ['Rahul Sharma'], folders: [] },
    { _id: new mongoose.Types.ObjectId(), caseId: 'CASE-10233', name: 'Arson Closed', status: 'Closed', allottedTo: ['Rahul Sharma'], folders: [] },
    { _id: new mongoose.Types.ObjectId(), caseId: 'CASE-10235', name: 'Hit and Run', status: 'Pending', allottedTo: ['Priya Nair', 'Aisha Khan'], folders: [] },
    { _id: new mongoose.Types.ObjectId(), caseId: 'CASE-10244', name: 'Burglaries', status: 'Active', allottedTo: ['Aisha Khan'], folders: [] },
  ];

  const storageMap = new Map();
  let storageDownloadCalls = 0;
  let storageDeleteCalls = 0;
  const deletedKeys = [];

  const mockStorage = {
    async uploadFileStream(key, filePath) {
      storageMap.set(key, fs.readFileSync(filePath));
      return { key };
    },
    async downloadObjectStream(key) {
      storageDownloadCalls += 1;
      if (!storageMap.has(key)) {
        const err = new Error('Not found');
        err.statusCode = 404;
        throw err;
      }
      return Readable.from(storageMap.get(key));
    },
    async objectExists(key) {
      return storageMap.has(key);
    },
    async deleteObject(key) {
      storageDeleteCalls += 1;
      deletedKeys.push(key);
      storageMap.delete(key);
    },
  };

  // Pre-seed 3 encrypted evidence items covering CASE-10231, CASE-10235, CASE-10244
  const keyBuf = Buffer.from(process.env.ENCRYPTION_KEY, 'utf8');
  const snapInfo44 = JSON.parse(fs.readFileSync(path.resolve('src/data/historical-snapshot/historical-evidence-snapshot.json'), 'utf8'))
    .records.find((r) => r.evidenceId === 44);

  async function seedFixture(caseId, fileName, contentStr, chainId = null, customHash = null) {
    const plain = Buffer.from(contentStr);
    const iv = crypto.randomBytes(16).toString('hex');
    const chunks = [];
    const cipher = createEncryptStreamWithKey(keyBuf, iv);
    cipher.on('data', (c) => chunks.push(c));
    await new Promise((resolve, reject) => {
      cipher.on('end', resolve);
      cipher.on('error', reject);
      cipher.end(plain);
    });
    const key = `uploads/${Date.now()}_${iv}.enc`;
    storageMap.set(key, Buffer.concat(chunks));
    return {
      _id: new mongoose.Types.ObjectId(),
      caseId,
      folder: 'Root',
      category: 'Medical Report',
      fileName,
      fileHash: customHash || crypto.createHash('sha256').update(plain).digest('hex'),
      uploadedBy: users[0]._id,
      filePath: key,
      storageKey: key,
      storageProvider: 'supabase',
      fileSize: plain.length,
      iv,
      blockchainEvidenceId: chainId,
      blockchainMode: chainId != null ? 'historical_snapshot' : 'none',
      blockchainTxId: chainId != null ? '0x' + 'a'.repeat(64) : null,
      createdAt: new Date(),
    };
  }

  const ev10231 = await seedFixture('CASE-10231', 'cdr.pdf', 'CASE-10231 PDF bytes', 46);
  const ev10235 = await seedFixture('CASE-10235', 'med.pdf', 'CASE-10235 PDF bytes', 70);
  const ev10244 = await seedFixture('CASE-10244', 'wit.pdf', 'CASE-10244 PDF bytes', 44, snapInfo44.fileHash);
  const evMissingBlob = {
    _id: new mongoose.Types.ObjectId(),
    caseId: 'CASE-10231',
    fileName: 'missing.pdf',
    fileHash: '0'.repeat(64),
    filePath: 'uploads/nonexistent.enc',
    storageKey: 'uploads/nonexistent.enc',
    fileSize: 10,
    iv: '0'.repeat(32),
  };

  const evidences = [ev10231, ev10235, ev10244, evMissingBlob];
  const accessLogs = [];
  let failNextEvidenceCreate = false;

  // Stub Mongoose model methods in memory (no DB connection)
  const originals = {
    UserFindById: User.findById,
    CaseFind: Case.find,
    CaseFindOne: Case.findOne,
    CaseFindById: Case.findById,
    EvidenceFind: Evidence.find,
    EvidenceFindById: Evidence.findById,
    EvidenceCreate: Evidence.create,
    AccessLogCreate: AccessLog.create,
    AccessLogFindOne: AccessLog.findOne,
    AccessLogCountDocuments: AccessLog.countDocuments,
  };

  User.findById = (id) => makeQueryResult(users.find((u) => String(u._id) === String(id)) || null);
  Case.find = (q = {}) => {
    let res = cases;
    if (q.allottedTo) res = res.filter((c) => c.allottedTo.includes(q.allottedTo));
    if (q.caseId?.$in) res = res.filter((c) => q.caseId.$in.includes(c.caseId));
    return makeQueryResult(res);
  };
  Case.findOne = (q = {}) => makeQueryResult(cases.find((c) => c.caseId === q.caseId) || null);
  Case.findById = (id) => makeQueryResult(cases.find((c) => String(c._id) === String(id)) || null);
  Evidence.find = (q = {}) => {
    let res = evidences;
    if (q.caseId?.$in) res = res.filter((e) => q.caseId.$in.includes(e.caseId));
    else if (typeof q.caseId === 'string') res = res.filter((e) => e.caseId === q.caseId);
    return makeQueryResult(res);
  };
  Evidence.findById = (id) => makeQueryResult(evidences.find((e) => String(e._id) === String(id)) || null);
  Evidence.create = async (doc) => {
    if (failNextEvidenceCreate) {
      failNextEvidenceCreate = false;
      throw new Error('Simulated DB create failure');
    }
    const created = { ...doc, _id: new mongoose.Types.ObjectId(), createdAt: new Date(), save: async () => {} };
    evidences.push(created);
    return created;
  };
  AccessLog.create = async (doc) => {
    const entry = { ...doc, _id: new mongoose.Types.ObjectId(), createdAt: new Date() };
    accessLogs.push(entry);
    return entry;
  };
  AccessLog.findOne = () => makeQueryResult(null);
  AccessLog.countDocuments = async () => 0;

  const app = createApp({
    evidenceDeps: {
      storageProvider: mockStorage,
    },
  });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}/api`;

  const tokenFor = (name) => {
    const u = users.find((x) => x.name === name);
    return jwt.sign({ id: String(u._id), position: u.position, role: u.role, name: u.name }, process.env.JWT_SECRET, {
      expiresIn: '1h',
    });
  };

  try {
    // 1. Positive non-oversight allotted access
    const rahulView = await fetch(`${baseUrl}/evidence/view/${ev10231._id}`, {
      headers: { Authorization: `Bearer ${tokenFor('Rahul Sharma')}` },
    });
    assert.equal(rahulView.status, 200);
    assert.equal(await rahulView.text(), 'CASE-10231 PDF bytes');

    const priyaDl = await fetch(`${baseUrl}/evidence/download/${ev10235._id}`, {
      headers: { Authorization: `Bearer ${tokenFor('Priya Nair')}` },
    });
    assert.equal(priyaDl.status, 200);
    assert.equal(await priyaDl.text(), 'CASE-10235 PDF bytes');

    const aishaView = await fetch(`${baseUrl}/evidence/view/${ev10244._id}`, {
      headers: { Authorization: `Bearer ${tokenFor('Aisha Khan')}` },
    });
    assert.equal(aishaView.status, 200);
    assert.equal(await aishaView.text(), 'CASE-10244 PDF bytes');

    // 2. Historical verification uses verified snapshot (chainId 44)
    const verifyRes = await fetch(`${baseUrl}/evidence/verify`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${tokenFor('Vikram Singh')}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ evidenceDbId: String(ev10244._id), currentHash: snapInfo44.fileHash }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyJson = await verifyRes.json();
    assert.equal(verifyJson.match, true);
    assert.equal(verifyJson.verificationSource, 'historical_snapshot');
    assert.equal(verifyJson.contract, '0x5b1869D9A4C187F2EAa108f3062412ecf0526b24');

    // 3. Negative RBAC checks MUST reject BEFORE touching storage
    const callsBeforeDenied = storageDownloadCalls;

    const rahulDenied10235 = await fetch(`${baseUrl}/evidence/view/${ev10235._id}`, {
      headers: { Authorization: `Bearer ${tokenFor('Rahul Sharma')}` },
    });
    assert.equal(rahulDenied10235.status, 403);

    const priyaDenied10231 = await fetch(`${baseUrl}/evidence/download/${ev10231._id}`, {
      headers: { Authorization: `Bearer ${tokenFor('Priya Nair')}` },
    });
    assert.equal(priyaDenied10231.status, 403);

    const aishaDeniedDownload = await fetch(`${baseUrl}/evidence/download/${ev10244._id}`, {
      headers: { Authorization: `Bearer ${tokenFor('Aisha Khan')}` },
    });
    assert.equal(aishaDeniedDownload.status, 403);

    const nehaList = await fetch(`${baseUrl}/evidence`, {
      headers: { Authorization: `Bearer ${tokenFor('Neha Kapoor')}` },
    });
    assert.equal(nehaList.status, 200);
    assert.deepEqual(await nehaList.json(), []);

    const nehaDenied10231 = await fetch(`${baseUrl}/evidence/view/${ev10231._id}`, {
      headers: { Authorization: `Bearer ${tokenFor('Neha Kapoor')}` },
    });
    assert.equal(nehaDenied10231.status, 403);

    // Closed case lockdown for Police user (CASE-10233)
    const rahulClosed = await fetch(`${baseUrl}/cases/CASE-10233/evidence`, {
      headers: { Authorization: `Bearer ${tokenFor('Rahul Sharma')}` },
    });
    assert.equal(rahulClosed.status, 403);

    // Oversight user CAN access closed case
    const judgeClosed = await fetch(`${baseUrl}/cases/CASE-10233/evidence`, {
      headers: { Authorization: `Bearer ${tokenFor('Suresh Verma')}` },
    });
    assert.equal(judgeClosed.status, 200);

    // Verify storage was NEVER touched during any denied request
    assert.equal(storageDownloadCalls, callsBeforeDenied);

    // 4. Missing storage object returns clean 404
    const missingRes = await fetch(`${baseUrl}/evidence/download/${evMissingBlob._id}`, {
      headers: { Authorization: `Bearer ${tokenFor('Rahul Sharma')}` },
    });
    assert.equal(missingRes.status, 404);

    // 5. Forensic upload of non-forensic category returns 403 before storage upload
    const formBad = new FormData();
    formBad.append('caseId', 'CASE-10244');
    formBad.append('category', 'FIR Copy');
    formBad.append('file', new Blob(['test'], { type: 'application/pdf' }), 'bad.pdf');
    const forensicBadCat = await fetch(`${baseUrl}/evidence/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenFor('Aisha Khan')}` },
      body: formBad,
    });
    assert.equal(forensicBadCat.status, 403);

    // 6. Upload rollback deletes uploaded object if Evidence.create fails
    failNextEvidenceCreate = true;
    const formGood = new FormData();
    formGood.append('caseId', 'CASE-10231');
    formGood.append('category', 'FIR Copy');
    formGood.append('file', new Blob(['rollback payload'], { type: 'application/pdf' }), 'rollback.pdf');
    const rollbackRes = await fetch(`${baseUrl}/evidence/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenFor('Rahul Sharma')}` },
      body: formGood,
    });
    assert.equal(rollbackRes.status, 500);
    assert.equal(storageDeleteCalls, 1);
    assert.equal(storageMap.has(deletedKeys[0]), false);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    User.findById = originals.UserFindById;
    Case.find = originals.CaseFind;
    Case.findOne = originals.CaseFindOne;
    Case.findById = originals.CaseFindById;
    Evidence.find = originals.EvidenceFind;
    Evidence.findById = originals.EvidenceFindById;
    Evidence.create = originals.EvidenceCreate;
    AccessLog.create = originals.AccessLogCreate;
    AccessLog.findOne = originals.AccessLogFindOne;
    AccessLog.countDocuments = originals.AccessLogCountDocuments;
  }
});
