import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import mongoose from 'mongoose';
import { createApp } from '../src/app.js';
import User from '../src/models/User.js';
import Case from '../src/models/Case.js';
import Evidence from '../src/models/Evidence.js';
import AccessLog from '../src/models/AccessLog.js';
import ConcealmentAudit from '../src/models/ConcealmentAudit.js';
import QuotaEvent from '../src/models/QuotaEvent.js';
import {
  isOversightUser,
  isSpecialVisitor,
  checkVisitorAccountStatus,
  buildNamespaceQuery,
  isRecordVisibleToUser,
} from '../src/middleware/auth.js';
import {
  DEFAULT_VISITOR_QUOTAS,
  checkVisitorUploadQuota,
  checkVisitorCaseQuota,
  canVisitorSubmitBlockchainTx,
  reserveVisitorUploadQuota,
  reserveVisitorBlockchainTxQuota,
  generateVisitorPassword,
  isAllowedVisitorFile,
} from '../src/services/visitorQuota.js';

const TEST_JWT_SECRET = 'test-jwt-secret-value-for-visitor-rbac-suite-12345';
const TEST_ADMIN_SECRET = 'test-admin-secret-value-must-be-at-least-32-chars!!';

function makeId() {
  return new mongoose.Types.ObjectId();
}

function makeToken(user) {
  return jwt.sign(
    {
      id: String(user._id),
      position: user.position,
      role: user.role,
      name: user.name,
      subRole: user.subRole || null,
      accountGroup: user.accountGroup || (user.subRole === 'SPECIAL_VISITOR' ? 'visitor' : 'operational'),
      tokenVersion: user.tokenVersion || 0,
    },
    TEST_JWT_SECRET,
    { expiresIn: '1h' }
  );
}

async function reqJson(baseUrl, method, urlPath, { headers = {}, body = null } = {}) {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json };
}

function makeQueryMock(result) {
  const q = {
    select() { return q; },
    sort() { return q; },
    limit() { return q; },
    populate() { return q; },
    lean() { return Promise.resolve(result); },
    then(resolve, reject) { return Promise.resolve(result).then(resolve, reject); },
    catch(reject) { return Promise.resolve(result).catch(reject); },
  };
  return q;
}

describe('Controlled Visitor Access, RBAC, Quotas, Isolation & Immutability', () => {
  const savedEnv = {
    JWT_SECRET: process.env.JWT_SECRET,
    ADMIN_SECRET: process.env.ADMIN_SECRET,
  };
  const savedFns = {};

  const users = new Map();
  const cases = new Map();
  const evidences = new Map();
  const accessLogs = [];
  const concealmentAudits = [];
  const quotaEvents = [];

  let server;
  let baseUrl;

  let policeOp;
  let forensicOp;
  let cbiOp;
  let judgeOp;
  let policeVisitor;
  let judgeVisitor;
  let cbiVisitor;
  let opCase;
  let concealedCase;
  let demoCaseA;
  let demoCaseB;
  let opEvidence;
  let concealedEvidence;

  function seedState() {
    users.clear();
    cases.clear();
    evidences.clear();
    accessLogs.length = 0;
    concealmentAudits.length = 0;
    quotaEvents.length = 0;

    const hash = bcrypt.hashSync('StrongPass!123', 4);
    policeOp = { _id: makeId(), name: 'Op Police', email: 'op.police@test.local', password: hash, position: 'Police', role: 'Investigating Officer', subRole: null, accountGroup: 'operational', tokenVersion: 0 };
    forensicOp = { _id: makeId(), name: 'Op Forensic', email: 'op.forensic@test.local', password: hash, position: 'Forensic', role: 'Forensic Expert', subRole: null, accountGroup: 'operational', tokenVersion: 0 };
    cbiOp = { _id: makeId(), name: 'Op CBI', email: 'op.cbi@test.local', password: hash, position: 'CBI', role: 'CBI Officer', subRole: null, accountGroup: 'operational', tokenVersion: 0 };
    judgeOp = { _id: makeId(), name: 'Op Judge', email: 'op.judge@test.local', password: hash, position: 'Judge', role: 'Judge', subRole: null, accountGroup: 'operational', tokenVersion: 0 };

    const future = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    policeVisitor = { _id: makeId(), name: 'Visitor Police', email: 'vis.police@test.local', password: hash, position: 'Police', role: 'Investigating Officer', subRole: 'SPECIAL_VISITOR', accountGroup: 'visitor', isSuspended: false, expiresAt: future, tokenVersion: 0, visitorQuotas: { ...DEFAULT_VISITOR_QUOTAS } };
    judgeVisitor = { _id: makeId(), name: 'Visitor Judge', email: 'vis.judge@test.local', password: hash, position: 'Judge', role: 'Judge', subRole: 'SPECIAL_VISITOR', accountGroup: 'visitor', isSuspended: false, expiresAt: future, tokenVersion: 0, visitorQuotas: { ...DEFAULT_VISITOR_QUOTAS } };
    cbiVisitor = { _id: makeId(), name: 'Visitor CBI', email: 'vis.cbi@test.local', password: hash, position: 'CBI', role: 'CBI Officer', subRole: 'SPECIAL_VISITOR', accountGroup: 'visitor', isSuspended: false, expiresAt: future, tokenVersion: 0, visitorQuotas: { ...DEFAULT_VISITOR_QUOTAS } };

    for (const u of [policeOp, forensicOp, cbiOp, judgeOp, policeVisitor, judgeVisitor, cbiVisitor]) {
      u.save = async () => { users.set(String(u._id), u); return u; };
      u.toObject = () => ({ ...u });
      users.set(String(u._id), u);
    }

    opCase = { _id: makeId(), caseId: 'CASE-OP-001', name: 'Operational Case', status: 'Active', allottedTo: [policeOp.name, forensicOp.name], namespace: 'operational', ownerVisitorId: null, isConcealed: false };
    concealedCase = { _id: makeId(), caseId: 'CASE-OP-HIDDEN', name: 'Concealed Case', status: 'Active', allottedTo: [policeOp.name], namespace: 'operational', ownerVisitorId: null, isConcealed: true };
    demoCaseA = { _id: makeId(), caseId: 'DEMO-A-001', name: 'Visitor A Demo', status: 'Active', allottedTo: [policeVisitor.name], namespace: 'demo', ownerVisitorId: policeVisitor._id, isConcealed: false };
    demoCaseB = { _id: makeId(), caseId: 'DEMO-B-001', name: 'Visitor B Demo', status: 'Active', allottedTo: [judgeVisitor.name], namespace: 'demo', ownerVisitorId: judgeVisitor._id, isConcealed: false };

    for (const c of [opCase, concealedCase, demoCaseA, demoCaseB]) {
      c.save = async () => { cases.set(String(c._id), c); return c; };
      cases.set(String(c._id), c);
    }

    opEvidence = { _id: makeId(), caseId: opCase.caseId, fileName: 'op.pdf', fileHash: 'a'.repeat(64), fileSize: 100, iv: '0'.repeat(32), filePath: 'uploads/op.enc', status: 'verified', namespace: 'operational', ownerVisitorId: null, isConcealed: false };
    concealedEvidence = { _id: makeId(), caseId: opCase.caseId, fileName: 'hidden.pdf', fileHash: 'b'.repeat(64), fileSize: 200, iv: '1'.repeat(32), filePath: 'uploads/hidden.enc', status: 'verified', namespace: 'operational', ownerVisitorId: null, isConcealed: true, blockchainTxId: '0xabc123', blockchainMode: 'live', blockchainEvidenceId: 75 };

    for (const e of [opEvidence, concealedEvidence]) {
      e.save = async () => { evidences.set(String(e._id), e); return e; };
      evidences.set(String(e._id), e);
    }
  }

  function matchDoc(doc, query = {}) {
    for (const [k, v] of Object.entries(query)) {
      if (k === '$or') {
        if (!v.some((sub) => matchDoc(doc, sub))) return false;
        continue;
      }
      const val = doc[k];
      if (v && typeof v === 'object' && !(v instanceof mongoose.Types.ObjectId) && !(v instanceof Date)) {
        if ('$ne' in v && val === v.$ne) return false;
        if ('$exists' in v && (val !== undefined) !== v.$exists) return false;
        if ('$in' in v && !v.$in.includes(val)) return false;
        if ('$gte' in v && new Date(val).getTime() < new Date(v.$gte).getTime()) return false;
        if ('$regex' in v && !new RegExp(v.$regex, v.$options || '').test(String(val || ''))) return false;
      } else if (Array.isArray(val)) {
        if (!val.includes(v)) return false;
      } else if (v !== undefined) {
        if (String(val ?? '') !== String(v ?? '')) return false;
      }
    }
    return true;
  }

  before(async () => {
    process.env.JWT_SECRET = TEST_JWT_SECRET;
    process.env.ADMIN_SECRET = TEST_ADMIN_SECRET;

    const pairs = [
      [User, ['findById', 'findOne', 'find', 'create']],
      [Case, ['findById', 'findOne', 'find', 'create', 'countDocuments']],
      [Evidence, ['findById', 'findOne', 'find', 'create']],
      [AccessLog, ['find', 'findOne', 'create']],
      [ConcealmentAudit, ['find', 'create']],
      [QuotaEvent, ['countDocuments', 'create']],
    ];
    for (const [model, methods] of pairs) {
      savedFns[model.modelName] = {};
      for (const m of methods) savedFns[model.modelName][m] = model[m];
    }

    User.findById = (id) => makeQueryMock(users.get(String(id)) || null);
    User.findOne = (q) => makeQueryMock([...users.values()].find((u) => matchDoc(u, q)) || null);
    User.find = (q = {}) => makeQueryMock([...users.values()].filter((u) => matchDoc(u, q)));
    User.create = async (doc) => {
      const obj = { _id: makeId(), createdAt: new Date(), ...doc };
      obj.save = async () => { users.set(String(obj._id), obj); return obj; };
      users.set(String(obj._id), obj);
      return obj;
    };

    Case.findById = (id) => makeQueryMock(cases.get(String(id)) || null);
    Case.findOne = (q) => makeQueryMock([...cases.values()].find((c) => matchDoc(c, q)) || null);
    Case.find = (q = {}) => makeQueryMock([...cases.values()].filter((c) => matchDoc(c, q)));
    Case.countDocuments = async (q = {}) => [...cases.values()].filter((c) => matchDoc(c, q)).length;
    Case.create = async (doc) => {
      const obj = { _id: makeId(), createdAt: new Date(), ...doc };
      obj.save = async () => { cases.set(String(obj._id), obj); return obj; };
      cases.set(String(obj._id), obj);
      return obj;
    };

    Evidence.findById = (id) => makeQueryMock(evidences.get(String(id)) || null);
    Evidence.findOne = (q) => makeQueryMock([...evidences.values()].find((e) => matchDoc(e, q)) || null);
    Evidence.find = (q = {}) => makeQueryMock([...evidences.values()].filter((e) => matchDoc(e, q)));
    Evidence.create = async (doc) => {
      const obj = { _id: makeId(), createdAt: new Date(), ...doc };
      obj.save = async () => { evidences.set(String(obj._id), obj); return obj; };
      evidences.set(String(obj._id), obj);
      return obj;
    };

    AccessLog.find = (q = {}) => makeQueryMock(accessLogs.filter((l) => matchDoc(l, q)));
    AccessLog.findOne = (q = {}) => makeQueryMock(accessLogs.find((l) => matchDoc(l, q)) || null);
    AccessLog.create = async (doc) => {
      const obj = { _id: makeId(), createdAt: new Date(), ...doc };
      accessLogs.push(obj);
      return obj;
    };

    ConcealmentAudit.find = (q = {}) => makeQueryMock(concealmentAudits.filter((a) => matchDoc(a, q)));
    ConcealmentAudit.create = async (doc) => {
      const obj = { _id: makeId(), createdAt: new Date(), ...doc };
      concealmentAudits.push(obj);
      return obj;
    };

    QuotaEvent.countDocuments = async (q = {}) => quotaEvents.filter((e) => matchDoc(e, q)).length;
    QuotaEvent.create = async (doc) => {
      const obj = { _id: makeId(), createdAt: new Date(), ...doc };
      quotaEvents.push(obj);
      return obj;
    };

    const app = createApp({
      evidenceDeps: {
        blockchain: {
          addEvidenceOnChain: async () => null,
          verifyEvidenceOnChain: async () => true,
          getEvidenceInfoOnChain: async () => null,
          logCustodyOnChain: async () => null,
          getContractAddress: async () => null,
          getCustodyLogFromChain: async () => [{ action: 'uploaded', actor: '0x0000000000000000000000000000000000000001', timestamp: 1700000000 }],
        },
      },
    });
    server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    const modelMap = { User, Case, Evidence, AccessLog, ConcealmentAudit, QuotaEvent };
    for (const [name, fns] of Object.entries(savedFns)) {
      for (const [m, fn] of Object.entries(fns)) modelMap[name][m] = fn;
    }
    if (savedEnv.JWT_SECRET === undefined) delete process.env.JWT_SECRET;
    else process.env.JWT_SECRET = savedEnv.JWT_SECRET;
    if (savedEnv.ADMIN_SECRET === undefined) delete process.env.ADMIN_SECRET;
    else process.env.ADMIN_SECRET = savedEnv.ADMIN_SECRET;
  });

  beforeEach(() => {
    seedState();
  });

  it('distinguishes operational oversight from SPECIAL_VISITOR accounts (prevents privilege escalation)', () => {
    assert.equal(isOversightUser(cbiOp), true);
    assert.equal(isOversightUser(judgeOp), true);
    assert.equal(isOversightUser(policeOp), false);

    assert.equal(isSpecialVisitor(judgeVisitor), true);
    assert.equal(isSpecialVisitor(cbiVisitor), true);
    assert.equal(isOversightUser(judgeVisitor), false);
    assert.equal(isOversightUser(cbiVisitor), false);
    assert.equal(isOversightUser(policeVisitor), false);
  });

  it('denies SPECIAL_VISITOR access to admin, user-listing, and AI oversight endpoints', async () => {
    for (const visitor of [policeVisitor, judgeVisitor, cbiVisitor]) {
      const headers = { authorization: `Bearer ${makeToken(visitor)}` };
      const rUsers = await reqJson(baseUrl, 'GET', '/api/auth/users', { headers });
      assert.equal(rUsers.status, 403);
      const rAi = await reqJson(baseUrl, 'GET', '/api/ai/anomalies', { headers });
      assert.equal(rAi.status, 403);
      const rAdmin = await reqJson(baseUrl, 'GET', '/api/admin/visitors', { headers });
      assert.equal(rAdmin.status, 403);
    }

    // Operational CBI/Judge retain full access
    const opUsers = await reqJson(baseUrl, 'GET', '/api/auth/users', {
      headers: { authorization: `Bearer ${makeToken(cbiOp)}` },
    });
    assert.equal(opUsers.status, 200);
  });

  it('supports admin visitor creation, suspension, credential reset, and session revocation', async () => {
    const adminHeaders = { 'x-admin-secret': TEST_ADMIN_SECRET };
    const created = await reqJson(baseUrl, 'POST', '/api/admin/visitors', {
      headers: adminHeaders,
      body: { name: 'Demo Guest', email: 'guest1@test.local', position: 'Forensic', expiresInDays: 3 },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.visitor.subRole, 'SPECIAL_VISITOR');
    assert.equal(created.json.visitor.position, 'Forensic');
    assert.ok(created.json.generatedPassword && created.json.generatedPassword.length >= 16);

    const visId = created.json.visitor.id;
    const visDoc = users.get(String(visId));
    const oldToken = makeToken(visDoc);

    // Suspend visitor immediately invalidates access
    const suspended = await reqJson(baseUrl, 'PATCH', `/api/admin/visitors/${visId}/status`, {
      headers: adminHeaders,
      body: { isSuspended: true, reason: 'Review complete' },
    });
    assert.equal(suspended.status, 200);
    assert.equal(checkVisitorAccountStatus(users.get(String(visId)), { tokenVersion: 0 }).active, false);

    // Reset credentials increments tokenVersion so old JWT is rejected
    const reset = await reqJson(baseUrl, 'POST', `/api/admin/visitors/${visId}/reset-credentials`, {
      headers: adminHeaders,
      body: {},
    });
    assert.equal(reset.status, 200);
    assert.ok(reset.json.generatedPassword);
    assert.equal(users.get(String(visId)).tokenVersion, 2);

    const reactivated = await reqJson(baseUrl, 'PATCH', `/api/admin/visitors/${visId}/status`, {
      headers: adminHeaders,
      body: { isSuspended: false },
    });
    assert.equal(reactivated.status, 200);

    const staleReq = await reqJson(baseUrl, 'GET', '/api/cases', {
      headers: { authorization: `Bearer ${oldToken}` },
    });
    assert.equal(staleReq.status, 401);

    // Expired visitor cannot log in
    visDoc.expiresAt = new Date(Date.now() - 1000);
    const expiredLogin = await reqJson(baseUrl, 'POST', '/api/auth/login', {
      body: { email: 'guest1@test.local', password: reset.json.generatedPassword },
    });
    assert.equal(expiredLogin.status, 403);
  });

  it('enforces strict demo/operational and cross-visitor data isolation', async () => {
    assert.equal(isRecordVisibleToUser(policeVisitor, demoCaseA), true);
    assert.equal(isRecordVisibleToUser(policeVisitor, demoCaseB), false);
    assert.equal(isRecordVisibleToUser(policeVisitor, opCase), false);
    assert.equal(isRecordVisibleToUser(judgeOp, demoCaseA), false);
    assert.equal(isRecordVisibleToUser(judgeOp, concealedCase), false);

    const visCases = await reqJson(baseUrl, 'GET', '/api/cases', {
      headers: { authorization: `Bearer ${makeToken(policeVisitor)}` },
    });
    assert.equal(visCases.status, 200);
    assert.deepEqual(visCases.json.map((c) => c.caseId), ['DEMO-A-001']);

    const opCases = await reqJson(baseUrl, 'GET', '/api/cases', {
      headers: { authorization: `Bearer ${makeToken(judgeOp)}` },
    });
    assert.equal(opCases.status, 200);
    assert.deepEqual(opCases.json.map((c) => c.caseId), ['CASE-OP-001']);

    const q = buildNamespaceQuery(policeVisitor);
    assert.equal(q.namespace, 'demo');
    assert.deepEqual(q.isConcealed, { $ne: true });
  });

  it('enforces per-minute, per-hour, per-day, file-size, file-type, case, and blockchain quotas', async () => {
    const now = new Date();
    assert.equal(isAllowedVisitorFile('sample.pdf'), true);
    assert.equal(isAllowedVisitorFile('malware.exe'), false);
    assert.ok(generateVisitorPassword().length >= 16);

    await assert.rejects(
      () => checkVisitorUploadQuota(policeVisitor, { files: [{ originalname: 'bad.exe', size: 100 }], now }),
      (e) => e.statusCode === 400
    );
    await assert.rejects(
      () => checkVisitorUploadQuota(policeVisitor, { files: [{ originalname: 'big.pdf', size: 6 * 1024 * 1024 }], now }),
      (e) => e.statusCode === 413
    );

    // 2 uploads/min limit
    quotaEvents.push(
      { userId: policeVisitor._id, scope: 'user', eventType: 'UPLOAD', createdAt: now },
      { userId: policeVisitor._id, scope: 'user', eventType: 'UPLOAD', createdAt: now }
    );
    await assert.rejects(
      () => checkVisitorUploadQuota(policeVisitor, { fileCount: 1, files: [{ originalname: 'a.pdf', size: 100 }], now }),
      (e) => e.statusCode === 429 && e.payload.metric === 'uploadsPerMinute'
    );

    // 5 demo cases/day limit
    for (let i = 0; i < 5; i++) {
      quotaEvents.push({ userId: policeVisitor._id, scope: 'user', eventType: 'CASE_CREATE', createdAt: now });
    }
    await assert.rejects(
      () => checkVisitorCaseQuota(policeVisitor, { now }),
      (e) => e.statusCode === 429 && e.payload.metric === 'demoCasesPerDay'
    );

    // 3 blockchain tx/day limit
    for (let i = 0; i < 3; i++) {
      quotaEvents.push({ userId: policeVisitor._id, scope: 'user', eventType: 'BLOCKCHAIN_TX', createdAt: now });
    }
    const txAllowed = await canVisitorSubmitBlockchainTx(policeVisitor, { now });
    assert.equal(txAllowed.allowed, false);
    assert.equal(txAllowed.scope, 'user');
  });

  it('blocks permanent deletion across API routes and Mongoose schemas', async () => {
    const adminHeaders = { 'x-admin-secret': TEST_ADMIN_SECRET };
    const judgeHeaders = { authorization: `Bearer ${makeToken(judgeOp)}` };

    assert.equal((await reqJson(baseUrl, 'DELETE', `/api/cases/${opCase._id}`, { headers: judgeHeaders })).status, 403);
    assert.equal((await reqJson(baseUrl, 'DELETE', `/api/evidence/${opEvidence._id}`, { headers: judgeHeaders })).status, 403);
    assert.equal((await reqJson(baseUrl, 'DELETE', `/api/admin/visitors/${policeVisitor._id}`, { headers: adminHeaders })).status, 403);
    assert.equal((await reqJson(baseUrl, 'DELETE', '/api/ai/anomalies', { headers: judgeHeaders })).status, 403);

    for (const model of [Case, Evidence, AccessLog, ConcealmentAudit, QuotaEvent]) {
      assert.throws(() => {
        model.schema.s.hooks.execPreSync('deleteOne', model.prototype);
      }, /prohibited/i);
    }
  });

  it('conceals and restores records with append-only audit and verifies concealed evidence without download', async () => {
    const adminHeaders = { 'x-admin-secret': TEST_ADMIN_SECRET };
    const judgeHeaders = { authorization: `Bearer ${makeToken(judgeOp)}` };
    const visitorHeaders = { authorization: `Bearer ${makeToken(policeVisitor)}` };

    // Concealed evidence excluded from normal listing
    const listBefore = await reqJson(baseUrl, 'GET', '/api/evidence', { headers: judgeHeaders });
    assert.equal(listBefore.status, 200);
    assert.deepEqual(listBefore.json.map((e) => e.fileName), ['op.pdf']);

    // Authorized integrity verification by SHA-256 hash succeeds for concealed record without granting download
    const verifyRes = await reqJson(baseUrl, 'POST', '/api/evidence/verify-integrity', {
      headers: judgeHeaders,
      body: { fileHash: concealedEvidence.fileHash },
    });
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.json.exists, true);
    assert.equal(verifyRes.json.isConcealed, true);
    assert.equal(verifyRes.json.verificationStatus, 'concealed_record_verified');
    assert.equal(verifyRes.json.downloadGranted, false);
    assert.equal(verifyRes.json.filePath, undefined);

    // Visitor cannot probe operational concealed record hash
    const visVerify = await reqJson(baseUrl, 'POST', '/api/evidence/verify-integrity', {
      headers: visitorHeaders,
      body: { fileHash: concealedEvidence.fileHash },
    });
    assert.equal(visVerify.status, 200);
    assert.equal(visVerify.json.exists, false);

    // Admin conceals opEvidence and restores it, creating append-only audit entries
    const cRes = await reqJson(baseUrl, 'POST', `/api/admin/evidence/${opEvidence._id}/conceal`, {
      headers: adminHeaders,
      body: { reason: 'Legal hold review', adminIdentity: 'Mr. Andrew' },
    });
    assert.equal(cRes.status, 200);
    assert.equal(evidences.get(String(opEvidence._id)).isConcealed, true);

    const rRes = await reqJson(baseUrl, 'POST', `/api/admin/evidence/${opEvidence._id}/restore`, {
      headers: adminHeaders,
      body: { reason: 'Review complete', adminIdentity: 'Mr. Andrew' },
    });
    assert.equal(rRes.status, 200);
    assert.equal(evidences.get(String(opEvidence._id)).isConcealed, false);

    const auditRes = await reqJson(baseUrl, 'GET', '/api/admin/concealment-audit', { headers: adminHeaders });
    assert.equal(auditRes.status, 200);
    assert.equal(auditRes.json.length, 2);

    // Mark evidence REVOKED without deleting original record
    const revokeRes = await reqJson(baseUrl, 'POST', `/api/evidence/${opEvidence._id}/status`, {
      headers: judgeHeaders,
      body: { status: 'REVOKED', reason: 'Uploaded wrong attachment' },
    });
    assert.equal(revokeRes.status, 200);
    assert.equal(evidences.get(String(opEvidence._id)).status, 'REVOKED');
    assert.equal(evidences.get(String(opEvidence._id)).fileHash, 'a'.repeat(64));
  });

  it('adversarial: blocks concurrent TOCTOU quota bypasses for uploads and blockchain tx', async () => {
    const now = new Date();
    const uploadAttempts = await Promise.allSettled(
      Array.from({ length: 5 }, (_, i) =>
        reserveVisitorUploadQuota(policeVisitor, {
          fileCount: 1,
          files: [{ originalname: `f${i}.pdf`, size: 128 }],
          now,
        })
      )
    );
    assert.equal(uploadAttempts.filter((r) => r.status === 'fulfilled').length, 2);
    assert.equal(
      uploadAttempts.filter((r) => r.status === 'rejected' && r.reason?.statusCode === 429).length,
      3
    );

    const txAttempts = await Promise.all(
      Array.from({ length: 5 }, () => reserveVisitorBlockchainTxQuota(policeVisitor, { now }))
    );
    assert.equal(txAttempts.filter((r) => r.allowed).length, 3);
    assert.equal(txAttempts.filter((r) => !r.allowed).length, 2);
  });

  it('adversarial: blocks updates on append-only audit models and hides demo/concealed cases from reopen/assign', async () => {
    for (const model of [AccessLog, ConcealmentAudit, QuotaEvent]) {
      for (const op of ['updateOne', 'updateMany', 'findOneAndUpdate', 'replaceOne']) {
        await assert.rejects(
          () => model[op]({}, { $set: { details: 'tamper' } }),
          /prohibited/i
        );
      }
    }

    const cbiHeaders = { authorization: `Bearer ${makeToken(cbiOp)}` };
    const visList = await reqJson(baseUrl, 'GET', '/api/auth/users', { headers: cbiHeaders });
    assert.equal(visList.status, 200);
    assert.equal(visList.json.some((u) => u.name === policeVisitor.name), false);

    // Operational CBI cannot reopen or reassign a demo case or a concealed operational case
    assert.equal(
      (await reqJson(baseUrl, 'PUT', `/api/cases/${demoCaseA._id}/reopen`, { headers: cbiHeaders })).status,
      404
    );
    assert.equal(
      (await reqJson(baseUrl, 'PUT', `/api/cases/${concealedCase._id}/assign`, {
        headers: cbiHeaders,
        body: { allottedTo: [policeOp.name] },
      })).status,
      404
    );
  });
});
