import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import jwt from 'jsonwebtoken';
import { installInMemoryMongoose } from './helpers/mockDb.js';
import { createApp } from '../src/app.js';
import User from '../src/models/User.js';
import Case from '../src/models/Case.js';

const TEST_JWT_SECRET = 'test_jwt_secret_for_cases_ai_rbac_000111';

function signForUser(user) {
  return jwt.sign(
    { id: String(user._id), position: user.position, role: user.role, name: user.name },
    TEST_JWT_SECRET,
    { expiresIn: '1h' }
  );
}

describe('Cases, Users, and AI Anomaly RBAC across all 6 accounts', () => {
  let db;
  let server;
  let baseUrl;
  let savedEnv;
  let accounts;
  let cases;

  before(async () => {
    savedEnv = {
      JWT_SECRET: process.env.JWT_SECRET,
      API_RATE_LIMIT_MAX: process.env.API_RATE_LIMIT_MAX,
    };
    process.env.JWT_SECRET = TEST_JWT_SECRET;
    process.env.API_RATE_LIMIT_MAX = '10000';

    db = installInMemoryMongoose();
    const app = createApp();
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

    const defs = [
      { key: 'policeIO', name: 'Rahul Sharma', position: 'Police', role: 'Investigating Officer' },
      { key: 'policeNormal', name: 'Priya Nair', position: 'Police', role: 'Normal Officer' },
      { key: 'forensic', name: 'Aisha Khan', position: 'Forensic', role: 'Forensic Expert' },
      { key: 'investigator', name: 'Neha Kapoor', position: 'Investigator', role: 'N/A' },
      { key: 'judge', name: 'Suresh Verma', position: 'Judge', role: 'Judge' },
      { key: 'cbi', name: 'Vikram Singh', position: 'CBI', role: 'CBI Officer' },
    ];

    accounts = {};
    for (const d of defs) {
      const user = await User.create({
        name: d.name,
        email: `${d.key}@cg.test`,
        password: 'h',
        position: d.position,
        role: d.role,
      });
      accounts[d.key] = { ...d, user, token: signForUser(user) };
    }

    cases = {
      activeAllotted: await Case.create({
        caseId: 'CASE-CA-1',
        name: 'Active Allotted Case',
        status: 'Active',
        allottedTo: ['Rahul Sharma', 'Priya Nair', 'Aisha Khan', 'Neha Kapoor'],
      }),
      activeOther: await Case.create({
        caseId: 'CASE-CA-2',
        name: 'Other Case',
        status: 'Active',
        allottedTo: ['Other Officer'],
      }),
      closedAllotted: await Case.create({
        caseId: 'CASE-CA-3',
        name: 'Closed Allotted Case',
        status: 'Closed',
        allottedTo: ['Rahul Sharma', 'Priya Nair', 'Aisha Khan', 'Neha Kapoor'],
      }),
    };
  });

  async function api(method, urlPath, { token = null, body = null } = {}) {
    const headers = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    if (body) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${baseUrl}${urlPath}`, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: res.status, data: await res.json() };
  }

  it('enforces POST /api/cases and GET /api/cases across all 6 accounts', async () => {
    for (const key of ['policeIO', 'policeNormal']) {
      const res = await api('POST', '/api/cases', {
        token: accounts[key].token,
        body: { caseId: `CASE-NEW-${key}`, name: `New ${key}` },
      });
      assert.equal(res.status, 201);
    }
    for (const key of ['forensic', 'investigator', 'judge', 'cbi']) {
      const res = await api('POST', '/api/cases', {
        token: accounts[key].token,
        body: { caseId: `CASE-FAIL-${key}`, name: 'Blocked' },
      });
      assert.equal(res.status, 403);
    }

    for (const key of ['judge', 'cbi']) {
      const res = await api('GET', '/api/cases', { token: accounts[key].token });
      assert.equal(res.status, 200);
      assert.ok(res.data.some((c) => c.caseId === 'CASE-CA-2'));
    }
    for (const key of ['policeIO', 'policeNormal', 'forensic', 'investigator']) {
      const res = await api('GET', '/api/cases', { token: accounts[key].token });
      assert.equal(res.status, 200);
      assert.equal(res.data.some((c) => c.caseId === 'CASE-CA-2'), false);
    }
  });

  it('enforces status change, reopen, and assignment across all 6 accounts', async () => {
    const activeId = String(cases.activeAllotted._id);
    const closedId = String(cases.closedAllotted._id);

    for (const key of ['policeIO', 'judge', 'cbi']) {
      const res = await api('PUT', `/api/cases/${activeId}/status`, {
        token: accounts[key].token,
        body: { status: 'Active' },
      });
      assert.equal(res.status, 200);
    }
    for (const key of ['policeNormal', 'forensic', 'investigator']) {
      const res = await api('PUT', `/api/cases/${activeId}/status`, {
        token: accounts[key].token,
        body: { status: 'Pending' },
      });
      assert.equal(res.status, 403);
    }

    const cbiAssign = await api('PUT', `/api/cases/${activeId}/assign`, {
      token: accounts.cbi.token,
      body: { allottedTo: ['Rahul Sharma', 'Priya Nair', 'Aisha Khan', 'Neha Kapoor'] },
    });
    assert.equal(cbiAssign.status, 200);
    for (const key of ['policeIO', 'policeNormal', 'forensic', 'investigator', 'judge']) {
      const res = await api('PUT', `/api/cases/${activeId}/assign`, {
        token: accounts[key].token,
        body: { allottedTo: ['Rahul Sharma'] },
      });
      assert.equal(res.status, 403);
    }

    for (const key of ['policeIO', 'policeNormal', 'forensic', 'investigator']) {
      const res = await api('PUT', `/api/cases/${closedId}/reopen`, { token: accounts[key].token });
      assert.equal(res.status, 403);
    }
    const judgeReopen = await api('PUT', `/api/cases/${closedId}/reopen`, { token: accounts.judge.token });
    assert.equal(judgeReopen.status, 200);
  });

  it('enforces oversight-only AI anomaly & user-limit routes across all 6 accounts', async () => {
    for (const key of ['judge', 'cbi']) {
      assert.equal((await api('GET', '/api/ai/anomalies', { token: accounts[key].token })).status, 200);
      assert.equal((await api('DELETE', '/api/ai/anomalies', { token: accounts[key].token })).status, 403);
      assert.equal((await api('GET', '/api/auth/users', { token: accounts[key].token })).status, 200);
      assert.equal(
        (await api('PUT', `/api/auth/users/${accounts.policeNormal.user._id}/case-limit`, {
          token: accounts[key].token,
          body: { caseLimit: 3 },
        })).status,
        200
      );
    }
    for (const key of ['policeIO', 'policeNormal', 'forensic', 'investigator']) {
      assert.equal((await api('GET', '/api/ai/anomalies', { token: accounts[key].token })).status, 403);
      assert.equal((await api('GET', '/api/auth/users', { token: accounts[key].token })).status, 403);
      assert.equal(
        (await api('PUT', `/api/auth/users/${accounts.policeNormal.user._id}/case-limit`, {
          token: accounts[key].token,
          body: { caseLimit: 3 },
        })).status,
        403
      );
    }
  });
});
