import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';
import { Readable } from 'stream';
import { pipeline } from 'stream/promises';
import { ethers } from 'ethers';
import fs from 'fs';
import jwt from 'jsonwebtoken';
import { installInMemoryMongoose } from './helpers/mockDb.js';
import { createApp } from '../src/app.js';
import User from '../src/models/User.js';
import Case from '../src/models/Case.js';
import Evidence from '../src/models/Evidence.js';
import { createEncryptStreamWithKey } from '../src/utils/crypto.js';
import {
  initHistoricalSnapshot,
  resetHistoricalSnapshotForTests,
  HISTORICAL_EVIDENCE_IDS,
  isHistoricalEvidenceId,
} from '../src/services/historicalChain.js';
import {
  verifyEvidenceOnChain,
  getEvidenceInfoOnChain,
  getCustodyLogFromChain,
  logCustodyOnChain,
  getContractAddress,
  resetBlockchainCacheForTests,
} from '../src/services/blockchain.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONTRACT_JSON_PATH = path.resolve(__dirname, '../src/data/evidence-contract.json');
const TEST_JWT_SECRET = 'test_jwt_secret_for_blockchain_routing_000111';
const TEST_ENCRYPTION_KEY = '11223344556677889900aabbccddeeff';

describe('Historical vs live blockchain routing with simulated live JSON-RPC', () => {
  let rpcServer;
  let rpcUrl;
  let appServer;
  let appUrl;
  let db;
  let savedEnv;
  const rpcCalls = [];
  const objectStore = new Map();
  const LIVE_HASH = 'f'.repeat(64);
  const LIVE_CASE = 'CASE-LIVE-999';
  const LIVE_UPLOADER = '0x2222222222222222222222222222222222222222';
  let contractIface;

  before(async () => {
    const artifact = JSON.parse(fs.readFileSync(CONTRACT_JSON_PATH, 'utf8'));
    contractIface = new ethers.Interface(artifact.abi);

    rpcServer = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const payload = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const batch = Array.isArray(payload) ? payload : [payload];
      const responses = [];

      for (const rpcReq of batch) {
        rpcCalls.push({ method: rpcReq.method, params: rpcReq.params });
        let result = null;
        if (rpcReq.method === 'eth_chainId') result = '0x539'; // 1337
        else if (rpcReq.method === 'net_version') result = '1337';
        else if (rpcReq.method === 'eth_blockNumber') result = '0xc8';
        else if (rpcReq.method === 'eth_accounts') result = [LIVE_UPLOADER];
        else if (rpcReq.method === 'eth_call') {
          const data = rpcReq.params?.[0]?.data;
          const decoded = contractIface.parseTransaction({ data });
          if (decoded.name === 'verifyEvidence') {
            const [evId, currentHash] = decoded.args;
            const ok = Number(evId) === 1 && String(currentHash).toLowerCase() === LIVE_HASH.toLowerCase();
            result = contractIface.encodeFunctionResult('verifyEvidence', [ok]);
          } else if (decoded.name === 'getEvidence') {
            result = contractIface.encodeFunctionResult('getEvidence', [
              LIVE_CASE,
              LIVE_HASH,
              LIVE_UPLOADER,
              1795000000n,
            ]);
          } else if (decoded.name === 'getCustodyLog') {
            result = contractIface.encodeFunctionResult('getCustodyLog', [
              [{ action: 'uploaded', actor: LIVE_UPLOADER, timestamp: 1795000000n }],
            ]);
          } else if (decoded.name === 'evidenceCount') {
            result = contractIface.encodeFunctionResult('evidenceCount', [1n]);
          }
        }
        responses.push({ jsonrpc: '2.0', id: rpcReq.id, result });
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(Array.isArray(payload) ? responses : responses[0]));
    });

    await new Promise((resolve) => rpcServer.listen(0, '127.0.0.1', resolve));
    rpcUrl = `http://127.0.0.1:${rpcServer.address().port}`;

    savedEnv = {
      BLOCKCHAIN_RPC: process.env.BLOCKCHAIN_RPC,
      DEPLOYED_CONTRACT_PATH: process.env.DEPLOYED_CONTRACT_PATH,
      JWT_SECRET: process.env.JWT_SECRET,
      ENCRYPTION_KEY: process.env.ENCRYPTION_KEY,
      API_RATE_LIMIT_MAX: process.env.API_RATE_LIMIT_MAX,
    };
    process.env.BLOCKCHAIN_RPC = rpcUrl;
    process.env.DEPLOYED_CONTRACT_PATH = CONTRACT_JSON_PATH;
    process.env.JWT_SECRET = TEST_JWT_SECRET;
    process.env.ENCRYPTION_KEY = TEST_ENCRYPTION_KEY;
    process.env.API_RATE_LIMIT_MAX = '10000';

    resetHistoricalSnapshotForTests();
    resetBlockchainCacheForTests();
    initHistoricalSnapshot();

    db = installInMemoryMongoose();
    const app = createApp({
      evidenceDeps: {
        storageProvider: {
          async downloadObjectStream(key) {
            return Readable.from([objectStore.get(key)]);
          },
        },
        blockchain: {
          addEvidenceOnChain: async () => null,
          verifyEvidenceOnChain,
          getEvidenceInfoOnChain,
          logCustodyOnChain,
          getContractAddress,
          getCustodyLogFromChain,
        },
      },
    });
    appServer = http.createServer(app);
    await new Promise((resolve) => appServer.listen(0, '127.0.0.1', resolve));
    appUrl = `http://127.0.0.1:${appServer.address().port}`;
  });

  after(async () => {
    appServer.closeAllConnections?.();
    rpcServer.closeAllConnections?.();
    await new Promise((resolve) => appServer.close(resolve));
    await new Promise((resolve) => rpcServer.close(resolve));
    db.restore();
    resetHistoricalSnapshotForTests();
    resetBlockchainCacheForTests();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  beforeEach(() => {
    db.reset();
    objectStore.clear();
    rpcCalls.length = 0;
  });

  it('routes ALL 23 historical IDs (44-55, 64-74) to verified snapshot with ZERO calls to simulated live RPC', async () => {
    for (const id of HISTORICAL_EVIDENCE_IDS) {
      assert.equal(isHistoricalEvidenceId(id), true);
      // Even if a database record were erroneously flagged blockchainMode: 'live', historical IDs must NEVER hit live RPC!
      assert.equal(isHistoricalEvidenceId(id, { blockchainMode: 'live' }), true);

      const info = await getEvidenceInfoOnChain(id, { blockchainMode: 'live' });
      assert.ok(info && info[1]);
      const match = await verifyEvidenceOnChain(id, info[1], { blockchainMode: 'live' });
      assert.equal(match, true);
      const mismatch = await verifyEvidenceOnChain(id, '0'.repeat(64), { blockchainMode: 'live' });
      assert.equal(mismatch, false);
      const custody = await getCustodyLogFromChain(id, { blockchainMode: 'live' });
      assert.ok(Array.isArray(custody) && custody.length >= 1);
      const txRes = await logCustodyOnChain(id, 'viewed by Officer', { blockchainMode: 'live' });
      assert.equal(txRes, null);
    }

    assert.equal(rpcCalls.length, 0, `Expected 0 RPC calls for historical IDs, got ${rpcCalls.length}`);
  });

  it('routes non-historical live evidence IDs to the simulated live RPC', async () => {
    const liveDoc = { blockchainEvidenceId: 1, blockchainMode: 'live' };
    assert.equal(isHistoricalEvidenceId(1, liveDoc), false);

    const match = await verifyEvidenceOnChain(1, LIVE_HASH, liveDoc);
    assert.equal(match, true);
    const info = await getEvidenceInfoOnChain(1, liveDoc);
    assert.equal(info[0], LIVE_CASE);
    assert.equal(info[1], LIVE_HASH);
    const custody = await getCustodyLogFromChain(1, liveDoc);
    assert.equal(custody.length, 1);
    assert.equal(custody[0].action, 'uploaded');

    const ethCalls = rpcCalls.filter((c) => c.method === 'eth_call');
    assert.equal(ethCalls.length, 3);
  });

  it('returns accurate historical_snapshot vs live_blockchain verificationSource and trustNotice on /api/evidence/verify', async () => {
    const user = await User.create({
      name: 'Justice Snap',
      email: 'jsnap@cg.test',
      password: 'h',
      position: 'Judge',
      role: 'Judge',
    });
    const token = jwt.sign({ id: String(user._id), position: 'Judge', role: 'Judge', name: user.name }, TEST_JWT_SECRET);

    const histInfo = await getEvidenceInfoOnChain(44);
    await Case.create({ caseId: histInfo[0], name: 'Historical Case', status: 'Active', allottedTo: [] });
    await Case.create({ caseId: LIVE_CASE, name: 'Live Case', status: 'Active', allottedTo: [] });

    // Encrypt dummy bytes for live verify
    const plainLive = Buffer.from('live-test-content');
    const ivHex = crypto.randomBytes(16).toString('hex');
    const keyLive = 'uploads/live_test.enc';
    const chunks = [];
    await pipeline(
      Readable.from([plainLive]),
      createEncryptStreamWithKey(Buffer.from(TEST_ENCRYPTION_KEY, 'utf8'), ivHex),
      async function (s) { for await (const c of s) chunks.push(c); }
    );
    objectStore.set(keyLive, Buffer.concat(chunks));

    const histEv = await Evidence.create({
      caseId: histInfo[0],
      category: 'Crime Scene Photos',
      fileName: 'hist44.jpeg',
      fileHash: histInfo[1],
      uploadedBy: user._id,
      filePath: 'uploads/hist44.enc',
      storageKey: 'uploads/hist44.enc',
      fileSize: 123,
      iv: ivHex,
      blockchainEvidenceId: 44,
      blockchainMode: 'historical_snapshot',
      status: 'verified',
    });

    const liveEv = await Evidence.create({
      caseId: LIVE_CASE,
      category: 'FIR Copy',
      fileName: 'live1.txt',
      fileHash: LIVE_HASH,
      uploadedBy: user._id,
      filePath: keyLive,
      storageKey: keyLive,
      fileSize: plainLive.length,
      iv: ivHex,
      blockchainEvidenceId: 1,
      blockchainMode: 'live',
      status: 'verified',
    });

    rpcCalls.length = 0;
    const histRes = await fetch(`${appUrl}/api/evidence/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ evidenceDbId: String(histEv._id), currentHash: histInfo[1] }),
    });
    assert.equal(histRes.status, 200);
    const histBody = await histRes.json();
    assert.equal(histBody.match, true);
    assert.equal(histBody.verificationSource, 'historical_snapshot');
    assert.match(histBody.trustNotice, /not an independent live RPC query/i);
    assert.equal(rpcCalls.length, 0);

    const liveRes = await fetch(`${appUrl}/api/evidence/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ evidenceDbId: String(liveEv._id), currentHash: LIVE_HASH }),
    });
    assert.equal(liveRes.status, 200);
    const liveBody = await liveRes.json();
    assert.equal(liveBody.match, true);
    assert.equal(liveBody.verificationSource, 'live_blockchain');
    assert.ok(rpcCalls.some((c) => c.method === 'eth_call'));
  });
});
