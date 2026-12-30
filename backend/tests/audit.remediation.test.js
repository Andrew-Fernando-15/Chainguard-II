import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { Readable } from 'stream';
import { pipeline } from 'stream/promises';
import jwt from 'jsonwebtoken';
import { ethers } from 'ethers';
import { fileURLToPath } from 'url';
import { installInMemoryMongoose } from './helpers/mockDb.js';
import { createApp, getAllowedOriginRegex } from '../src/app.js';
import { resolveMongoUri } from '../src/server.js';
import User from '../src/models/User.js';
import Case from '../src/models/Case.js';
import Evidence from '../src/models/Evidence.js';
import {
  createSupabaseStorage,
  StorageTimeoutError,
} from '../src/services/storage.js';
import { createEncryptStreamWithKey } from '../src/utils/crypto.js';
import { runEvidenceMigration } from '../src/scripts/migrateEvidenceToCloud.js';
import {
  HISTORICAL_CONTRACT_ADDRESS,
  HISTORICAL_EVIDENCE_IDS,
  isHistoricalEvidenceId,
  initHistoricalSnapshot,
  resetHistoricalSnapshotForTests,
} from '../src/services/historicalChain.js';
import {
  addEvidenceOnChain,
  resetBlockchainCacheForTests,
} from '../src/services/blockchain.js';
import { extractApiErrorMessage } from '../../chainguard/src/services/api.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONTRACT_JSON_PATH = path.resolve(__dirname, '../src/data/evidence-contract.json');
const TEST_JWT_SECRET = 'test_jwt_secret_for_remediation_suite_001';
const TEST_ENCRYPTION_KEY = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
const TEMP_UPLOADS_DIR = path.join(os.tmpdir(), 'chainguard-uploads');

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

describe('Phase A Audit Remediation Regression Suite', () => {
  let db;
  let server;
  let baseUrl;
  let savedEnv;
  let officerUser;
  let officerToken;
  let activeTransfers = 0;
  let streamMode = 'ok';
  const objectStore = new Map();
  let uploadFailOnCall = null;
  let uploadCallCount = 0;
  const deletedKeys = [];

  function makeCountingStream(buf, { emitErrorAfterFirstChunk = false } = {}) {
    activeTransfers += 1;
    let released = false;
    const releaseOnce = () => {
      if (!released) {
        released = true;
        activeTransfers = Math.max(0, activeTransfers - 1);
      }
    };
    const stream = new Readable({
      read() {
        if (emitErrorAfterFirstChunk) {
          this.push(buf.subarray(0, 4));
          process.nextTick(() => this.destroy(new Error('Simulated upstream read error')));
          return;
        }
        this.push(buf);
        this.push(null);
      },
    });
    stream.once('end', releaseOnce);
    stream.once('close', releaseOnce);
    stream.once('error', releaseOnce);
    return stream;
  }

  const controllableStorage = {
    bucket: 'test-bucket',
    baseUrl: 'https://test.supabase.co',
    getActiveTransfers: () => activeTransfers,
    async uploadFileStream(key, filePath) {
      uploadCallCount += 1;
      activeTransfers += 1;
      try {
        if (uploadFailOnCall && uploadCallCount === uploadFailOnCall) {
          throw new Error(`Simulated upload failure on call #${uploadCallCount}`);
        }
        const buf = fs.readFileSync(filePath);
        objectStore.set(key, buf);
        return { key, sizeBytes: buf.length };
      } finally {
        activeTransfers -= 1;
      }
    },
    async downloadObjectStream(key) {
      if (streamMode === 'upstream_error') {
        return makeCountingStream(Buffer.from('partial-chunk'), { emitErrorAfterFirstChunk: true });
      }
      if (streamMode === 'large') {
        return makeCountingStream(crypto.randomBytes(2 * 1024 * 1024));
      }
      const buf = objectStore.get(key) || Buffer.from('default-encrypted-bytes');
      return makeCountingStream(buf);
    },
    async deleteObject(key) {
      deletedKeys.push(key);
      objectStore.delete(key);
    },
  };

  before(async () => {
    savedEnv = {
      JWT_SECRET: process.env.JWT_SECRET,
      ENCRYPTION_KEY: process.env.ENCRYPTION_KEY,
      API_RATE_LIMIT_MAX: process.env.API_RATE_LIMIT_MAX,
      UPLOAD_RATE_LIMIT_MAX: process.env.UPLOAD_RATE_LIMIT_MAX,
      CORS_ORIGIN_REGEX: process.env.CORS_ORIGIN_REGEX,
    };
    process.env.JWT_SECRET = TEST_JWT_SECRET;
    process.env.ENCRYPTION_KEY = TEST_ENCRYPTION_KEY;
    process.env.API_RATE_LIMIT_MAX = '10000';
    process.env.UPLOAD_RATE_LIMIT_MAX = '10000';
    delete process.env.CORS_ORIGIN_REGEX;

    db = installInMemoryMongoose();
    const app = createApp({
      evidenceDeps: {
        storageProvider: controllableStorage,
        blockchain: {
          addEvidenceOnChain: async () => null,
          verifyEvidenceOnChain: async () => true,
          getEvidenceInfoOnChain: async () => ['CASE-REM-1', '0'.repeat(64), '0x11', 1790000000],
          logCustodyOnChain: async () => null,
          getContractAddress: async () => HISTORICAL_CONTRACT_ADDRESS,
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
    objectStore.clear();
    activeTransfers = 0;
    streamMode = 'ok';
    uploadFailOnCall = null;
    uploadCallCount = 0;
    deletedKeys.length = 0;

    if (fs.existsSync(TEMP_UPLOADS_DIR)) {
      for (const f of fs.readdirSync(TEMP_UPLOADS_DIR)) {
        fs.rmSync(path.join(TEMP_UPLOADS_DIR, f), { force: true });
      }
    }

    officerUser = await User.create({
      name: 'Inspector Audit',
      email: 'audit@cg.test',
      password: 'h',
      position: 'Police',
      role: 'Investigating Officer',
    });
    officerToken = jwt.sign(
      { id: String(officerUser._id), position: 'Police', role: 'Investigating Officer', name: officerUser.name },
      TEST_JWT_SECRET
    );
    await Case.create({
      caseId: 'CASE-REM-1',
      name: 'Remediation Test Case',
      status: 'Active',
      allottedTo: ['Inspector Audit'],
    });
  });

  it('1 & 2. releases semaphore slot on synchronous decryption failure and pre-pipeline activity logging error', async () => {
    // Malformed IV triggers synchronous throw in getDecryptStream() AFTER downloadObjectStream()
    const badIvEv = await Evidence.create({
      caseId: 'CASE-REM-1',
      category: 'FIR Copy',
      fileName: 'bad_iv.pdf',
      fileHash: 'a'.repeat(64),
      uploadedBy: officerUser._id,
      filePath: 'uploads/bad_iv.enc',
      storageKey: 'uploads/bad_iv.enc',
      fileSize: 16,
      iv: 'invalid-short-iv',
      blockchainEvidenceId: 1,
      blockchainMode: 'live',
    });

    for (const ep of [`/api/evidence/download/${badIvEv._id}`, `/api/evidence/view/${badIvEv._id}`]) {
      const res = await fetch(`${baseUrl}${ep}`, {
        headers: { Authorization: `Bearer ${officerToken}` },
      });
      assert.equal(res.status, 500);
      assert.equal(activeTransfers, 0, `Semaphore leaked on ${ep}`);
    }

    const verifyRes = await fetch(`${baseUrl}/api/evidence/verify`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${officerToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ evidenceDbId: String(badIvEv._id) }),
    });
    assert.equal(verifyRes.status, 500);
    assert.equal(activeTransfers, 0, 'Semaphore leaked on /verify with bad IV');

    // Simulate synchronous error during logActivity/filename handling after downloadObjectStream
    const undefinedFileNameEv = await Evidence.create({
      caseId: 'CASE-REM-1',
      category: 'FIR Copy',
      fileName: undefined,
      fileHash: 'b'.repeat(64),
      uploadedBy: officerUser._id,
      filePath: 'uploads/no_name.enc',
      storageKey: 'uploads/no_name.enc',
      fileSize: 16,
      iv: crypto.randomBytes(16).toString('hex'),
    });
    const viewErrRes = await fetch(`${baseUrl}/api/evidence/view/${undefinedFileNameEv._id}`, {
      headers: { Authorization: `Bearer ${officerToken}` },
    });
    assert.equal(viewErrRes.status, 500);
    assert.equal(activeTransfers, 0, 'Semaphore leaked when /view threw before pipeline');
  });

  it('3. releases semaphore on client disconnect and upstream stream failure', async () => {
    const plain = Buffer.from('stream-disconnect-test');
    const ivHex = crypto.randomBytes(16).toString('hex');
    const chunks = [];
    await pipeline(
      Readable.from([plain]),
      createEncryptStreamWithKey(Buffer.from(TEST_ENCRYPTION_KEY, 'utf8'), ivHex),
      async function (s) { for await (const c of s) chunks.push(c); }
    );
    objectStore.set('uploads/stream_ok.enc', Buffer.concat(chunks));

    const ev = await Evidence.create({
      caseId: 'CASE-REM-1',
      category: 'FIR Copy',
      fileName: 'stream.bin',
      fileHash: sha256(plain),
      uploadedBy: officerUser._id,
      filePath: 'uploads/stream_ok.enc',
      storageKey: 'uploads/stream_ok.enc',
      fileSize: plain.length,
      iv: ivHex,
    });

    // Upstream read error mid-stream
    streamMode = 'upstream_error';
    const upstreamRes = await fetch(`${baseUrl}/api/evidence/download/${ev._id}`, {
      headers: { Authorization: `Bearer ${officerToken}` },
    });
    assert.equal(upstreamRes.status, 200);
    await assert.rejects(() => upstreamRes.arrayBuffer());
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(activeTransfers, 0);

    // Client abort mid-download
    streamMode = 'large';
    const ac = new AbortController();
    const res = await fetch(`${baseUrl}/api/evidence/download/${ev._id}`, {
      headers: { Authorization: `Bearer ${officerToken}` },
      signal: ac.signal,
    });
    const reader = res.body.getReader();
    await reader.read();
    ac.abort();
    await reader.cancel().catch(() => {});
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(activeTransfers, 0);
  });

  it('4 & 5. aborts stalled upload and download requests on timeout and releases semaphore without retrying uploads', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-timeout-test-'));
    let uploadAttempts = 0;
    let hangingServer;

    try {
      hangingServer = http.createServer((req, res) => {
        if (req.method === 'POST') {
          uploadAttempts += 1;
          // Intentionally never respond to simulate stalled upload
          req.resume();
          return;
        }
        if (req.method === 'GET' && req.url.includes('stalled-headers')) {
          // Intentionally never send response headers
          return;
        }
        if (req.method === 'GET' && req.url.includes('stalled-body')) {
          res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
          res.write(Buffer.from('partial'));
          // Intentionally stall before ending body
        }
      });

      await new Promise((resolve) => hangingServer.listen(0, '127.0.0.1', resolve));
      const hangUrl = `http://127.0.0.1:${hangingServer.address().port}`;

      const storage = createSupabaseStorage({
        url: hangUrl,
        secretKey: 'valid-non-placeholder-test-secret-key-01',
        bucket: 'chainguard-evidence',
        maxConcurrent: 1,
        timeoutMs: 350,
      });

      const localFile = path.join(tmpDir, 'payload.enc');
      fs.writeFileSync(localFile, Buffer.from('test-timeout-bytes'));

      await assert.rejects(
        () => storage.uploadFileStream('uploads/stall.enc', localFile),
        (err) => err instanceof StorageTimeoutError && err.statusCode === 504
      );
      assert.equal(uploadAttempts, 1, 'Upload must not be retried blindly');
      assert.equal(storage.getActiveTransfers(), 0);

      // Stalled download headers
      await assert.rejects(
        () => storage.downloadObjectStream('uploads/stalled-headers.enc'),
        (err) => err instanceof StorageTimeoutError && err.statusCode === 504
      );
      assert.equal(storage.getActiveTransfers(), 0);

      // Stalled download body after headers
      const bodyStream = await storage.downloadObjectStream('uploads/stalled-body.enc');
      await assert.rejects(async () => {
        for await (const _chunk of bodyStream) {
          // wait for inactivity timeout
        }
      }, /timed out/i);
      assert.equal(storage.getActiveTransfers(), 0);
    } finally {
      hangingServer?.closeAllConnections?.();
      await new Promise((resolve) => hangingServer?.close(resolve) || resolve());
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('6, 7 & 8. enforces matchedCount===1, normalizes uppercase SHA-256, rejects malformed hashes, and blocks target mismatches in migration', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-mig-audit-'));
    const uploadsDir = path.join(tmpDir, 'uploads');
    fs.mkdirSync(uploadsDir, { recursive: true });
    const statePath = path.join(tmpDir, 'state.json');

    const legacyKey = '12345678901234567890123456789012';
    const newKey = 'b9c8d7e6f5a4938271605f4e3d2c1b0a';
    const content = Buffer.from('uppercase-hash-migration-test');
    const iv = crypto.randomBytes(16).toString('hex');
    const encName = `1791822000000_${iv}.enc`;

    try {
      await pipeline(
        Readable.from([content]),
        createEncryptStreamWithKey(Buffer.from(legacyKey, 'utf8'), iv),
        fs.createWriteStream(path.join(uploadsDir, encName))
      );

      const upperHash = sha256(content).toUpperCase();
      const doc = {
        _id: 'ev-upper-1',
        caseId: 'CASE-REM-1',
        fileName: 'upper.txt',
        fileHash: upperHash,
        fileSize: content.length,
        filePath: `uploads/${encName}`,
        iv,
        blockchainEvidenceId: 44,
      };
      const snapMap = new Map([[44, { evidenceId: 44, fileHash: upperHash }]]);

      const remote = new Map();
      const storage = {
        bucket: 'staging-bucket',
        baseUrl: 'https://staging.supabase.co',
        async objectExists(k) { return remote.has(k); },
        async uploadFileStream(k, p) { remote.set(k, fs.readFileSync(p)); return { key: k }; },
        async downloadObjectStream(k) { return Readable.from([remote.get(k)]); },
      };

      // 6. matchedCount: 0 must fail and NOT mark atlas_updated
      await assert.rejects(
        () => runEvidenceMigration({
          backupUploadsDir: uploadsDir,
          stateFilePath: statePath,
          legacyKeyString: legacyKey,
          newKeyString: newKey,
          storage,
          evidenceDocs: [doc],
          updateEvidenceRecord: async () => ({ matchedCount: 0 }),
          snapshotRecordsByChainId: snapMap,
          targetMeta: { storageBucket: 'staging-bucket', supabaseUrl: 'https://staging.supabase.co', mongoDbName: 'staging_db' },
        }),
        /matchedCount === 1/i
      );

      const midState = JSON.parse(fs.readFileSync(statePath, 'utf8'));
      assert.equal(midState.records['ev-upper-1'].status, 'verified_uploaded');
      assert.equal(midState.target.storageBucket, 'staging-bucket');
      assert.equal(midState.target.mongoDbName, 'staging_db');
      assert.equal(midState.migrationVersion, 1);
      // Ensure no secrets or connection strings in manifest
      const rawManifestText = fs.readFileSync(statePath, 'utf8');
      assert.equal(rawManifestText.includes(newKey), false);
      assert.equal(rawManifestText.includes(legacyKey), false);

      // 8. Different target bucket/db must fail safely without skipping/mutating
      await assert.rejects(
        () => runEvidenceMigration({
          backupUploadsDir: uploadsDir,
          stateFilePath: statePath,
          legacyKeyString: legacyKey,
          newKeyString: newKey,
          storage: { ...storage, bucket: 'prod-bucket' },
          evidenceDocs: [doc],
          updateEvidenceRecord: async () => ({ matchedCount: 1 }),
          snapshotRecordsByChainId: snapMap,
          targetMeta: { storageBucket: 'prod-bucket', supabaseUrl: 'https://prod.supabase.co', mongoDbName: 'prod_db' },
        }),
        /target mismatch/i
      );

      // 7. Resume against matching staging target succeeds with uppercase SHA-256 while preserving original doc.fileHash
      const okRes = await runEvidenceMigration({
        backupUploadsDir: uploadsDir,
        stateFilePath: statePath,
        legacyKeyString: legacyKey,
        newKeyString: newKey,
        storage,
        evidenceDocs: [doc],
        updateEvidenceRecord: async () => ({ matchedCount: 1 }),
        snapshotRecordsByChainId: snapMap,
        targetMeta: { storageBucket: 'staging-bucket', supabaseUrl: 'https://staging.supabase.co', mongoDbName: 'staging_db' },
      });
      assert.equal(okRes.resumedFromVerifiedUpload, 1);
      assert.equal(okRes.migrated, 1);
      assert.equal(doc.fileHash, upperHash);

      // Malformed hash must be rejected
      await assert.rejects(
        () => runEvidenceMigration({
          backupUploadsDir: uploadsDir,
          stateFilePath: path.join(tmpDir, 'bad-hash-state.json'),
          legacyKeyString: legacyKey,
          newKeyString: newKey,
          storage,
          evidenceDocs: [{ ...doc, _id: 'bad-hash', fileHash: 'not-a-64-hex-hash' }],
          updateEvidenceRecord: async () => ({ matchedCount: 1 }),
          dryRun: true,
          targetMeta: { storageBucket: 'staging-bucket', supabaseUrl: 'https://staging.supabase.co', mongoDbName: 'staging_db' },
        }),
        /Malformed/i
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('9 & 15. preserves committed first file on second-file failure (207) and rejects client-supplied hash mismatch (400)', async () => {
    // 15. Single-file upload with mismatched client hash -> 400, zero storage upload, zero temp files
    const badForm = new FormData();
    badForm.append('caseId', 'CASE-REM-1');
    badForm.append('category', 'FIR Copy');
    badForm.append('fileHash', '0'.repeat(64));
    badForm.append('file', new Blob(['real-content'], { type: 'text/plain' }), 'mismatch.txt');

    const badRes = await fetch(`${baseUrl}/api/evidence/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${officerToken}` },
      body: badForm,
    });
    assert.equal(badRes.status, 400);
    assert.equal(uploadCallCount, 0);
    assert.equal(db.stores.evidences.length, 0);

    // 9. Multi-file upload: file 1 succeeds, file 2 fails storage upload -> 207, file 1 preserved!
    uploadFailOnCall = 2;
    const multiForm = new FormData();
    multiForm.append('caseId', 'CASE-REM-1');
    multiForm.append('category', 'FIR Copy');
    multiForm.append('files', new Blob(['first-file-ok'], { type: 'text/plain' }), 'first.txt');
    multiForm.append('files', new Blob(['second-file-fails'], { type: 'text/plain' }), 'second.txt');

    const multiRes = await fetch(`${baseUrl}/api/evidence/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${officerToken}` },
      body: multiForm,
    });
    assert.equal(multiRes.status, 207);
    const multiBody = await multiRes.json();
    assert.equal(multiBody.partialSuccess, true);
    assert.equal(multiBody.evidences.length, 1);
    assert.equal(multiBody.failedFiles.length, 1);
    assert.equal(multiBody.failedFiles[0].fileName, 'second.txt');
    // Committed file 1 MUST NOT be deleted from storage or DB
    assert.equal(db.stores.evidences.length, 1);
    assert.equal(objectStore.has(db.stores.evidences[0].storageKey), true);
    assert.equal(deletedKeys.length, 0);

    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(fs.readdirSync(TEMP_UPLOADS_DIR), []);
  });

  it('10. prevents historical records from being redirected to a live contract and blocks live writes colliding with historical namespace', async () => {
    resetHistoricalSnapshotForTests();
    initHistoricalSnapshot();

    for (const id of HISTORICAL_EVIDENCE_IDS) {
      assert.equal(
        isHistoricalEvidenceId(id, {
          blockchainMode: 'live',
          blockchainContractAddress: '0x9999999999999999999999999999999999999999',
        }),
        true,
        `ID #${id} must never redirect to live contract`
      );
    }

    // Simulated live RPC emitting EvidenceAdded with reserved historical ID #44
    const artifact = JSON.parse(fs.readFileSync(CONTRACT_JSON_PATH, 'utf8'));
    const iface = new ethers.Interface(artifact.abi);
    const liveContractAddr = '0x3333333333333333333333333333333333333333';
    const wallet = ethers.Wallet.createRandom();

    const evAddedTopic = iface.getEvent('EvidenceAdded').topicHash;
    const encodedData = ethers.AbiCoder.defaultAbiCoder().encode(
      ['string', 'string'],
      ['CASE-LIVE', 'c'.repeat(64)]
    );
    const id44Topic = ethers.zeroPadValue(ethers.toBeHex(44), 32);
    const uploaderTopic = ethers.zeroPadValue(wallet.address, 32);

    let lastTxHash = '0x' + 'd'.repeat(64);
    const fakeRpc = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const batch = Array.isArray(body) ? body : [body];
      const out = batch.map((r) => {
        let result = null;
        if (r.method === 'eth_chainId') result = '0x539';
        else if (r.method === 'net_version') result = '1337';
        else if (r.method === 'eth_blockNumber') result = '0xa';
        else if (r.method === 'eth_getBlockByNumber') {
          result = {
            number: '0xa',
            hash: '0x' + '1'.repeat(64),
            parentHash: '0x' + '0'.repeat(64),
            nonce: '0x0000000000000000',
            sha3Uncles: '0x' + '2'.repeat(64),
            logsBloom: '0x' + '0'.repeat(512),
            transactionsRoot: '0x' + '3'.repeat(64),
            stateRoot: '0x' + '4'.repeat(64),
            receiptsRoot: '0x' + '5'.repeat(64),
            miner: '0x' + '0'.repeat(40),
            difficulty: '0x0',
            extraData: '0x',
            gasLimit: '0x1c9c380',
            gasUsed: '0x0',
            timestamp: '0x69000000',
            baseFeePerGas: '0x3b9aca00',
            transactions: [],
            uncles: [],
          };
        } else if (r.method === 'eth_getTransactionCount') result = '0x0';
        else if (r.method === 'eth_maxPriorityFeePerGas') result = '0x3b9aca00';
        else if (r.method === 'eth_feeHistory') result = { oldestBlock: '0x1', baseFeePerGas: ['0x3b9aca00', '0x3b9aca00'], gasUsedRatio: [0.1] };
        else if (r.method === 'eth_estimateGas') result = '0x52080';
        else if (r.method === 'eth_gasPrice') result = '0x3b9aca00';
        else if (r.method === 'eth_sendRawTransaction') {
          lastTxHash = ethers.keccak256(r.params[0]);
          result = lastTxHash;
        } else if (r.method === 'eth_getTransactionReceipt') {
          result = {
            transactionHash: lastTxHash,
            transactionIndex: '0x0',
            blockNumber: '0xa',
            blockHash: '0x' + 'e'.repeat(64),
            from: wallet.address,
            to: liveContractAddr,
            gasUsed: '0x5208',
            cumulativeGasUsed: '0x5208',
            effectiveGasPrice: '0x3b9aca00',
            type: '0x2',
            status: '0x1',
            logsBloom: '0x' + '0'.repeat(512),
            logs: [{
              address: liveContractAddr,
              topics: [evAddedTopic, id44Topic, uploaderTopic],
              data: encodedData,
              blockNumber: '0xa',
              transactionHash: lastTxHash,
              transactionIndex: '0x0',
              blockHash: '0x' + 'e'.repeat(64),
              logIndex: '0x0',
              removed: false,
            }],
          };
        }
        return { jsonrpc: '2.0', id: r.id, result };
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(Array.isArray(body) ? out : out[0]));
    });

    const tmpContractFile = path.join(os.tmpdir(), `cg-live-contract-${Date.now()}.json`);
    fs.writeFileSync(tmpContractFile, JSON.stringify({ address: liveContractAddr, abi: artifact.abi }));
    const prevRpc = process.env.BLOCKCHAIN_RPC;
    const prevPath = process.env.DEPLOYED_CONTRACT_PATH;
    const prevPriv = process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY;

    try {
      await new Promise((resolve) => fakeRpc.listen(0, '127.0.0.1', resolve));
      process.env.BLOCKCHAIN_RPC = `http://127.0.0.1:${fakeRpc.address().port}`;
      process.env.DEPLOYED_CONTRACT_PATH = tmpContractFile;
      process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY = wallet.privateKey;
      resetBlockchainCacheForTests();

      await assert.rejects(
        () => addEvidenceOnChain('CASE-LIVE', 'c'.repeat(64)),
        /collides with reserved historical snapshot IDs/i
      );
    } finally {
      fakeRpc.closeAllConnections?.();
      await new Promise((resolve) => fakeRpc.close(resolve));
      fs.rmSync(tmpContractFile, { force: true });
      if (prevRpc === undefined) delete process.env.BLOCKCHAIN_RPC;
      else process.env.BLOCKCHAIN_RPC = prevRpc;
      if (prevPath === undefined) delete process.env.DEPLOYED_CONTRACT_PATH;
      else process.env.DEPLOYED_CONTRACT_PATH = prevPath;
      if (prevPriv === undefined) delete process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY;
      else process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY = prevPriv;
      resetBlockchainCacheForTests();
    }
  });

  it('11 & 12. verifies ChainOfCustody has single timeline banner and Blob-based API error JSON parsing', async () => {
    // 11. Duplicate banner removed from ChainOfCustody.jsx
    const custodySrc = fs.readFileSync(
      path.resolve(__dirname, '../../chainguard/src/pages/ChainOfCustody.jsx'),
      'utf8'
    );
    const bannerMatches = custodySrc.match(/not an independent live RPC query/g) || [];
    assert.equal(bannerMatches.length, 1, 'Expected exactly 1 Historical Snapshot banner in ChainOfCustody.jsx');
    const headerCloseIdx = custodySrc.indexOf('Allotted Officers & Stats');
    const bannerIdx = custodySrc.indexOf('not an independent live RPC query');
    assert.ok(bannerIdx > headerCloseIdx, 'Banner must appear after the case header card, above the timeline');

    // 12. Blob-based error response parsing in extractApiErrorMessage()
    const blobPayload = new Blob(
      [JSON.stringify({ error: 'Forensic users are restricted to View only. Downloading is forbidden.' })],
      { type: 'application/json' }
    );
    const axiosErr = { response: { status: 403, data: blobPayload } };
    const parsedMsg = await extractApiErrorMessage(axiosErr, 'Fallback');
    assert.equal(parsedMsg, 'Forensic users are restricted to View only. Downloading is forbidden.');
    assert.equal(axiosErr.response.data.error, 'Forensic users are restricted to View only. Downloading is forbidden.');

    const caseDetailSrc = fs.readFileSync(
      path.resolve(__dirname, '../../chainguard/src/pages/CaseDetail.jsx'),
      'utf8'
    );
    assert.ok(caseDetailSrc.includes('extractApiErrorMessage'));
  });

  it('13 & 14. rejects production startup without MONGO_URI and invalid CORS_ORIGIN_REGEX at startup', () => {
    assert.throws(
      () => resolveMongoUri({ NODE_ENV: 'production', MONGO_URI: '' }),
      /MONGO_URI environment variable is required/i
    );
    assert.equal(resolveMongoUri({ NODE_ENV: 'development', MONGO_URI: '' }), 'mongodb://localhost:27017/chainguard');

    assert.throws(
      () => getAllowedOriginRegex({ CORS_ORIGIN_REGEX: '[unclosed(' }),
      /Invalid CORS_ORIGIN_REGEX/i
    );

    process.env.CORS_ORIGIN_REGEX = '[unclosed(';
    assert.throws(() => createApp(), /Invalid CORS_ORIGIN_REGEX/i);
    delete process.env.CORS_ORIGIN_REGEX;
  });
});
