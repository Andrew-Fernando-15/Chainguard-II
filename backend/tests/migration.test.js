import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'path';
import crypto from 'node:crypto';
import { Readable } from 'stream';
import { pipeline } from 'stream/promises';
import { runEvidenceMigration } from '../src/scripts/migrateEvidenceToCloud.js';
import { createEncryptStreamWithKey, createDecryptStreamWithKey } from '../src/utils/crypto.js';

function createInMemoryStorage({ failOnUploadKey = null } = {}) {
  const objects = new Map();
  return {
    objects,
    async objectExists(key) {
      return objects.has(key);
    },
    async uploadFileStream(key, filePath, { upsert = false } = {}) {
      if (failOnUploadKey && key.includes(failOnUploadKey)) {
        throw new Error('Simulated upload interruption');
      }
      if (!upsert && objects.has(key)) {
        throw new Error(`Object already exists (no overwrite): ${key}`);
      }
      objects.set(key, fs.readFileSync(filePath));
      return { key };
    },
    async downloadObjectStream(key) {
      if (!objects.has(key)) {
        const err = new Error('Not found');
        err.statusCode = 404;
        throw err;
      }
      return Readable.from(objects.get(key));
    },
  };
}

test('resumable evidence migration verifies hashes, recovers from interruption, and never overwrites verified objects', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-mig-test-'));
  const uploadsDir = path.join(tmpDir, 'uploads');
  fs.mkdirSync(uploadsDir, { recursive: true });
  const statePath = path.join(tmpDir, 'state', 'migration-state.json');

  const legacyKeyStr = 'test-legacy-32-byte-key-00000001';
  const newKeyStr = 'test-new-prod-32-byte-key-999992';
  const legacyBuf = Buffer.from(legacyKeyStr, 'utf8');
  const newBuf = Buffer.from(newKeyStr, 'utf8');

  try {
    const fixtures = [
      { id: 'ev1', caseId: 'CASE-10231', fileName: 'doc1.pdf', content: Buffer.from('Evidence payload one %PDF-1.4'), chainId: 46 },
      { id: 'ev2', caseId: 'CASE-10239', fileName: 'doc2.pdf', content: Buffer.from('Evidence payload two %PDF-1.4'), chainId: 44 },
    ];

    const docs = [];
    const snapshotMap = new Map();

    for (let i = 0; i < fixtures.length; i++) {
      const f = fixtures[i];
      const iv = crypto.randomBytes(16).toString('hex');
      const encName = `${1791821808000 + i}_${iv}.enc`;
      const encPath = path.join(uploadsDir, encName);
      await pipeline(Readable.from(f.content), createEncryptStreamWithKey(legacyBuf, iv), fs.createWriteStream(encPath));
      const sha = crypto.createHash('sha256').update(f.content).digest('hex');

      docs.push({
        _id: f.id,
        caseId: f.caseId,
        fileName: f.fileName,
        fileHash: sha,
        fileSize: f.content.length,
        filePath: `uploads\\${encName}`, // Simulate Windows backslash path
        iv,
        blockchainEvidenceId: f.chainId,
      });
      snapshotMap.set(f.chainId, { evidenceId: f.chainId, fileHash: sha });
    }

    const docsSnapshot = docs.map((d) => ({ ...d }));
    const dbUpdates = new Map();
    const updateEvidenceRecord = async (id, fields) => {
      dbUpdates.set(String(id), fields);
      const doc = docs.find((d) => d._id === id);
      Object.assign(doc, fields);
    };

    const TARGET_META = {
      storageBucket: 'test-migration-bucket',
      supabaseUrl: 'https://test-mig.supabase.co',
      mongoDbName: 'chainguard_test',
    };

    // 1. Dry-run verifies legacy decryption without modifying DB or storage
    const emptyStorage = createInMemoryStorage();
    const drySummary = await runEvidenceMigration({
      backupUploadsDir: uploadsDir,
      stateFilePath: statePath,
      legacyKeyString: legacyKeyStr,
      newKeyString: newKeyStr,
      storage: emptyStorage,
      evidenceDocs: docs,
      updateEvidenceRecord,
      snapshotRecordsByChainId: snapshotMap,
      dryRun: true,
      targetMeta: TARGET_META,
    });
    assert.equal(drySummary.dryRunVerified, 2);
    assert.equal(emptyStorage.objects.size, 0);

    // 2. Simulate interruption on 2nd file upload
    const flakyStorage = createInMemoryStorage({ failOnUploadKey: '1791821808001' });
    await assert.rejects(
      () =>
        runEvidenceMigration({
          backupUploadsDir: uploadsDir,
          stateFilePath: statePath,
          legacyKeyString: legacyKeyStr,
          newKeyString: newKeyStr,
          storage: flakyStorage,
          evidenceDocs: docs,
          updateEvidenceRecord,
          snapshotRecordsByChainId: snapshotMap,
          targetMeta: TARGET_META,
        }),
      /Simulated upload interruption/
    );

    const interruptedState = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    assert.equal(interruptedState.records.ev1.status, 'atlas_updated');
    assert.equal(interruptedState.records.ev2.status, 'failed');
    assert.ok(interruptedState.records.ev2.newIv);

    // 3. Resume migration cleanly without touching already migrated ev1
    const healthyStorage = createInMemoryStorage();
    for (const [k, v] of flakyStorage.objects.entries()) healthyStorage.objects.set(k, v);

    const resumedSummary = await runEvidenceMigration({
      backupUploadsDir: uploadsDir,
      stateFilePath: statePath,
      legacyKeyString: legacyKeyStr,
      newKeyString: newKeyStr,
      storage: healthyStorage,
      evidenceDocs: docs,
      updateEvidenceRecord,
      snapshotRecordsByChainId: snapshotMap,
      targetMeta: TARGET_META,
    });

    assert.equal(resumedSummary.skippedAlreadyMigrated, 1);
    assert.equal(resumedSummary.migrated, 1);
    assert.ok(fs.existsSync(`${statePath}.bak`));

    const finalState = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    assert.equal(finalState.records.ev2.status, 'atlas_updated');
    assert.notEqual(finalState.records.ev2.newIv, finalState.records.ev2.originalIv);
    assert.ok(docs[1].filePath.startsWith('uploads/'));
    assert.equal(docs[1].storageProvider, 'supabase');
    assert.equal(docs[1].blockchainMode, 'historical_snapshot');

    // Verify new ciphertext decrypts with newKey + newIv to original plaintext
    const newCipherBuf = healthyStorage.objects.get(docs[1].storageKey);
    const decChunks = [];
    const decipher = createDecryptStreamWithKey(newBuf, docs[1].iv);
    decipher.on('data', (c) => decChunks.push(c));
    await pipeline(Readable.from(newCipherBuf), decipher);
    assert.deepEqual(Buffer.concat(decChunks), fixtures[1].content);

    // 4. Test corrupted existing object halts rather than overwriting
    const corruptStatePath = path.join(tmpDir, 'state', 'corrupt-state.json');
    const preState = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    preState.records.ev1.status = 'uploaded_unverified';
    fs.writeFileSync(corruptStatePath, JSON.stringify(preState));
    healthyStorage.objects.set(preState.records.ev1.destinationObjectKey, Buffer.from('corrupted-bytes'));

    await assert.rejects(
      () =>
        runEvidenceMigration({
          backupUploadsDir: uploadsDir,
          stateFilePath: corruptStatePath,
          legacyKeyString: legacyKeyStr,
          newKeyString: newKeyStr,
          storage: healthyStorage,
          evidenceDocs: docsSnapshot,
          updateEvidenceRecord,
          snapshotRecordsByChainId: snapshotMap,
          targetMeta: TARGET_META,
        }),
      /failed integrity check; halting without overwrite/
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
