import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { Readable } from 'stream';
import { pipeline } from 'stream/promises';
import { runEvidenceMigration } from '../src/scripts/migrateEvidenceToCloud.js';
import { createEncryptStreamWithKey } from '../src/utils/crypto.js';

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

describe('Migration dry-run immutability and .bak manifest recovery', () => {
  const LEGACY_KEY = '12345678901234567890123456789012';
  const NEW_KEY = 'a9f8e7d6c5b4a39281706f5e4d3c2b1a';
  const TARGET_META = {
    storageBucket: 'recovery-test-bucket',
    supabaseUrl: 'https://recovery-test.supabase.co',
    mongoDbName: 'chainguard_recovery_test',
  };
  let tempDirs = [];

  beforeEach(() => {
    fs.rmSync(path.join(os.tmpdir(), 'chainguard-migration'), { recursive: true, force: true });
  });

  afterEach(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  async function createFixture() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-mig-rec-'));
    tempDirs.push(dir);
    const uploadsDir = path.join(dir, 'uploads');
    fs.mkdirSync(uploadsDir, { recursive: true });
    const statePath = path.join(dir, 'state.json');

    const docs = [];
    const snapshotMap = new Map();
    for (let i = 0; i < 2; i++) {
      const content = crypto.randomBytes(2048 + i * 512);
      const iv = crypto.randomBytes(16).toString('hex');
      const encName = `${1791821900000 + i}_${iv}.enc`;
      await pipeline(
        Readable.from([content]),
        createEncryptStreamWithKey(Buffer.from(LEGACY_KEY, 'utf8'), iv),
        fs.createWriteStream(path.join(uploadsDir, encName))
      );
      const hash = sha256(content);
      const chainId = 44 + i;
      docs.push({
        _id: `ev-rec-${i}`,
        caseId: 'CASE-10239',
        fileName: `file_${i}.bin`,
        fileHash: hash,
        fileSize: content.length,
        filePath: `uploads/${encName}`,
        iv,
        blockchainEvidenceId: chainId,
      });
      snapshotMap.set(chainId, { evidenceId: chainId, fileHash: hash });
    }
    return { uploadsDir, statePath, docs, snapshotMap };
  }

  it('rejects identical legacy/new key and placeholder new key', async () => {
    const fx = await createFixture();
    await assert.rejects(
      () => runEvidenceMigration({
        backupUploadsDir: fx.uploadsDir,
        stateFilePath: fx.statePath,
        legacyKeyString: LEGACY_KEY,
        newKeyString: LEGACY_KEY,
        storage: null,
        evidenceDocs: fx.docs,
        updateEvidenceRecord: async () => {},
        dryRun: true,
        targetMeta: TARGET_META,
      }),
      /placeholder|distinct/i
    );
  });

  it('leaves backup files, DB, and state manifest untouched on dry-run', async () => {
    const fx = await createFixture();
    const beforeHashes = fs.readdirSync(fx.uploadsDir).map((f) => sha256(fs.readFileSync(path.join(fx.uploadsDir, f))));
    let dbUpdates = 0;

    const summary = await runEvidenceMigration({
      backupUploadsDir: fx.uploadsDir,
      stateFilePath: fx.statePath,
      legacyKeyString: LEGACY_KEY,
      newKeyString: NEW_KEY,
      storage: null,
      evidenceDocs: fx.docs,
      updateEvidenceRecord: async () => { dbUpdates += 1; },
      snapshotRecordsByChainId: fx.snapshotMap,
      dryRun: true,
      targetMeta: TARGET_META,
    });

    assert.equal(summary.dryRunVerified, 2);
    assert.equal(dbUpdates, 0);
    assert.equal(fs.existsSync(fx.statePath), false);
    const afterHashes = fs.readdirSync(fx.uploadsDir).map((f) => sha256(fs.readFileSync(path.join(fx.uploadsDir, f))));
    assert.deepEqual(afterHashes, beforeHashes);
    assert.deepEqual(fs.readdirSync(path.join(os.tmpdir(), 'chainguard-migration')), []);
  });

  it('recovers from corrupted primary state manifest using .bak and resumes from verified upload', async () => {
    const fx = await createFixture();
    const objects = new Map();
    let uploadCount = 0;
    const storage = {
      async objectExists(k) { return objects.has(k); },
      async uploadFileStream(k, p) { uploadCount += 1; objects.set(k, fs.readFileSync(p)); return { key: k }; },
      async downloadObjectStream(k) { return Readable.from([objects.get(k)]); },
    };

    let failDb = true;
    const dbUpdates = [];
    await assert.rejects(
      () => runEvidenceMigration({
        backupUploadsDir: fx.uploadsDir,
        stateFilePath: fx.statePath,
        legacyKeyString: LEGACY_KEY,
        newKeyString: NEW_KEY,
        storage,
        evidenceDocs: fx.docs,
        updateEvidenceRecord: async (id, fields) => {
          if (id === 'ev-rec-1' && failDb) throw new Error('Simulated DB interruption');
          dbUpdates.push({ id, fields });
        },
        snapshotRecordsByChainId: fx.snapshotMap,
        targetMeta: TARGET_META,
      }),
      /Simulated DB interruption/
    );

    assert.equal(uploadCount, 2);
    assert.equal(fs.existsSync(`${fx.statePath}.bak`), true);

    // Corrupt primary state.json
    fs.writeFileSync(fx.statePath, '{BROKEN_JSON', 'utf8');
    failDb = false;

    const resumed = await runEvidenceMigration({
      backupUploadsDir: fx.uploadsDir,
      stateFilePath: fx.statePath,
      legacyKeyString: LEGACY_KEY,
      newKeyString: NEW_KEY,
      storage,
      evidenceDocs: fx.docs,
      updateEvidenceRecord: async (id, fields) => { dbUpdates.push({ id, fields }); },
      snapshotRecordsByChainId: fx.snapshotMap,
      targetMeta: TARGET_META,
    });

    assert.equal(resumed.skippedAlreadyMigrated, 1);
    assert.equal(resumed.resumedFromVerifiedUpload, 1);
    assert.equal(resumed.migrated, 1);
    // Must not re-upload ev-rec-1 because it was verified in storage!
    assert.equal(uploadCount, 2);
    assert.equal(dbUpdates.length, 2);
  });
});
