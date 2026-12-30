import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { pipeline } from 'stream/promises';
import { fileURLToPath } from 'url';
import mongoose from 'mongoose';
import 'dotenv/config';
import Evidence from '../models/Evidence.js';
import {
  validateEncryptionKey,
  validateLegacyKeyBuffer,
  createDecryptStreamWithKey,
  createEncryptStreamWithKey,
} from '../utils/crypto.js';
import { getStorageAdapter, normalizeStorageKey } from '../services/storage.js';
import { initHistoricalSnapshot, isHistoricalEvidenceId } from '../services/historicalChain.js';

export const MIGRATION_VERSION = 1;

export function normalizeSha256(hash, label = 'SHA-256 hash') {
  if (typeof hash !== 'string') {
    throw new Error(`Invalid ${label}: expected 64-character hexadecimal string`);
  }
  const normalized = hash.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    throw new Error(`Malformed ${label}: must be exactly 64 hexadecimal characters`);
  }
  return normalized;
}

function extractSafeSupabaseHost(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function assertValidTargetObject(target, label) {
  if (!isPlainObject(target)) {
    throw new Error(`Invalid migration ${label}: expected non-empty object.`);
  }
  const normalized = {};
  for (const field of ['storageBucket', 'supabaseHost', 'mongoDbName']) {
    const raw = target[field];
    if (typeof raw !== 'string' || !raw.trim()) {
      throw new Error(`Invalid migration ${label}: missing or empty "${field}".`);
    }
    normalized[field] = raw.trim();
  }
  return normalized;
}

function buildSafeTargetBinding({ storage = null, targetMeta = null, env = process.env } = {}) {
  const rawBucket = targetMeta?.storageBucket || storage?.bucket || env.SUPABASE_STORAGE_BUCKET || null;
  const rawHost = extractSafeSupabaseHost(targetMeta?.supabaseUrl || storage?.baseUrl || env.SUPABASE_URL);
  const rawDbName = targetMeta?.mongoDbName || null;
  return assertValidTargetObject(
    {
      storageBucket: rawBucket,
      supabaseHost: rawHost,
      mongoDbName: rawDbName,
    },
    'currentTarget'
  );
}

function validateTargetBinding(state, currentTarget) {
  if (!isPlainObject(state)) {
    throw new Error('Invalid migration state manifest: expected JSON object.');
  }
  if (state.migrationVersion === undefined || state.migrationVersion === null) {
    throw new Error('Invalid migration state manifest: missing migrationVersion.');
  }
  if (state.migrationVersion !== MIGRATION_VERSION) {
    throw new Error(
      `Incompatible migration state version (${state.migrationVersion}); expected ${MIGRATION_VERSION}.`
    );
  }
  const manifestTarget = assertValidTargetObject(state.target, 'manifest.target');
  const validatedCurrent = assertValidTargetObject(currentTarget, 'currentTarget');
  for (const field of ['storageBucket', 'supabaseHost', 'mongoDbName']) {
    if (manifestTarget[field] !== validatedCurrent[field]) {
      throw new Error(
        `Migration state target mismatch for ${field} (manifest=${manifestTarget[field]}, current=${validatedCurrent[field]}); refusing to mix environments.`
      );
    }
  }
}

function saveStateAtomic(stateFilePath, stateObj) {
  const dir = path.dirname(stateFilePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${stateFilePath}.tmp`;
  const payload = JSON.stringify(stateObj, null, 2) + '\n';
  const fd = fs.openSync(tmpPath, 'w');
  try {
    fs.writeSync(fd, payload, 0, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (fs.existsSync(stateFilePath)) {
    try {
      JSON.parse(fs.readFileSync(stateFilePath, 'utf8'));
      fs.copyFileSync(stateFilePath, `${stateFilePath}.bak`);
    } catch {
      // Never overwrite a good .bak with a corrupted primary file
    }
  }
  fs.renameSync(tmpPath, stateFilePath);
}

function cleanupTemp(filePath) {
  if (!filePath) return;
  try {
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch {
    // ignore cleanup errors
  }
}

async function decryptFileToPlaintextTemp(sourceEncPath, keyBuffer, ivHex, tempDir) {
  const outPath = path.join(tempDir, `plain_${Date.now()}_${crypto.randomBytes(6).toString('hex')}.tmp`);
  const hash = crypto.createHash('sha256');
  let byteLength = 0;

  try {
    const decipher = createDecryptStreamWithKey(keyBuffer, ivHex);
    decipher.on('data', (chunk) => {
      byteLength += chunk.length;
      hash.update(chunk);
    });
    await pipeline(fs.createReadStream(sourceEncPath), decipher, fs.createWriteStream(outPath));
    return {
      plaintextPath: outPath,
      sha256: hash.digest('hex'),
      byteLength,
    };
  } catch (err) {
    cleanupTemp(outPath);
    throw err;
  }
}

async function verifyUploadedObject(storage, objectKey, keyBuffer, ivHex, expectedSha256, expectedSize) {
  const normalizedExpected = normalizeSha256(expectedSha256, 'expected SHA-256');
  const cipherStream = await storage.downloadObjectStream(objectKey);
  const decipher = createDecryptStreamWithKey(keyBuffer, ivHex);
  const hash = crypto.createHash('sha256');
  let byteLength = 0;

  decipher.on('data', (chunk) => {
    byteLength += chunk.length;
    hash.update(chunk);
  });

  await pipeline(cipherStream, decipher);
  const actualSha256 = hash.digest('hex').toLowerCase();
  return {
    matches: actualSha256 === normalizedExpected && byteLength === expectedSize,
    actualSha256,
    byteLength,
  };
}

/**
 * Resumable, idempotent, non-destructive evidence migration runner.
 * Reads original .enc backups read-only, verifies plaintext SHA-256 & size,
 * re-encrypts with a new 32-byte key + fresh IV, uploads to private storage,
 * download-verifies ciphertext, and updates database metadata only after verification.
 */
export async function runEvidenceMigration({
  backupUploadsDir,
  stateFilePath,
  legacyKeyString,
  newKeyString,
  storage,
  evidenceDocs,
  updateEvidenceRecord,
  snapshotRecordsByChainId = null,
  dryRun = false,
  targetMeta = null,
} = {}) {
  const legacyKey = validateLegacyKeyBuffer(legacyKeyString);
  const newKey = validateEncryptionKey(newKeyString);

  if (legacyKey.equals(newKey)) {
    throw new Error('New ENCRYPTION_KEY must be distinct from LEGACY_ENCRYPTION_KEY.');
  }

  const currentTarget = buildSafeTargetBinding({ storage, targetMeta });
  const migrationConfigMeta = {
    algorithm: 'aes-256-ctr',
    dryRun: Boolean(dryRun),
    totalDocsAtStart: evidenceDocs.length,
  };

  let state;
  const bakFilePath = `${stateFilePath}.bak`;
  if (dryRun) {
    if (stateFilePath && fs.existsSync(stateFilePath)) {
      const existingState = JSON.parse(fs.readFileSync(stateFilePath, 'utf8'));
      validateTargetBinding(existingState, currentTarget);
    }
    state = {
      migrationVersion: MIGRATION_VERSION,
      target: currentTarget,
      config: migrationConfigMeta,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      records: {},
    };
  } else if (fs.existsSync(stateFilePath)) {
    try {
      state = JSON.parse(fs.readFileSync(stateFilePath, 'utf8'));
      validateTargetBinding(state, currentTarget);
      state.migrationVersion = MIGRATION_VERSION;
      state.target = { ...(state.target || {}), ...Object.fromEntries(Object.entries(currentTarget).filter(([, v]) => v != null)) };
      state.config = migrationConfigMeta;
      fs.copyFileSync(stateFilePath, bakFilePath);
    } catch (parseErr) {
      if (parseErr instanceof SyntaxError && fs.existsSync(bakFilePath)) {
        console.warn(`Warning: primary state manifest corrupted (${parseErr.message}); recovering from ${bakFilePath}`);
        state = JSON.parse(fs.readFileSync(bakFilePath, 'utf8'));
        validateTargetBinding(state, currentTarget);
        state.migrationVersion = MIGRATION_VERSION;
        state.target = { ...currentTarget };
        state.config = migrationConfigMeta;
        saveStateAtomic(stateFilePath, state);
      } else {
        throw parseErr;
      }
    }
  } else {
    state = {
      migrationVersion: MIGRATION_VERSION,
      target: currentTarget,
      config: migrationConfigMeta,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      records: {},
    };
  }

  const tempDir = path.join(os.tmpdir(), 'chainguard-migration');
  fs.mkdirSync(tempDir, { recursive: true });

  const summary = {
    total: evidenceDocs.length,
    skippedAlreadyMigrated: 0,
    migrated: 0,
    resumedFromVerifiedUpload: 0,
    dryRunVerified: 0,
  };

  for (const doc of evidenceDocs) {
    const idStr = String(doc._id);
    const sourceFileName = path.posix.basename(String(doc.filePath || '').replace(/\\/g, '/'));
    const sourceEncPath = path.join(backupUploadsDir, sourceFileName);

    if (!state.records[idStr]) {
      state.records[idStr] = {
        evidenceId: idStr,
        caseId: doc.caseId,
        fileName: doc.fileName,
        sourceFileName,
        plaintextSha256: doc.fileHash,
        originalIv: doc.iv,
        newIv: null,
        destinationObjectKey: null,
        status: 'pending',
        lastError: null,
        updatedAt: new Date().toISOString(),
      };
      if (!dryRun) {
        saveStateAtomic(stateFilePath, { ...state, updatedAt: new Date().toISOString() });
      }
    }

    const entry = state.records[idStr];
    if (entry.status === 'atlas_updated') {
      summary.skippedAlreadyMigrated += 1;
      continue;
    }

    if (!fs.existsSync(sourceEncPath)) {
      entry.status = 'failed';
      entry.lastError = `Source backup .enc missing: ${sourceEncPath}`;
      entry.updatedAt = new Date().toISOString();
      if (!dryRun) {
        saveStateAtomic(stateFilePath, { ...state, updatedAt: new Date().toISOString() });
      }
      throw new Error(entry.lastError);
    }

    let plaintextPath = null;
    let reencryptedTempPath = null;

    try {
      // 1. Decrypt legacy backup and verify normalized SHA-256 + byte size against MongoDB & snapshot
      const expectedDocHash = normalizeSha256(doc.fileHash, `Evidence(${idStr}).fileHash`);
      const dec = await decryptFileToPlaintextTemp(sourceEncPath, legacyKey, entry.originalIv, tempDir);
      plaintextPath = dec.plaintextPath;

      if (dec.sha256.toLowerCase() !== expectedDocHash || dec.byteLength !== doc.fileSize) {
        throw new Error(
          `Legacy decrypt verification failed for ${idStr} (${doc.fileName}): sha256 or size mismatch`
        );
      }

      if (snapshotRecordsByChainId && doc.blockchainEvidenceId != null) {
        const snapRec = snapshotRecordsByChainId.get(Number(doc.blockchainEvidenceId));
        if (snapRec) {
          const expectedSnapHash = normalizeSha256(snapRec.fileHash, `Snapshot(${doc.blockchainEvidenceId}).fileHash`);
          if (expectedSnapHash !== dec.sha256.toLowerCase()) {
            throw new Error(`Historical snapshot hash mismatch for evidenceId #${doc.blockchainEvidenceId}`);
          }
        }
      }

      if (dryRun) {
        summary.dryRunVerified += 1;
        continue;
      }

      // 2. Check existing object in storage (never overwrite verified or corrupted objects blindly)
      if (entry.destinationObjectKey) {
        const exists = await storage.objectExists(entry.destinationObjectKey);
        if (exists) {
          if (!entry.newIv) {
            throw new Error(`Existing object ${entry.destinationObjectKey} lacks recorded newIv in manifest; halting.`);
          }
          const check = await verifyUploadedObject(
            storage,
            entry.destinationObjectKey,
            newKey,
            entry.newIv,
            doc.fileHash,
            doc.fileSize
          );
          if (!check.matches) {
            throw new Error(
              `Existing object ${entry.destinationObjectKey} failed integrity check; halting without overwrite.`
            );
          }
          entry.status = 'verified_uploaded';
          entry.lastError = null;
          entry.updatedAt = new Date().toISOString();
          saveStateAtomic(stateFilePath, { ...state, updatedAt: new Date().toISOString() });
          summary.resumedFromVerifiedUpload += 1;
        }
      }

      // 3. Re-encrypt with new key + fresh IV and upload if not already verified_uploaded
      if (entry.status !== 'verified_uploaded') {
        const tsPrefix = sourceFileName.split('_')[0] || String(Date.now());
        if (!entry.newIv) {
          entry.newIv = crypto.randomBytes(16).toString('hex');
        }
        if (!entry.destinationObjectKey) {
          entry.destinationObjectKey = normalizeStorageKey(`uploads/${tsPrefix}_${entry.newIv}.enc`);
        }
        entry.updatedAt = new Date().toISOString();
        saveStateAtomic(stateFilePath, { ...state, updatedAt: new Date().toISOString() });

        reencryptedTempPath = path.join(tempDir, `reenc_${entry.newIv}.enc.tmp`);
        await pipeline(
          fs.createReadStream(plaintextPath),
          createEncryptStreamWithKey(newKey, entry.newIv),
          fs.createWriteStream(reencryptedTempPath)
        );

        await storage.uploadFileStream(entry.destinationObjectKey, reencryptedTempPath, {
          contentType: 'application/octet-stream',
          upsert: false,
        });
        entry.status = 'uploaded_unverified';
        entry.updatedAt = new Date().toISOString();
        saveStateAtomic(stateFilePath, { ...state, updatedAt: new Date().toISOString() });

        const check = await verifyUploadedObject(
          storage,
          entry.destinationObjectKey,
          newKey,
          entry.newIv,
          doc.fileHash,
          doc.fileSize
        );
        if (!check.matches) {
          throw new Error(`Post-upload download verification failed for ${entry.destinationObjectKey}`);
        }
        entry.status = 'verified_uploaded';
        entry.lastError = null;
        entry.updatedAt = new Date().toISOString();
        saveStateAtomic(stateFilePath, { ...state, updatedAt: new Date().toISOString() });
      }

      // 4. Update DB document only after verified upload
      const isHistorical =
        doc.blockchainEvidenceId != null &&
        (isHistoricalEvidenceId(doc.blockchainEvidenceId, doc) ||
          Boolean(snapshotRecordsByChainId?.has(Number(doc.blockchainEvidenceId))));

      const updateResult = await updateEvidenceRecord(doc._id, {
        iv: entry.newIv,
        filePath: entry.destinationObjectKey,
        storageKey: entry.destinationObjectKey,
        storageProvider: 'supabase',
        ...(isHistorical ? { blockchainMode: 'historical_snapshot' } : {}),
      });

      if (
        updateResult === false ||
        updateResult === null ||
        (typeof updateResult === 'object' && updateResult.matchedCount !== 1)
      ) {
        throw new Error(
          `Database update failed for ${idStr}: expected matchedCount === 1, got ${updateResult?.matchedCount ?? updateResult}`
        );
      }

      entry.status = 'atlas_updated';
      entry.lastError = null;
      entry.updatedAt = new Date().toISOString();
      saveStateAtomic(stateFilePath, { ...state, updatedAt: new Date().toISOString() });
      summary.migrated += 1;
    } catch (err) {
      entry.status = entry.status === 'verified_uploaded' ? 'verified_uploaded' : 'failed';
      entry.lastError = err.message;
      entry.updatedAt = new Date().toISOString();
      if (!dryRun) {
        saveStateAtomic(stateFilePath, { ...state, updatedAt: new Date().toISOString() });
      }
      throw err;
    } finally {
      cleanupTemp(plaintextPath);
      cleanupTemp(reencryptedTempPath);
    }
  }

  return summary;
}

const isCli = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCli) {
  (async () => {
    const confirm = process.argv.includes('--confirm') && process.env.MIGRATION_CONFIRM === 'true';
    const dryRun = process.argv.includes('--dry-run');
    if (!confirm && !dryRun) {
      console.error('Refusing to run migration. Pass --dry-run or both --confirm and MIGRATION_CONFIRM=true.');
      process.exit(1);
    }

    const backupUploadsDir = process.env.BACKUP_UPLOADS_DIR;
    const stateFilePath = process.env.MIGRATION_STATE_PATH;
    const mongoUri = process.env.MONGO_URI;
    if (!backupUploadsDir || !stateFilePath || !mongoUri) {
      console.error('BACKUP_UPLOADS_DIR, MIGRATION_STATE_PATH, and MONGO_URI are required.');
      process.exit(1);
    }

    const snapshot = initHistoricalSnapshot();
    await mongoose.connect(mongoUri);
    try {
      const docs = await Evidence.find({}).sort({ createdAt: 1 }).lean();
      const storage = dryRun ? null : getStorageAdapter();
      const summary = await runEvidenceMigration({
        backupUploadsDir,
        stateFilePath,
        legacyKeyString: process.env.LEGACY_ENCRYPTION_KEY,
        newKeyString: process.env.ENCRYPTION_KEY,
        storage,
        evidenceDocs: docs,
        updateEvidenceRecord: async (id, fields) => {
          const res = await Evidence.updateOne({ _id: id }, { $set: fields });
          if (!res || res.matchedCount !== 1) {
            throw new Error(`MongoDB updateOne matched ${res?.matchedCount ?? 0} documents for ${id}`);
          }
          return res;
        },
        snapshotRecordsByChainId: snapshot.evidenceMap,
        dryRun,
        targetMeta: {
          storageBucket: storage?.bucket || process.env.SUPABASE_STORAGE_BUCKET || null,
          supabaseUrl: process.env.SUPABASE_URL || null,
          mongoDbName: mongoose.connection?.name || null,
        },
      });
      console.log('Migration complete:', summary);
    } finally {
      await mongoose.disconnect();
    }
  })().catch((err) => {
    console.error('Migration failed:', err.message);
    process.exit(1);
  });
}
