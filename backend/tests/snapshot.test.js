import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import {
  initHistoricalSnapshot,
  resetHistoricalSnapshotForTests,
  HISTORICAL_EVIDENCE_IDS,
  verifyHistoricalEvidence,
  getHistoricalEvidenceInfo,
  getHistoricalCustodyLog,
} from '../src/services/historicalChain.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REAL_SNAPSHOT_DIR = path.resolve(__dirname, '../src/data/historical-snapshot');

describe('Historical blockchain snapshot manifest & tampering verification', () => {
  let tempDirs = [];

  beforeEach(() => {
    resetHistoricalSnapshotForTests();
  });

  afterEach(() => {
    resetHistoricalSnapshotForTests();
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  function copySnapshotToTemp() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-snap-test-'));
    tempDirs.push(dir);
    for (const file of fs.readdirSync(REAL_SNAPSHOT_DIR)) {
      fs.copyFileSync(path.join(REAL_SNAPSHOT_DIR, file), path.join(dir, file));
    }
    return dir;
  }

  it('loads and verifies the official historical snapshot with all 23 IDs (44-55, 64-74)', () => {
    const state = initHistoricalSnapshot();
    assert.equal(state.verified, true);
    assert.equal(state.evidenceMap.size, 23);
    for (const id of HISTORICAL_EVIDENCE_IDS) {
      assert.equal(state.evidenceMap.has(id), true, `Missing ID #${id}`);
      const info = getHistoricalEvidenceInfo(id);
      assert.ok(Array.isArray(info) && info.length === 4);
      assert.equal(verifyHistoricalEvidence(id, info[1]), true);
      assert.equal(verifyHistoricalEvidence(id, '0'.repeat(64)), false);
      const log = getHistoricalCustodyLog(id);
      assert.ok(Array.isArray(log) && log.length >= 1);
    }
  });

  it('rejects missing snapshot-manifest.json', () => {
    const dir = copySnapshotToTemp();
    fs.unlinkSync(path.join(dir, 'snapshot-manifest.json'));
    assert.throws(() => initHistoricalSnapshot(dir), /manifest not found/i);
  });

  it('rejects tampered historical-evidence-snapshot.json (byte size / SHA-256 mismatch)', () => {
    const dir = copySnapshotToTemp();
    const snapPath = path.join(dir, 'historical-evidence-snapshot.json');
    const tampered = fs.readFileSync(snapPath, 'utf8').replace('"CASE-10239"', '"CASE-99999"');
    fs.writeFileSync(snapPath, tampered, 'utf8');
    assert.throws(() => initHistoricalSnapshot(dir), /checksum mismatch|size mismatch/i);
  });

  it('rejects tampered transaction-receipts.json and reconciliation-report.json', () => {
    const dir1 = copySnapshotToTemp();
    fs.appendFileSync(path.join(dir1, 'transaction-receipts.json'), ' ');
    assert.throws(() => initHistoricalSnapshot(dir1), /size mismatch|checksum mismatch/i);

    const dir2 = copySnapshotToTemp();
    const recPath = path.join(dir2, 'reconciliation-report.json');
    const recText = fs.readFileSync(recPath, 'utf8').replace('"passed": true', '"passed": false');
    fs.writeFileSync(recPath, recText, 'utf8');
    assert.throws(() => initHistoricalSnapshot(dir2), /size mismatch|checksum mismatch/i);
  });

  it('rejects manifest omitting a required file or having mismatched fileCount', () => {
    const dir = copySnapshotToTemp();
    const manifestPath = path.join(dir, 'snapshot-manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    manifest.files = manifest.files.filter((f) => f.fileName !== 'reconciliation-report.json');
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    assert.throws(() => initHistoricalSnapshot(dir), /fileCount mismatch|missing from manifest/i);
  });

  it('rejects snapshot with missing historical IDs even if manifest hashes are recomputed', () => {
    const dir = copySnapshotToTemp();
    const snapPath = path.join(dir, 'historical-evidence-snapshot.json');
    const snap = JSON.parse(fs.readFileSync(snapPath, 'utf8'));
    snap.records = snap.records.filter((r) => Number(r.evidenceId) !== 44);
    fs.writeFileSync(snapPath, JSON.stringify(snap, null, 2));

    const manifestPath = path.join(dir, 'snapshot-manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    for (const entry of manifest.files) {
      const buf = fs.readFileSync(path.join(dir, entry.fileName));
      entry.sizeBytes = buf.length;
      entry.sha256 = crypto.createHash('sha256').update(buf).digest('hex').toUpperCase();
    }
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    assert.throws(() => initHistoricalSnapshot(dir), /#44 missing from snapshot/i);
  });
});
