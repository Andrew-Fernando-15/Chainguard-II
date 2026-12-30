import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SNAPSHOT_DIR = path.join(__dirname, '..', 'data', 'historical-snapshot');
const REQUIRED_SNAPSHOT_FILES = [
  'chain-metadata.json',
  'historical-evidence-snapshot.json',
  'transaction-receipts.json',
  'reconciliation-report.json',
];

export const HISTORICAL_EVIDENCE_IDS = Object.freeze(
  new Set([
    44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74,
  ])
);

let cachedSnapshot = null;

function resolveSnapshotDir(customDir) {
  if (customDir) return path.resolve(customDir);
  if (process.env.HISTORICAL_SNAPSHOT_DIR) return path.resolve(process.env.HISTORICAL_SNAPSHOT_DIR);
  return DEFAULT_SNAPSHOT_DIR;
}

export function initHistoricalSnapshot(customDir = null) {
  const snapshotDir = resolveSnapshotDir(customDir);
  const manifestPath = path.join(snapshotDir, 'snapshot-manifest.json');

  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Historical blockchain snapshot manifest not found at ${manifestPath}`);
  }

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (!manifest || !Array.isArray(manifest.files) || manifest.files.length === 0) {
    throw new Error('Historical blockchain snapshot manifest is invalid or empty.');
  }
  if (typeof manifest.fileCount === 'number' && manifest.fileCount !== manifest.files.length) {
    throw new Error(
      `Historical snapshot manifest fileCount mismatch (expected ${manifest.fileCount}, got ${manifest.files.length})`
    );
  }

  const manifestByName = new Map();
  for (const entry of manifest.files) {
    if (!entry?.fileName || typeof entry.sizeBytes !== 'number' || !entry.sha256) {
      throw new Error(`Invalid manifest entry in ${manifestPath}`);
    }
    const filePath = path.join(snapshotDir, entry.fileName);
    if (!fs.existsSync(filePath)) {
      throw new Error(`Historical snapshot file missing: ${entry.fileName}`);
    }
    const buf = fs.readFileSync(filePath);
    if (buf.length !== entry.sizeBytes) {
      throw new Error(
        `Historical snapshot size mismatch for ${entry.fileName} (expected ${entry.sizeBytes}, got ${buf.length})`
      );
    }
    const actualSha256 = crypto.createHash('sha256').update(buf).digest('hex').toUpperCase();
    if (actualSha256 !== String(entry.sha256).toUpperCase()) {
      throw new Error(`Historical snapshot checksum mismatch for ${entry.fileName}`);
    }
    manifestByName.set(entry.fileName, buf.toString('utf8'));
  }

  for (const reqFile of REQUIRED_SNAPSHOT_FILES) {
    if (!manifestByName.has(reqFile)) {
      throw new Error(`Required historical snapshot file missing from manifest: ${reqFile}`);
    }
  }

  const metadata = JSON.parse(manifestByName.get('chain-metadata.json'));
  const evidenceSnapshot = JSON.parse(manifestByName.get('historical-evidence-snapshot.json'));
  const receiptsSnapshot = JSON.parse(manifestByName.get('transaction-receipts.json'));

  const metaAddress = metadata?.contract?.address;
  const snapAddress = evidenceSnapshot?.contractAddress;
  const rcptAddress = receiptsSnapshot?.contractAddress;
  if (!metaAddress || metaAddress !== snapAddress || metaAddress !== rcptAddress) {
    throw new Error('Historical snapshot contract address mismatch across snapshot files.');
  }

  const evidenceMap = new Map();
  for (const rec of evidenceSnapshot.records || []) {
    if (rec.exists) {
      evidenceMap.set(Number(rec.evidenceId), Object.freeze({
        ...rec,
        custodyLog: Object.freeze((rec.custodyLog || []).map((c) => Object.freeze({ ...c }))),
      }));
    }
  }

  for (const requiredId of HISTORICAL_EVIDENCE_IDS) {
    if (!evidenceMap.has(requiredId)) {
      throw new Error(`Required historical evidence ID #${requiredId} missing from snapshot.`);
    }
  }

  const receiptMap = new Map();
  for (const r of receiptsSnapshot.receipts || []) {
    if (r.blockchainEvidenceId != null) {
      receiptMap.set(Number(r.blockchainEvidenceId), Object.freeze({ ...r }));
    }
  }

  cachedSnapshot = Object.freeze({
    snapshotDir,
    verified: true,
    chainId: Number(metadata?.network?.chainId || evidenceSnapshot.chainId || 1337),
    contractAddress: metadata?.contract?.address || evidenceSnapshot.contractAddress,
    metadata,
    evidenceMap,
    receiptMap,
  });

  return cachedSnapshot;
}

export function resetHistoricalSnapshotForTests() {
  cachedSnapshot = null;
}

function getSnapshotState() {
  if (!cachedSnapshot) {
    return initHistoricalSnapshot();
  }
  return cachedSnapshot;
}

export const HISTORICAL_CONTRACT_ADDRESS = '0x5b1869D9A4C187F2EAa108f3062412ecf0526b24';

export function isHistoricalEvidenceId(evidenceId, evidenceDoc = null) {
  if (evidenceDoc?.blockchainMode === 'historical_snapshot') return true;
  if (evidenceId === undefined || evidenceId === null || evidenceId === '') return false;
  const numId = Number(evidenceId);
  if (!Number.isFinite(numId)) return false;
  // Historical IDs 44-55 and 64-74 must ALWAYS resolve exclusively to the verified snapshot,
  // regardless of configured live RPC, blockchainMode, or contract address overrides.
  if (HISTORICAL_EVIDENCE_IDS.has(numId)) return true;
  const state = getSnapshotState();
  if (state.evidenceMap.has(numId)) return true;
  return false;
}

export function isReservedHistoricalId(evidenceId) {
  if (evidenceId === undefined || evidenceId === null || evidenceId === '') return false;
  return HISTORICAL_EVIDENCE_IDS.has(Number(evidenceId));
}

export function verifyHistoricalEvidence(evidenceId, currentHash) {
  const state = getSnapshotState();
  const rec = state.evidenceMap.get(Number(evidenceId));
  if (!rec) return null;
  if (!currentHash || typeof currentHash !== 'string') return false;
  return rec.fileHash.toLowerCase() === currentHash.toLowerCase();
}

export function getHistoricalEvidenceInfo(evidenceId) {
  const state = getSnapshotState();
  const rec = state.evidenceMap.get(Number(evidenceId));
  if (!rec) return null;
  return [rec.caseId, rec.fileHash, rec.uploadedBy, rec.timestamp];
}

export function getHistoricalCustodyLog(evidenceId) {
  const state = getSnapshotState();
  const rec = state.evidenceMap.get(Number(evidenceId));
  if (!rec) return null;
  return rec.custodyLog.map((entry) => ({
    action: entry.action,
    actor: entry.actor,
    timestamp: Number(entry.timestamp),
  }));
}

export function getHistoricalContractAddress() {
  return getSnapshotState().contractAddress;
}

export function getHistoricalMetadata() {
  const state = getSnapshotState();
  return {
    verified: state.verified,
    chainId: state.chainId,
    contractAddress: state.contractAddress,
    exportedAt: state.metadata?.exportedAt || null,
    latestBlockNumber: state.metadata?.network?.latestBlockNumber ?? null,
    recordCount: state.evidenceMap.size,
  };
}
