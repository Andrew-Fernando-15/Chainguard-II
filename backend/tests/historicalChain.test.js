import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'path';
import {
  initHistoricalSnapshot,
  resetHistoricalSnapshotForTests,
  isHistoricalEvidenceId,
  getHistoricalMetadata,
} from '../src/services/historicalChain.js';
import {
  verifyEvidenceOnChain,
  getEvidenceInfoOnChain,
  getCustodyLogFromChain,
  getContractAddress,
  resetBlockchainCacheForTests,
} from '../src/services/blockchain.js';

const bundledSnapshotDir = path.resolve('src/data/historical-snapshot');

test('initHistoricalSnapshot verifies bundled 23-record manifest and rejects tampered files', () => {
  resetHistoricalSnapshotForTests();
  const state = initHistoricalSnapshot(bundledSnapshotDir);
  assert.equal(state.verified, true);
  assert.equal(state.chainId, 1337);
  assert.equal(state.contractAddress, '0x5b1869D9A4C187F2EAa108f3062412ecf0526b24');
  assert.equal(state.evidenceMap.size, 23);

  const meta = getHistoricalMetadata();
  assert.equal(meta.recordCount, 23);

  // Deliberately tamper with a copied snapshot file and verify fail-closed behavior
  const tmpSnap = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-snap-tamper-'));
  try {
    for (const file of fs.readdirSync(bundledSnapshotDir)) {
      fs.copyFileSync(path.join(bundledSnapshotDir, file), path.join(tmpSnap, file));
    }
    const targetFile = path.join(tmpSnap, 'historical-evidence-snapshot.json');
    const orig = fs.readFileSync(targetFile, 'utf8');
    fs.writeFileSync(targetFile, orig.replace('CASE-10239', 'CASE-99999'), 'utf8');

    resetHistoricalSnapshotForTests();
    assert.throws(() => initHistoricalSnapshot(tmpSnap), /checksum|size mismatch/i);
  } finally {
    fs.rmSync(tmpSnap, { recursive: true, force: true });
    resetHistoricalSnapshotForTests();
    initHistoricalSnapshot(bundledSnapshotDir);
  }
});

test('historical IDs 44-55 and 64-74 always resolve from snapshot even when BLOCKCHAIN_RPC is set', async () => {
  const prevRpc = process.env.BLOCKCHAIN_RPC;
  process.env.BLOCKCHAIN_RPC = 'http://127.0.0.1:59999'; // unreachable live RPC
  resetBlockchainCacheForTests();
  resetHistoricalSnapshotForTests();
  initHistoricalSnapshot(bundledSnapshotDir);

  try {
    assert.equal(isHistoricalEvidenceId(44), true);
    assert.equal(isHistoricalEvidenceId(74), true);
    assert.equal(isHistoricalEvidenceId(99999), false);

    const info44 = await getEvidenceInfoOnChain(44);
    assert.equal(info44[0], 'CASE-10239');
    assert.equal(await verifyEvidenceOnChain(44, info44[1]), true);
    assert.equal(await verifyEvidenceOnChain(44, '0'.repeat(64)), false);

    const custody44 = await getCustodyLogFromChain(44);
    assert.ok(Array.isArray(custody44) && custody44.length >= 1);

    const addr = await getContractAddress({ blockchainEvidenceId: 44, blockchainMode: 'historical_snapshot' });
    assert.equal(addr, '0x5b1869D9A4C187F2EAa108f3062412ecf0526b24');

    // Historical IDs 44-55 and 64-74 MUST always route to the verified snapshot even if blockchainMode is 'live'
    assert.equal(isHistoricalEvidenceId(44, { blockchainMode: 'live' }), true);
    assert.equal(isHistoricalEvidenceId(1, { blockchainMode: 'live' }), false);
  } finally {
    if (prevRpc === undefined) delete process.env.BLOCKCHAIN_RPC;
    else process.env.BLOCKCHAIN_RPC = prevRpc;
    resetBlockchainCacheForTests();
  }
});
