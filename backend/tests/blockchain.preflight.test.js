import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SEPOLIA_CHAIN_ID,
  validateBlockchainConfig,
  resetBlockchainCacheForTests,
} from '../src/services/blockchain.js';
import { HISTORICAL_CONTRACT_ADDRESS } from '../src/services/historicalChain.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SEPOLIA_ARTIFACT_PATH = path.resolve(__dirname, '..', 'deployed-contract.sepolia.json');
const OWNER_ADDR = '0x1111111111111111111111111111111111111111';
const OTHER_ADDR = '0x2222222222222222222222222222222222222222';
const DUMMY_KEY_PLACEHOLDER = 'test-only-dummy-key-placeholder';

function createMocks({
  chainId = SEPOLIA_CHAIN_ID,
  bytecode = '0x6080604052',
  signerAddress = OWNER_ADDR,
  ownerAddress = OWNER_ADDR,
} = {}) {
  return {
    providerFactory: () => ({
      async getNetwork() {
        return { chainId: BigInt(chainId) };
      },
      async getCode() {
        return bytecode;
      },
    }),
    walletFactory: () => ({
      async getAddress() {
        return signerAddress;
      },
    }),
    contractFactory: () => ({
      async owner() {
        return ownerAddress;
      },
    }),
  };
}

function validEnv(deployedPath = SEPOLIA_ARTIFACT_PATH) {
  return {
    BLOCKCHAIN_RPC: 'https://sepolia.invalid.local',
    BLOCKCHAIN_SIGNER_PRIVATE_KEY: DUMMY_KEY_PLACEHOLDER,
    DEPLOYED_CONTRACT_PATH: deployedPath,
  };
}

describe('Sepolia blockchain preflight validation', () => {
  const originalPath = process.env.DEPLOYED_CONTRACT_PATH;

  afterEach(() => {
    resetBlockchainCacheForTests();
    if (originalPath === undefined) {
      delete process.env.DEPLOYED_CONTRACT_PATH;
    } else {
      process.env.DEPLOYED_CONTRACT_PATH = originalPath;
    }
  });

  it('preserves blockchain-disabled staging behavior when all three env vars are absent', async () => {
    const result = await validateBlockchainConfig({ env: {} });
    assert.deepEqual(result, { enabled: false });
  });

  it('rejects partial configuration and never leaks secret values', async () => {
    await assert.rejects(
      () => validateBlockchainConfig({ env: { BLOCKCHAIN_RPC: 'https://sepolia.invalid.local' } }),
      /BLOCKCHAIN_SIGNER_PRIVATE_KEY.*DEPLOYED_CONTRACT_PATH/
    );

    const secretSentinel = 'SENTINEL_DO_NOT_LEAK_12345';
    await assert.rejects(
      () => validateBlockchainConfig({ env: { BLOCKCHAIN_SIGNER_PRIVATE_KEY: secretSentinel } }),
      (err) => {
        assert.match(err.message, /BLOCKCHAIN_RPC/);
        assert.match(err.message, /DEPLOYED_CONTRACT_PATH/);
        assert.ok(!err.message.includes(secretSentinel), 'error message must not expose secret value');
        return true;
      }
    );
  });

  it('accepts valid Sepolia config with chainId 11155111, bytecode, and matching owner signer', async () => {
    const result = await validateBlockchainConfig({
      env: validEnv(),
      ...createMocks(),
    });
    assert.equal(result.enabled, true);
    assert.equal(result.chainId, 11155111);
    assert.equal(result.contractAddress, '0x284Db920Be47832d0Ff2c771A3487726D7f4e5C1');
    assert.equal(result.signerAddress, OWNER_ADDR);
  });

  it('rejects wrong RPC chain ID (e.g. Ganache 1337)', async () => {
    await assert.rejects(
      () => validateBlockchainConfig({
        env: validEnv(),
        ...createMocks({ chainId: 1337 }),
      }),
      /expected Sepolia \(11155111\), got 1337/
    );
  });

  it('rejects missing contract bytecode at configured address', async () => {
    await assert.rejects(
      () => validateBlockchainConfig({
        env: validEnv(),
        ...createMocks({ bytecode: '0x' }),
      }),
      /No contract bytecode found/
    );
  });

  it('rejects mismatched signer and contract owner', async () => {
    await assert.rejects(
      () => validateBlockchainConfig({
        env: validEnv(),
        ...createMocks({ signerAddress: OTHER_ADDR, ownerAddress: OWNER_ADDR }),
      }),
      /does not match contract owner/
    );
  });

  it('rejects missing DEPLOYED_CONTRACT_PATH explicitly without falling back to historical Ganache', async () => {
    const missingPath = path.join(os.tmpdir(), `does-not-exist-${Date.now()}.json`);
    await assert.rejects(
      () => validateBlockchainConfig({
        env: validEnv(missingPath),
        ...createMocks(),
      }),
      /DEPLOYED_CONTRACT_PATH file not found/
    );
  });

  it('rejects invalid JSON and historical Ganache contract address in explicit deployment file', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-bc-preflight-'));
    try {
      const badJsonPath = path.join(tmpDir, 'bad.json');
      fs.writeFileSync(badJsonPath, '{ not valid json');
      await assert.rejects(
        () => validateBlockchainConfig({ env: validEnv(badJsonPath), ...createMocks() }),
        /Invalid JSON/
      );

      const historicalArtifactPath = path.join(tmpDir, 'historical.json');
      fs.writeFileSync(
        historicalArtifactPath,
        JSON.stringify({
          address: HISTORICAL_CONTRACT_ADDRESS,
          chainId: 11155111,
          abi: [{ type: 'function', name: 'owner', inputs: [], outputs: [{ type: 'address' }] }],
        })
      );
      await assert.rejects(
        () => validateBlockchainConfig({ env: validEnv(historicalArtifactPath), ...createMocks() }),
        /archived historical Ganache contract address/
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
