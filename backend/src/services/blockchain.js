import { ethers } from 'ethers';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  isHistoricalEvidenceId,
  isReservedHistoricalId,
  verifyHistoricalEvidence,
  getHistoricalEvidenceInfo,
  getHistoricalCustodyLog,
  getHistoricalContractAddress,
  HISTORICAL_CONTRACT_ADDRESS,
} from './historicalChain.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fallbackContractPath = path.join(__dirname, '..', 'data', 'evidence-contract.json');
const rootContractPath = path.join(__dirname, '..', '..', 'deployed-contract.json');

let contractAbi = null;
let contractAddress = null;
let provider = null;
let readContract = null;
let writeContract = null;

function resolveContractPath() {
  if (process.env.DEPLOYED_CONTRACT_PATH) {
    const configured = path.resolve(process.env.DEPLOYED_CONTRACT_PATH);
    if (fs.existsSync(configured)) return configured;
  }
  if (fs.existsSync(rootContractPath)) return rootContractPath;
  if (fs.existsSync(fallbackContractPath)) return fallbackContractPath;
  return null;
}

function getRpcUrl() {
  if (process.env.BLOCKCHAIN_RPC && process.env.BLOCKCHAIN_RPC.trim()) {
    return process.env.BLOCKCHAIN_RPC.trim();
  }
  if (process.env.NODE_ENV === 'production') {
    return null;
  }
  return 'http://localhost:8545';
}

function loadContractArtifact() {
  if (contractAbi && contractAddress) {
    return { address: contractAddress, abi: contractAbi };
  }
  const deploymentPath = resolveContractPath();
  if (!deploymentPath) {
    return null;
  }
  ({ address: contractAddress, abi: contractAbi } = JSON.parse(fs.readFileSync(deploymentPath, 'utf8')));
  return { address: contractAddress, abi: contractAbi };
}

function getProvider() {
  const rpcUrl = getRpcUrl();
  if (!rpcUrl) return null;
  if (!provider) {
    provider = new ethers.JsonRpcProvider(rpcUrl);
  }
  return provider;
}

/**
 * Read-only contract instance (never calls provider.getSigner(0)).
 */
export async function getReadContract() {
  const artifact = loadContractArtifact();
  const rpcProvider = getProvider();
  if (!artifact || !rpcProvider) {
    return null;
  }
  if (!readContract) {
    readContract = new ethers.Contract(artifact.address, artifact.abi, rpcProvider);
  }
  return readContract;
}

/**
 * Write-capable contract instance for live EVM transactions.
 * Uses BLOCKCHAIN_SIGNER_PRIVATE_KEY when provided, or Ganache unlocked account #0 in dev.
 */
export async function getContract() {
  const artifact = loadContractArtifact();
  const rpcProvider = getProvider();
  if (!artifact || !rpcProvider) {
    return null;
  }
  if (!writeContract) {
    let signer;
    if (process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY) {
      signer = new ethers.Wallet(process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY, rpcProvider);
    } else {
      signer = await rpcProvider.getSigner(0);
    }
    writeContract = new ethers.Contract(artifact.address, artifact.abi, signer);
  }
  return writeContract;
}

export async function addEvidenceOnChain(caseId, fileHash) {
  const c = await getContract();
  if (!c) return null;

  const deployedAddress = await c.getAddress();
  if (deployedAddress.toLowerCase() === HISTORICAL_CONTRACT_ADDRESS.toLowerCase()) {
    throw new Error(
      'Live writes cannot target the archived historical Ganache contract address.'
    );
  }

  const tx = await c.addEvidence(caseId, fileHash);
  const receipt = await tx.wait();

  let evidenceId = null;
  for (const log of receipt.logs) {
    try {
      const parsed = c.interface.parseLog(log);
      if (parsed && parsed.name === 'EvidenceAdded') {
        evidenceId = Number(parsed.args.evidenceId || parsed.args[0]);
        break;
      }
    } catch {
      // ignore other logs
    }
  }

  if (evidenceId !== null && isReservedHistoricalId(evidenceId)) {
    throw new Error(
      `Live blockchain evidenceId #${evidenceId} collides with reserved historical snapshot IDs (44-55, 64-74).`
    );
  }

  return {
    txHash: receipt.hash,
    blockNumber: receipt.blockNumber,
    contractAddress: deployedAddress,
    evidenceId,
  };
}

export async function verifyEvidenceOnChain(evidenceId, currentHash, evidenceDoc = null) {
  if (isHistoricalEvidenceId(evidenceId, evidenceDoc)) {
    return verifyHistoricalEvidence(evidenceId, currentHash);
  }
  const c = await getReadContract();
  if (!c) return null;
  return c.verifyEvidence(evidenceId, currentHash);
}

export async function getEvidenceInfoOnChain(evidenceId, evidenceDoc = null) {
  if (isHistoricalEvidenceId(evidenceId, evidenceDoc)) {
    return getHistoricalEvidenceInfo(evidenceId);
  }
  const c = await getReadContract();
  if (!c) return null;
  return c.getEvidence(evidenceId);
}

export async function logCustodyOnChain(evidenceId, action, evidenceDoc = null) {
  if (isHistoricalEvidenceId(evidenceId, evidenceDoc)) {
    // Historical snapshot records are read-only; never emit transactions against historical IDs.
    return null;
  }
  const c = await getContract();
  if (!c) return null;

  try {
    const tx = await c.logCustodyEvent(evidenceId, action);
    const receipt = await tx.wait();
    return {
      txHash: receipt.hash,
      blockNumber: receipt.blockNumber,
    };
  } catch (err) {
    console.error('Blockchain custody log failed:', err.message);
    return null;
  }
}

export async function getCustodyLogFromChain(evidenceId, evidenceDoc = null) {
  if (isHistoricalEvidenceId(evidenceId, evidenceDoc)) {
    return getHistoricalCustodyLog(evidenceId);
  }
  const c = await getReadContract();
  if (!c) return null;

  try {
    const rawLog = await c.getCustodyLog(evidenceId);
    return rawLog.map((entry) => ({
      action: entry.action,
      actor: entry.actor,
      timestamp: Number(entry.timestamp),
    }));
  } catch (err) {
    console.error('Failed to fetch custody log:', err.message);
    return null;
  }
}

export async function getEvidenceCountOnChain() {
  const c = await getReadContract();
  if (!c) return 0;
  const count = await c.evidenceCount();
  return Number(count);
}

export async function getContractAddress(evidenceDoc = null) {
  if (evidenceDoc && isHistoricalEvidenceId(evidenceDoc.blockchainEvidenceId, evidenceDoc)) {
    return getHistoricalContractAddress();
  }
  const c = await getReadContract();
  if (c) return c.getAddress();
  const artifact = loadContractArtifact();
  return artifact ? artifact.address : null;
}

export function resetBlockchainCacheForTests() {
  contractAbi = null;
  contractAddress = null;
  provider = null;
  readContract = null;
  writeContract = null;
}
