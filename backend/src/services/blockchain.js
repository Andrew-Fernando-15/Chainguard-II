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
export const SEPOLIA_CHAIN_ID = 11155111;

let contractAbi = null;
let contractAddress = null;
let provider = null;
let readContract = null;
let writeContract = null;

function resolveContractPath(env = process.env) {
  const configuredRaw = (env.DEPLOYED_CONTRACT_PATH || '').trim();
  if (configuredRaw) {
    const configured = path.resolve(configuredRaw);
    if (!fs.existsSync(configured)) {
      throw new Error(`DEPLOYED_CONTRACT_PATH file not found: ${configuredRaw}`);
    }
    return configured;
  }
  if (fs.existsSync(rootContractPath)) return rootContractPath;
  if (fs.existsSync(fallbackContractPath)) return fallbackContractPath;
  return null;
}

function parseDeploymentArtifact(deploymentPath, { strict = false } = {}) {
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(deploymentPath, 'utf8'));
  } catch {
    throw new Error(`Invalid JSON in deployment artifact: ${path.basename(deploymentPath)}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Deployment artifact must be a JSON object: ${path.basename(deploymentPath)}`);
  }

  const { address, abi, chainId } = parsed;
  if (strict) {
    if (typeof address !== 'string' || !ethers.isAddress(address)) {
      throw new Error(`Deployment artifact has an invalid contract address: ${path.basename(deploymentPath)}`);
    }
    if (address.toLowerCase() === HISTORICAL_CONTRACT_ADDRESS.toLowerCase()) {
      throw new Error('Explicit deployment artifact cannot target the archived historical Ganache contract address.');
    }
    if (!Array.isArray(abi) || abi.length === 0) {
      throw new Error(`Deployment artifact must include a non-empty ABI array: ${path.basename(deploymentPath)}`);
    }
    if (chainId !== undefined && Number(chainId) !== SEPOLIA_CHAIN_ID) {
      throw new Error(`Deployment artifact chainId must be ${SEPOLIA_CHAIN_ID}, got ${chainId}.`);
    }
  }

  return { address, abi, chainId };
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

function loadContractArtifact(env = process.env) {
  if (contractAbi && contractAddress) {
    return { address: contractAddress, abi: contractAbi };
  }
  const deploymentPath = resolveContractPath(env);
  if (!deploymentPath) {
    return null;
  }
  const parsed = parseDeploymentArtifact(deploymentPath, { strict: false });
  if (typeof parsed.address !== 'string' || !ethers.isAddress(parsed.address)) {
    throw new Error(`Deployment artifact has an invalid contract address: ${path.basename(deploymentPath)}`);
  }
  if (!Array.isArray(parsed.abi) || parsed.abi.length === 0) {
    throw new Error(`Deployment artifact must include a non-empty ABI array: ${path.basename(deploymentPath)}`);
  }
  contractAddress = parsed.address;
  contractAbi = parsed.abi;
  return { address: contractAddress, abi: contractAbi };
}

/**
 * Validates optional live blockchain configuration at startup.
 * - If all three blockchain variables are absent, returns { enabled: false }.
 * - If any variable is supplied, all three are required and verified against Sepolia (chainId 11155111).
 */
export async function validateBlockchainConfig({
  env = process.env,
  providerFactory = (url) => new ethers.JsonRpcProvider(url),
  walletFactory = (privateKey, rpcProvider) => new ethers.Wallet(privateKey, rpcProvider),
  contractFactory = (address, abi, rpcProvider) => new ethers.Contract(address, abi, rpcProvider),
} = {}) {
  const rpcUrl = (env.BLOCKCHAIN_RPC || '').trim();
  const privateKey = (env.BLOCKCHAIN_SIGNER_PRIVATE_KEY || '').trim();
  const deployedPath = (env.DEPLOYED_CONTRACT_PATH || '').trim();

  const anySet = Boolean(rpcUrl || privateKey || deployedPath);
  if (!anySet) {
    return { enabled: false };
  }

  const missing = [];
  if (!rpcUrl) missing.push('BLOCKCHAIN_RPC');
  if (!privateKey) missing.push('BLOCKCHAIN_SIGNER_PRIVATE_KEY');
  if (!deployedPath) missing.push('DEPLOYED_CONTRACT_PATH');
  if (missing.length > 0) {
    throw new Error(
      `Incomplete blockchain configuration. Missing required environment variable(s): ${missing.join(', ')}.`
    );
  }

  const resolvedPath = resolveContractPath(env);
  const artifact = parseDeploymentArtifact(resolvedPath, { strict: true });

  const rpcProvider = providerFactory(rpcUrl);
  const network = await rpcProvider.getNetwork();
  const actualChainId = Number(network.chainId);
  if (actualChainId !== SEPOLIA_CHAIN_ID) {
    throw new Error(
      `Blockchain RPC chainId mismatch: expected Sepolia (${SEPOLIA_CHAIN_ID}), got ${actualChainId}.`
    );
  }

  const bytecode = await rpcProvider.getCode(artifact.address);
  if (typeof bytecode !== 'string' || bytecode === '0x' || bytecode === '0x0') {
    throw new Error(
      `No contract bytecode found at configured address ${artifact.address} on Sepolia.`
    );
  }

  let signer;
  try {
    signer = walletFactory(privateKey, rpcProvider);
  } catch {
    throw new Error('BLOCKCHAIN_SIGNER_PRIVATE_KEY is invalid.');
  }
  const signerAddress = await signer.getAddress();

  const contract = contractFactory(artifact.address, artifact.abi, rpcProvider);
  if (typeof contract.owner !== 'function') {
    throw new Error('Configured contract ABI does not expose owner() for signer verification.');
  }
  const ownerAddress = await contract.owner();
  if (
    typeof ownerAddress !== 'string' ||
    !ethers.isAddress(ownerAddress) ||
    ownerAddress.toLowerCase() !== signerAddress.toLowerCase()
  ) {
    throw new Error(
      `Configured signer (${signerAddress}) does not match contract owner (${ownerAddress}).`
    );
  }

  return {
    enabled: true,
    chainId: actualChainId,
    contractAddress: artifact.address,
    signerAddress,
  };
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
