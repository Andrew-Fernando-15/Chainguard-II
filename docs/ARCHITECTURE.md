# ChainGuard Architecture

ChainGuard is structured as three workspaces plus Docker infrastructure:

```
Chainguard-II/
├── chainguard/            React 19 + Vite 8 + Tailwind CSS 4 SPA
├── backend/               Node.js ESM + Express 4 + Mongoose 8 API
├── blockchain/            Hardhat + Solidity 0.8.20 (EvidenceContract.sol)
├── docs/                  Architecture, Security, Deployment, and API docs
└── docker-compose.yml     Internal-only MongoDB 7 and Ganache containers
```

## Request & Data Flow

1. **Client (`chainguard/`):**
   - Computes file SHA-256 fingerprints in the browser via `crypto.subtle.digest` (`src/utils/hash.js`).
   - Communicates with the backend via Axios (`src/services/api.js`) using `VITE_API_URL` and Bearer JWT tokens stored in `localStorage`.
2. **Backend (`backend/`):**
   - **Entry point:** `src/server.js` validates `ENCRYPTION_KEY` and `JWT_SECRET`, connects to `MONGO_URI`, and starts `src/app.js`.
   - **Storage:** `POST /api/evidence/upload` receives multipart uploads via Multer into `uploads/temp/`, encrypts each file with `aes-256-ctr` and a random 16-byte IV into `uploads/<timestamp>_<iv>.enc`, and records metadata in MongoDB `Evidence`.
   - **Blockchain bridge (`src/services/blockchain.js`):** Reads the contract address and ABI from `DEPLOYED_CONTRACT_PATH` (default `./deployed-contract.json`), connects to Ganache via `ethers.JsonRpcProvider(process.env.BLOCKCHAIN_RPC || 'http://localhost:8545')`, and submits transactions using Ganache unlocked signer #0 (`provider.getSigner(0)`).
   - **Anomaly engine (`src/services/aiAnomalyEngine.js`):** Evaluates 11 rule-based checks on uploads, views, downloads, and access denials, persisting immutable `AccessLog` entries.
3. **Smart Contract (`blockchain/contracts/EvidenceContract.sol`):**
   - `addEvidence(caseId, fileHash)` stores the SHA-256 hash and opens a `custodyLog` with an `"uploaded"` event.
   - `verifyEvidence(evidenceId, currentHash)` compares `keccak256(bytes(stored)) == keccak256(bytes(currentHash))`.
   - `logCustodyEvent(evidenceId, action)` appends custody events (`viewed`, `downloaded`, `status_changed`, `case_reassigned`, `case_closed`, `case_reopened`).

## Coupled Persistent State

Three data stores depend on each other and must remain synchronized:

1. **MongoDB (`users`, `cases`, `evidences`, `accesslogs`):** Holds evidence `filePath`, encryption `iv`, `blockchainEvidenceId`, and `blockchainTxId`.
2. **Encrypted uploads directory (`backend/uploads/`):** Holds `<timestamp>_<iv>.enc` files referenced by `Evidence.filePath`.
3. **Ganache DB (`ganache-data:/data`) & `deployed-contract.json`:** Holds the deployed `EvidenceContract` bytecode and all on-chain `evidenceRecords` / `custodyLog` arrays.
