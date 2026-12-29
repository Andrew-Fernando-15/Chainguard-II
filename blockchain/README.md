# ChainGuard — Smart Contract

This directory contains the Solidity smart contract and Hardhat deployment configuration used to anchor evidence SHA-256 hashes and chain-of-custody events on Ganache (`chainId: 1337`).

## Contents

- `contracts/EvidenceContract.sol` — Solidity `0.8.20` smart contract storing evidence hashes and append-only custody events
- `scripts/deploy.js` — Deploys `EvidenceContract` and writes the contract address and ABI JSON
- `hardhat.config.js` — Configures the `ganache` network using `BLOCKCHAIN_RPC` (defaults to `http://127.0.0.1:8545`, `chainId: 1337`)

## Network Isolation & Prerequisites

In `../docker-compose.yml`, Ganache and MongoDB run on the private internal Docker bridge network (`chainguard-internal`, `internal: true`) with **no ports published to the host**. Never expose Ganache RPC publicly.

Start the infrastructure first:

```bash
docker compose up -d
```

## Configuration

- `BLOCKCHAIN_RPC` — Ganache JSON-RPC endpoint (use `http://ganache:8545` when running inside a container attached to `chainguard-internal`)
- `DEPLOY_OUTPUT_PATH` — Optional output file path for the generated deployment JSON (defaults to `./deployed-contract.json`)
- `DEPLOYED_CONTRACT_PATH` (Backend) — Path where the backend reads the deployed contract address and ABI (defaults to `backend/deployed-contract.json`)

## Deploying from a Container on `chainguard-internal`

Because `chainguard-internal` is isolated from the host, run Hardhat from a one-off Node container attached to that network (substituting your Docker Compose network name if prefixed by the project directory):

```bash
docker run --rm -it \
  --network chainguard-ii_chainguard-internal \
  -v "$(pwd):/workspace" \
  -w /workspace \
  -e BLOCKCHAIN_RPC=http://ganache:8545 \
  node:20-alpine \
  sh -c "npm ci && npm run compile && npm run deploy"
```

Then copy the generated `deployed-contract.json` to the backend path configured by `DEPLOYED_CONTRACT_PATH` (or set `DEPLOY_OUTPUT_PATH` directly to a shared volume path). Do not commit `deployed-contract.json`.

## Contract Interface

| Function | Purpose |
|---|---|
| `addEvidence(caseId, fileHash)` | Permanently stores a new evidence record and opens its custody log |
| `getEvidence(evidenceId)` | Reads back a stored record |
| `verifyEvidence(evidenceId, currentHash)` | Returns `true`/`false` comparing `currentHash` against the recorded hash |
| `logCustodyEvent(evidenceId, action)` | Appends a chain-of-custody entry |
| `getCustodyLog(evidenceId)` | Returns the full custody history |

## Re-deploying

Ganache persists chain data in the `ganache-data` volume (`--database.dbPath /data`). If that volume is wiped (`docker compose down -v`), re-deploy `EvidenceContract` and update the file at `DEPLOYED_CONTRACT_PATH` before restarting the backend.
