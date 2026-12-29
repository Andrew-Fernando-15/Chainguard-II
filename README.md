# ChainGuard

**AI-assisted, blockchain-backed digital evidence management for law enforcement and the courts.**

ChainGuard fingerprints every piece of evidence with SHA-256, stores the file encrypted at rest (AES-256-CTR), anchors the hash on an Ethereum smart contract (`EvidenceContract` on Ganache), and records every view, download, assignment, and status change in a tamper-evident chain of custody. A rule-based anomaly engine monitors the audit trail and flags suspicious behaviour for judicial and CBI oversight.

![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=white)
![Vite](https://img.shields.io/badge/Vite-8-646CFF?logo=vite&logoColor=white)
![Tailwind CSS](https://img.shields.io/badge/Tailwind-4-06B6D4?logo=tailwindcss&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933?logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-4-000000?logo=express&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-7-47A248?logo=mongodb&logoColor=white)
![Solidity](https://img.shields.io/badge/Solidity-0.8.20-363636?logo=solidity&logoColor=white)
![Hardhat](https://img.shields.io/badge/Hardhat-2-FFF100?logo=ethereum&logoColor=black)

## Contents

- [Why ChainGuard](#why-chainguard)
- [Features](#features)
- [Tech Stack](#tech-stack)
- [Getting Started](#getting-started)
- [Configuration](#configuration)
- [Documentation](#documentation)
- [Team](#team)

## Why ChainGuard

Digital evidence is only admissible if integrity and chain of custody can be proven end to end. ChainGuard combines:

- **Integrity:** A SHA-256 digest is computed client-side (SubtleCrypto) with a server-side fallback and anchored on `EvidenceContract`.
- **Confidentiality:** Evidence files are encrypted with AES-256-CTR before touching disk and decrypted on the fly only for authorised users.
- **Accountability:** Views, downloads, case assignments, status changes, closures, and reopenings are recorded in MongoDB and logged on-chain via `logCustodyEvent`.
- **Oversight:** An 11-rule anomaly engine flags suspicious upload and access patterns for **Judge** and **CBI** review.

## Features

- **Tamper-evident storage & verification:** Re-decrypts stored `.enc` files, recomputes SHA-256, and verifies against `EvidenceContract.verifyEvidence`.
- **Chain of custody timeline:** Chronological view merging on-chain custody events with MongoDB `AccessLog` records, with CSV export.
- **Case & folder management:** Create cases, organise evidence into folders, assign officers, set per-officer case limits, close/seal cases, and reopen closed cases.
- **Strict access control:** Administrator-provisioned accounts only (`Credential data.txt` stored externally via `CREDENTIAL_FILE_PATH`); role- and allotment-scoped endpoints.
- **Hardened Express API:** Helmet security headers, explicit `CORS_ORIGIN` allowlist, rate limiting, Multer upload size/count caps, sanitized `Content-Disposition` headers, and production 500 error redaction.

## Tech Stack

| Layer | Technologies |
| :-- | :-- |
| Frontend | React 19, Vite 8, Tailwind CSS 4, React Router 7, Framer Motion, Chart.js, Axios |
| Backend | Node.js, Express 4, Mongoose 8, JWT (`jsonwebtoken`), `bcryptjs`, Multer, Helmet, `express-rate-limit` |
| Blockchain | Solidity 0.8.20, Hardhat, `ethers` v6, Ganache (`chainId: 1337`) |
| Database | MongoDB 7 |
| Infrastructure | Docker Compose (internal bridge network `chainguard-internal`) |

## Getting Started

### Prerequisites

- **Node.js 20.19+** (or 22.12+)
- **Docker** with Docker Compose (for MongoDB and Ganache)

### 1. Start MongoDB and Ganache

```bash
docker compose up -d
```

Both `mongo` and `ganache` run on an internal Docker network (`chainguard-internal`) with persistent volumes (`mongo-data`, `ganache-data`) and are not published to public host ports.

### 2. Compile & Deploy the Smart Contract

Run Hardhat on the same Docker network (or against your configured `BLOCKCHAIN_RPC`):

```bash
cd blockchain
npm install
npm run compile
npm run deploy
```

`scripts/deploy.js` writes `deployed-contract.json` (or `DEPLOY_OUTPUT_PATH`). Point `DEPLOYED_CONTRACT_PATH` in `backend/.env` to this file, or copy it to `backend/deployed-contract.json`. Do not commit `deployed-contract.json`.

### 3. Configure & Start the Backend

```bash
cd ../backend
cp .env.example .env    # edit with strong secrets and CREDENTIAL_FILE_PATH
npm install
npm start               # or: npm run dev
```

Verify liveness at `http://localhost:5000/api/health`.

### 4. Provision Accounts (Administrator Only)

Public self-registration is disabled (`POST /api/auth/register` returns `403`). Place your official `Credential data.txt` outside the repository and point `CREDENTIAL_FILE_PATH` to it, then provision accounts via:

```bash
npm run create-account -- --name "<Full Name>" --email "<Email>" --password "<StrongPassword>"
```

Or via `POST /api/auth/admin/users` with the `X-Admin-Secret` header.

### 5. Configure & Start the Frontend

```bash
cd ../chainguard
cp .env.example .env    # set VITE_API_URL to your backend /api URL
npm install
npm run dev             # or: npm run build
```

## Configuration

See [backend/.env.example](backend/.env.example) and [chainguard/.env.example](chainguard/.env.example) for all environment variables:

- **Backend:** `PORT`, `NODE_ENV`, `MONGO_URI`, `JWT_SECRET` (required), `ADMIN_SECRET` (32+ chars required for API provisioning), `ENCRYPTION_KEY` (exact 32 UTF-8 bytes required; server refuses to start if missing/invalid), `BLOCKCHAIN_RPC`, `DEPLOYED_CONTRACT_PATH`, `CORS_ORIGIN`, `CREDENTIAL_FILE_PATH`, `MAX_UPLOAD_FILE_SIZE_BYTES`, `MAX_UPLOAD_FILES`.
- **Frontend:** `VITE_API_URL`.

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Security & Access Control](docs/SECURITY.md)
- [Deployment Guide](docs/DEPLOYMENT.md)
- [API Reference](docs/API.md)

## Team

| Name | Role |
| :-- | :-- |
| Andrew Fernando | Full-Stack Developer |
| Divyadarshini Kumar | UI/UX Designer |
| Anirudh Iyer | Backend and Security |
| Mayur Ganiga | AI / ML Engineer |
