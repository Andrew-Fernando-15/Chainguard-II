# ChainGuard-II

**AI-assisted, tamper-evident digital evidence management for law enforcement and the courts.**

ChainGuard-II extends the original **ChainGuard** project with private cloud evidence storage (Supabase Storage), MongoDB Atlas support, production security hardening, and preserved historical blockchain verification records.

- **Original ChainGuard vs. Chainguard-II:** The original ChainGuard introduced a private/local Ethereum blockchain implementation using **Ganache** (`EvidenceContract`, `chainId: 1337`). Chainguard-II preserves those historical verification records (`evidenceIds` `44–55` and `64–74`) via a SHA-256-verified, read-only historical snapshot (`backend/src/data/historical-snapshot/`) rather than operating on a public blockchain.
- **Public Blockchain Status:** Public blockchain integration is a **future extension** and is **not** an already implemented feature.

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
- [Demo Access Credentials](#demo-access-credentials)
- [Documentation](#documentation)
- [Team](#team)

## Why ChainGuard

Digital evidence is only admissible if integrity and chain of custody can be proven end to end. Chainguard-II combines:

- **Integrity:** A SHA-256 digest is computed client-side (SubtleCrypto), independently verified server-side on upload, and checked against verified historical blockchain snapshots (or an optional configured private EVM RPC for new live-mode records).
- **Confidentiality:** Evidence files are encrypted with AES-256-CTR before leaving the server and stored in a private Supabase Storage bucket, decrypted on the fly only for authorized users.
- **Accountability:** Views, downloads, case assignments, status changes, closures, and reopenings are recorded in MongoDB `AccessLog` and merged into the chain-of-custody timeline.
- **Oversight:** An 11-rule anomaly engine flags suspicious upload and access patterns for **Judge** and **CBI** review.

## Features

- **Tamper-evident storage & verification:** Re-decrypts stored `.enc` objects from private Supabase Storage, recomputes SHA-256, and verifies against the verified historical Ganache snapshot (explicitly labeled as a read-only snapshot comparison, not an independent live RPC query).
- **Chain of custody timeline:** Chronological view merging historical snapshot / blockchain custody events with MongoDB `AccessLog` records, with CSV export.
- **Case & folder management:** Create cases, organise evidence into folders, assign officers, set per-officer case limits, close/seal cases, and reopen closed cases.
- **Strict access control:** Administrator-provisioned accounts only (`Credential data.txt` stored externally via `CREDENTIAL_FILE_PATH`); role- and allotment-scoped endpoints.
- **Hardened Express API:** Helmet security headers, explicit `CORS_ORIGIN` allowlist, rate limiting, Multer upload size/count caps, sanitized `Content-Disposition` headers, and production 500 error redaction.

## Tech Stack

| Layer | Technologies |
| :-- | :-- |
| Frontend | React 19, Vite 8, Tailwind CSS 4, React Router 7, Framer Motion, Chart.js, Axios (Cloudflare Pages) |
| Backend | Node.js, Express 4, Mongoose 8, JWT (`jsonwebtoken`), `bcryptjs`, Multer, Helmet, `express-rate-limit` (Render) |
| Evidence Storage | Private Supabase Storage (authenticated backend streaming fetch) |
| Blockchain | Solidity 0.8.20, Hardhat, `ethers` v6; historical Ganache snapshot (`chainId: 1337`); public blockchain planned as a future extension |
| Database | MongoDB 7 / MongoDB Atlas M0 |
| Infrastructure | Docker Compose (`chainguard-internal`) for local MongoDB/Ganache development |

## Getting Started

### Prerequisites

- **Node.js 20.19+** (or 22.12+)
- **Docker** with Docker Compose (optional — only needed for local MongoDB/Ganache development; cloud deployments use MongoDB Atlas M0 + verified historical snapshot)

### 1. Local Infrastructure (Optional — Local Development Only)

For local development with MongoDB and a local Ganache node, start Docker Compose:

```bash
docker compose up -d
```

Both `mongo` and `ganache` run on an internal Docker network (`chainguard-internal`) with persistent volumes (`mongo-data`, `ganache-data`) and are not published to public host ports. In cloud/free-hosting mode (Render Free + MongoDB Atlas M0 + Private Supabase Storage), Ganache is **not** required at runtime—historical records (`44–55`, `64–74`) verify against the bundled historical snapshot.

### 2. Local Smart Contract Deployment (Optional — Local Ganache Dev Only)

Only needed if running a local Ganache node (`BLOCKCHAIN_RPC` set):

```bash
cd blockchain
npm install
npm run compile
npm run deploy
```

`scripts/deploy.js` writes `deployed-contract.json` (or `DEPLOY_OUTPUT_PATH`). Do not commit `deployed-contract.json`. Snapshot-only deployments use `backend/src/data/evidence-contract.json` and `backend/src/data/historical-snapshot/`.

### 3. Configure & Start the Backend

```bash
cd ../backend
cp .env.example .env    # replace all placeholders with real secrets outside Git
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

See [backend/.env.example](backend/.env.example) and [chainguard/.env.example](chainguard/.env.example) for template placeholders. **Never commit `.env` files, real keys, or `Credential data.txt`.**

### Backend Environment Variables (`backend/.env` — Server-Only)

| Variable | Required | Scope / Sensitivity | Purpose |
| :--- | :--- | :--- | :--- |
| `PORT` | Optional | Backend config | HTTP listen port (default `5000`; Render sets automatically) |
| `NODE_ENV` | Yes (prod) | Backend config | `development` or `production` (production requires `MONGO_URI` and redacts 500 error details) |
| `MONGO_URI` | Yes (prod) | **Server-only secret** | MongoDB / MongoDB Atlas M0 connection string (placeholder example only; no localhost fallback in production) |
| `JWT_SECRET` | Yes | **Server-only secret** | Long random secret used to sign and verify JWT session tokens |
| `ADMIN_SECRET` | Yes (API admin) | **Server-only secret** | 32+ char secret required in `X-Admin-Secret` for `POST /api/auth/admin/users` |
| `ENCRYPTION_KEY` | Yes | **Server-only secret** | Exact 32-byte UTF-8 AES-256-CTR key for encrypting/decrypting evidence; server fails closed if missing or placeholder |
| `CREDENTIAL_FILE_PATH` | Yes | **Server-only path** | Filesystem path to external `Credential data.txt` eligibility list outside the repository |
| `SUPABASE_URL` | Yes | Backend config | Supabase project base URL (e.g., `https://<project-ref>.supabase.co`); placeholder values are rejected |
| `SUPABASE_SECRET_KEY` | Yes | **Server-only secret** | Supabase service/secret key for authenticated backend streaming; **never expose to frontend** |
| `SUPABASE_STORAGE_BUCKET` | Yes | Backend config | Target Supabase Storage bucket name (e.g., `chainguard-evidence`); **bucket must remain private** |
| `HISTORICAL_SNAPSHOT_DIR` | Optional | Backend config | Directory containing `snapshot-manifest.json` and historical Ganache snapshot JSONs (defaults to `./src/data/historical-snapshot`) |
| `MAX_CONCURRENT_STORAGE_TRANSFERS` | Optional | Backend config | Bounded concurrency cap for streaming uploads/downloads (default `2`) |
| `SUPABASE_REQUEST_TIMEOUT_MS` | Optional | Backend config | Abort timeout in milliseconds for Supabase upload/download/HEAD/DELETE requests (default `30000`) |
| `CORS_ORIGIN` | Yes (prod) | Backend config | Comma-separated exact allowed frontend HTTPS origins |
| `CORS_ORIGIN_REGEX` | Optional | Backend config | Optional origin regex compiled and validated at startup (e.g., Cloudflare Pages preview URLs) |
| `BLOCKCHAIN_RPC` | Optional | Backend config | Private EVM RPC URL for new live records; leave blank in snapshot-only deployments (public blockchain is a future extension) |
| `DEPLOYED_CONTRACT_PATH` | Optional | Backend config | Contract ABI/address JSON path (defaults to `./src/data/evidence-contract.json`) |
| `MAX_UPLOAD_FILE_SIZE_BYTES` | Optional | Backend config | Per-file Multer upload cap in bytes (default `26214400` / 25 MB) |
| `MAX_UPLOAD_FILES` | Optional | Backend config | Max files per multipart upload request (default `5`) |

### Secondary Operational, Rate-Limit, Migration & Safeguard Variables (`backend/.env` / CLI — Server-Only)

| Variable | Category | Scope / Sensitivity | Purpose |
| :--- | :--- | :--- | :--- |
| `BLOCKCHAIN_SIGNER_PRIVATE_KEY` | Optional live EVM | **Server-only secret** | Signing key used when `BLOCKCHAIN_RPC` is enabled for live EVM transactions; omitted in snapshot-only deployments |
| `API_RATE_LIMIT_MAX`, `LOGIN_RATE_LIMIT_MAX`, `ADMIN_RATE_LIMIT_MAX`, `UPLOAD_RATE_LIMIT_MAX` | Optional tuning | Backend config | Per-15-minute route rate-limit overrides (defaults: `300`, `10`, `10`, `30`) |
| `TZ` | Optional runtime | Backend config | Server timezone identifier (e.g., `Asia/Kolkata` in `backend/.env.example`) |
| `LEGACY_ENCRYPTION_KEY` | One-time migration CLI | **Server-only secret** | 32-byte key used exclusively to decrypt archived `.enc` backups in `migrateEvidenceToCloud.js`; must differ from `ENCRYPTION_KEY` |
| `BACKUP_UPLOADS_DIR`, `MIGRATION_STATE_PATH` | One-time migration CLI | **Server-only path** | Local encrypted backup source directory and atomic JSON state manifest path for resumable migration |
| `MIGRATION_CONFIRM` | **Restricted safeguard** | Server-only CLI gate | Must equal `true` alongside `--confirm` to execute non-dry-run cloud migration; leave unset in normal runtime |
| `ALLOW_DEV_SEED` | **Restricted safeguard** | Dev-only CLI gate | Must equal `true` to run `npm run seed` in non-production environments; never set in production |
| `ALLOW_DESTRUCTIVE_PRODUCTION`, `CONFIRM_DESTRUCTIVE` | **Restricted safeguard** | Maintenance script gate | Double-opt-in safeguards (`scriptGuard.js`) blocking destructive maintenance scripts unless intentionally confirmed; never enable in normal deployment |

### Frontend Environment Variables (`chainguard/.env` — Public Build-Time)

| Variable | Required | Scope / Sensitivity | Purpose |
| :--- | :--- | :--- | :--- |
| `VITE_API_URL` | Yes (prod) | Frontend public | Backend API base URL (e.g., `https://<render-service>.onrender.com/api`; defaults to `http://localhost:5000/api` locally). Never place server secrets in `VITE_*` variables. |

## Demo Access Credentials

Four individual **Special Visitor** demonstration accounts are available for exploring Chainguard-II across each primary role:

| Primary Role | Sub-role | Demo Username |
| :--- | :--- | :--- |
| Police | `SPECIAL_VISITOR` | `arjun.menon@chainguard.com` |
| Forensic | `SPECIAL_VISITOR` | `kavya.rao@chainguard.com` |
| CBI | `SPECIAL_VISITOR` | `rohan.kulkarni@chainguard.com` |
| Judge | `SPECIAL_VISITOR` | `meera.iyer@chainguard.com` |

### How These Accounts Work

- Each account has an individual identity and its own login credentials.
- The **primary role** (`Police`, `Forensic`, `CBI`, or `Judge`) determines the corresponding dashboard and permitted workflow.
- `SPECIAL_VISITOR` is an additional restrictive **sub-role**, not a replacement for the primary role.
- These accounts are intended strictly for demonstrations and testing.
- Access is restricted to **synthetic demonstration data** isolated from operational records and other visitor accounts.
- Visitor-specific quotas and session restrictions apply (server-enforced upload/case/transaction limits and 60-minute sessions).
- Visitors cannot access operational records, escalate privileges, manage users, delete records, conceal/restore records, or bypass evidence-integrity controls.

### Passwords

Passwords are **not** published in this repository and are distributed separately to authorized demonstrators. Operational `Police`, `Forensic`, `CBI`, and `Judge` credentials are private and are never shared as demo credentials.

> **Security Notice:** These are staging/demonstration credentials only. They are subject to rotation, expiry, or suspension by the administrator and must not be used for production access.

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Security & Access Control](docs/SECURITY.md)
- [Deployment Guide](docs/DEPLOYMENT.md)
- [API Reference](docs/API.md)

Andrew Fernando --- Full-Stack Developer
