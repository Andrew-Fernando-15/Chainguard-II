# Deployment Guide

## Hosting Constraints

ChainGuard uses **Ganache**, **MongoDB**, and **local AES-encrypted file storage (`backend/uploads/`)**. Because Ganache chain data, MongoDB records, and `.enc` files must stay persistent and synchronized:

- **Static Frontend (`chainguard/`):** Build with `npm run build` (`dist/`) and host on a static HTTPS host (e.g., Cloudflare Pages, Vercel, or Nginx) with SPA fallback rewriting all routes to `/index.html`. HTTPS is required so the browser Web Crypto API (`crypto.subtle.digest` in `src/utils/hash.js`) operates in a secure context.
- **Backend + Ganache (`backend/`, `blockchain/`, `docker-compose.yml`):** Run on a persistent Linux host/VM (not an ephemeral serverless disk) behind an HTTPS reverse proxy (e.g., Caddy or Nginx) with only ports `80`/`443` publicly exposed. Keep Ganache on the internal Docker network (`chainguard-internal`).
- **MongoDB:** Either run the `mongo:7` service with `mongo-data:/data/db` or use MongoDB Atlas (`M0` free tier) via `MONGO_URI`.

## Required Secrets & Configuration

Generate strong random values before starting the backend:

```bash
# 32-byte hex JWT_SECRET / ADMIN_SECRET
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

# Exact 32-byte UTF-8 ENCRYPTION_KEY (example: 16 random bytes hex-encoded = 32 ASCII chars)
node -e "console.log(require('crypto').randomBytes(16).toString('hex'))"
```

Configure `backend/.env` (never commit `.env` or `Credential data.txt`):

| Variable | Required | Description |
| :--- | :--- | :--- |
| `PORT` | No | Listen port (default `5000`) |
| `NODE_ENV` | Yes (prod) | Set `production` to omit `details` in HTTP `500` responses |
| `MONGO_URI` | Yes | MongoDB connection URI |
| `JWT_SECRET` | Yes | Long random string for signing JWTs |
| `ADMIN_SECRET` | Yes (for API provisioning) | 32+ char secret for `POST /api/auth/admin/users` |
| `ENCRYPTION_KEY` | Yes | Exact 32-byte UTF-8 key; **never rotate after uploading evidence without migrating `.enc` files** |
| `BLOCKCHAIN_RPC` | Yes | Internal RPC URL for Ganache (e.g., `http://ganache:8545`) |
| `DEPLOYED_CONTRACT_PATH` | Yes | Path to generated `deployed-contract.json` |
| `CORS_ORIGIN` | Yes | Comma-separated allowed frontend HTTPS origins |
| `CREDENTIAL_FILE_PATH` | Yes | Absolute path to server-side `Credential data.txt` outside the repo |

## Deployment Steps

1. **Start infrastructure:** `docker compose up -d`
2. **Deploy smart contract to Ganache:**
   Run `npx hardhat run scripts/deploy.js --network ganache` inside `blockchain/` with `BLOCKCHAIN_RPC` pointing to Ganache (`chainId: 1337`), saving output to the path configured in `DEPLOYED_CONTRACT_PATH`.
3. **Start backend:** Mount persistent volumes for `/app/uploads`, `DEPLOYED_CONTRACT_PATH`, and `CREDENTIAL_FILE_PATH`, then run `npm start`. Verify `GET /api/health`.
4. **Provision accounts:** Run `npm run create-account` or call `POST /api/auth/admin/users` with `X-Admin-Secret`.
5. **Deploy frontend:** Build `chainguard/` with `VITE_API_URL=https://<api-domain>/api` and configure SPA fallback to `index.html`.
