# ChainGuard Backend

Node.js + Express + MongoDB API for the ChainGuard evidence management system.

## Setup

1. Copy `.env.example` to `.env` and configure required values (`JWT_SECRET`, `ADMIN_SECRET`, `ENCRYPTION_KEY`, `MONGO_URI`, `BLOCKCHAIN_RPC`, `CORS_ORIGIN`, `CREDENTIAL_FILE_PATH`).
2. Install dependencies:
   ```bash
   npm install
   ```
3. Ensure MongoDB and Ganache are running (see root `docker-compose.yml` and `docs/DEPLOYMENT.md`), and deploy the smart contract from `blockchain/`.
4. Start the server:
   ```bash
   npm start
   ```
5. Verify liveness at `GET /api/health`.

## Account Provisioning

Public self-registration is disabled. The administrator provisions accounts for eligible personnel listed in the external credential file (`CREDENTIAL_FILE_PATH`):

```bash
npm run create-account -- --name "<Full Name>" --email "<Email>" --password "<StrongPassword>"
```

Or via `POST /api/auth/admin/users` with `X-Admin-Secret: <ADMIN_SECRET>`.

See `../docs/API.md` and `../docs/SECURITY.md` for full endpoint and authorization details.
