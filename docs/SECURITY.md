# Security & Access Control

## Account Access Policy

1. **Public access:** Visitors may view the landing page (`/`) and sign-in page (`/login`).
2. **No self-registration:** `POST /api/auth/register` always returns `403`. Public registration UI and `/api/auth/authorized-credentials` have been removed.
3. **External eligibility database:** Only personnel listed in the server-side `Credential data.txt` (configured via `CREDENTIAL_FILE_PATH`) are eligible for accounts. That file is excluded from Git and never returned by any API or frontend bundle.
4. **Administrator-only provisioning:** Accounts are created exclusively by the administrator via:
   - `POST /api/auth/admin/users` (requires `X-Admin-Secret` matching `process.env.ADMIN_SECRET` via constant-time SHA-256 comparison; fails closed with `503` if `ADMIN_SECRET` is unset or `< 32` characters), or
   - `node src/scripts/createAccount.js` on the backend host.
5. **Role integrity:** `position`, `role`, and `employeeId` are assigned directly from the matched server-side credential record; mismatched role/position parameters are rejected (`400`), and `employeeId` is omitted from API responses.

## Authorization Enforcement

- **JWT authentication:** Protected routes require `Authorization: Bearer <token>` verified with `process.env.JWT_SECRET` (`8h` expiry).
- **Oversight-only routes (`Judge` / `CBI`):**
  - `GET /api/auth/users` (omits `email`, `password`, and `employeeId`)
  - `PUT /api/auth/users/:id/case-limit`
  - `GET /api/ai/anomalies` (`DELETE /api/ai/anomalies` always returns `403`)
  - `PUT /api/cases/:id/reopen` (`Judge` / `CBI`), `PUT /api/cases/:id/assign` (`CBI`)
- **Case-allotment & closed-case enforcement:**
  - `checkCaseAllotment` and `authorizeEvidenceAccess` verify that non-oversight users are listed in `Case.allottedTo` and that `Case.status !== 'Closed'` across case routes, `GET /api/evidence/:id`, `GET /api/evidence/view/:id`, `GET /api/evidence/download/:id`, and `POST /api/evidence/verify`.
  - `Forensic` users are restricted to forensic upload categories and view-only access (downloads return `403`).

## Encryption & Transport Hardening

- **AES-256-CTR at rest (`backend/src/utils/crypto.js`):** Requires `ENCRYPTION_KEY` to be an exact 32-byte UTF-8 key (`validateEncryptionKey()`). Startup fails immediately if missing or invalid—there is no hardcoded fallback key. Keep `ENCRYPTION_KEY` unchanged once evidence has been uploaded.
- **HTTP hardening (`backend/src/app.js`):**
  - `helmet` security headers (`crossOriginResourcePolicy: 'cross-origin'`).
  - Explicit `CORS_ORIGIN` allowlist (rejects unauthorized `Origin` headers with `403`, exposes `Content-Disposition` for authenticated downloads).
  - Rate limiting via `express-rate-limit` on `/api`, `/api/auth/login`, `/api/auth/admin/users`, and `/api/evidence/upload`.
  - Multer file-size (`MAX_UPLOAD_FILE_SIZE_BYTES`, default 25 MB) and file-count (`MAX_UPLOAD_FILES`, default 10) limits.
  - Sanitized `Content-Disposition` headers (`sanitizeFilename`, `filename*` UTF-8 encoding).
  - Production error sanitization (`NODE_ENV=production` omits internal `details` from HTTP `500` responses while logging full errors server-side).
- **Internal Ganache RPC:** `docker-compose.yml` places `ganache` (and `mongo`) on an `internal: true` bridge network (`chainguard-internal`) with no published host ports.
