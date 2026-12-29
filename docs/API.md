# ChainGuard API Reference

Base URL: `/api`

Protected routes require `Authorization: Bearer <token>` from `POST /api/auth/login`.

## Health

| Method | Route | Access | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Liveness check (`{ status: "ok", message }`) |

## Auth (`/api/auth`)

| Method | Route | Access | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/auth/login` | Public (rate-limited) | Authenticates user by email/password and returns `{ token, user }` |
| `POST` | `/api/auth/register` | Disabled (`403`) | Public registration is disabled |
| `POST` | `/api/auth/admin/users` | Admin (`X-Admin-Secret`, rate-limited) | Provisions an account for eligible personnel in `CREDENTIAL_FILE_PATH` |
| `GET` | `/api/auth/users` | `Judge`, `CBI` | Lists personnel (`_id`, `name`, `position`, `role`, `caseLimit`, `activeCasesCount`) |
| `PUT` | `/api/auth/users/:id/case-limit` | `Judge`, `CBI` | Sets or clears an officer's case limit |

## Cases (`/api/cases`)

| Method | Route | Access | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/cases` | Auth | All cases for `Judge`/`CBI`; allotted cases otherwise |
| `POST` | `/api/cases` | `Police` | Creates a case (enforces `caseLimit`, auto-allots creator) |
| `GET` | `/api/cases/:id` | Auth + `checkCaseAllotment` | Returns case metadata |
| `GET` | `/api/cases/:caseId/folders` | Auth + `checkCaseAllotment` | Lists custom folders in a case |
| `POST` | `/api/cases/:caseId/folders` | Auth + `checkCaseAllotment` | Creates a custom folder in a case |
| `GET` | `/api/cases/:id/evidence` | Auth + `checkCaseAllotment` | Lists evidence records in a case |
| `PUT` | `/api/cases/:id/status` | Auth + `checkCaseAllotment` + (`Judge`, `CBI`, or `Investigating Officer`) | Updates case status (`Pending`, `Active`, `Closed`) and logs custody |
| `PUT` | `/api/cases/:id/reopen` | `Judge`, `CBI` | Reopens a `Closed` case |
| `PUT` | `/api/cases/:id/assign` | `CBI` | Updates `allottedTo` officers (enforces per-officer `caseLimit`) |
| `GET` | `/api/cases/:id/custody` | Auth + `checkCaseAllotment` | Returns chronological merged on-chain + `AccessLog` custody timeline |

## Evidence (`/api/evidence`)

| Method | Route | Access | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/evidence/upload` | Auth + `checkCaseAllotment` (rate-limited) | Multipart upload (Multer size/count limited), AES-256-CTR encrypts to `uploads/`, anchors SHA-256 on Ganache |
| `GET` | `/api/evidence` | Auth | Evidence visible to the current user |
| `GET` | `/api/evidence/:id` | Auth + `authorizeEvidenceAccess` | Returns a single evidence record |
| `GET` | `/api/evidence/view/:id` | Auth + `authorizeEvidenceAccess` | Streams decrypted file inline (`Content-Disposition` sanitized) |
| `GET` | `/api/evidence/download/:id` | Auth + `authorizeEvidenceAccess` (not `Forensic`) | Downloads decrypted file (`Content-Disposition` sanitized) |
| `POST` | `/api/evidence/verify` | Auth + `authorizeEvidenceAccess` | Re-computes decrypted SHA-256 and verifies against `EvidenceContract` |

## AI Anomaly Detection (`/api/ai`)

| Method | Route | Access | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/ai/anomalies` | `Judge`, `CBI` | Fetches flagged `AccessLog` entries (supports `date`, `role`, `rule` query filters) |
| `DELETE` | `/api/ai/anomalies` | `Judge`, `CBI` (always `403`) | Audit anomaly logs are immutable |
