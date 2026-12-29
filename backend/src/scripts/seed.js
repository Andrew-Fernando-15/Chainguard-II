/**
 * Development-only sample case seeder (idempotent, upsert-only).
 * Refuses to run in production or without ALLOW_DEV_SEED=true.
 * User accounts must be provisioned by the administrator via `createAccount.js`
 * or `POST /api/auth/admin/users` against the external Credential data.txt file.
 */
import 'dotenv/config';
import mongoose from 'mongoose';
import Case from '../models/Case.js';

const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/chainguard';

const SAMPLE_CASES = [
  { caseId: 'CASE-2026-001', name: 'MG Road Robbery', status: 'Active', allottedTo: [] },
  { caseId: 'CASE-2026-002', name: 'Cyber Fraud Investigation', status: 'Active', allottedTo: [] },
  { caseId: 'CASE-2026-003', name: 'Narcotics Seizure', status: 'Closed', allottedTo: [] },
];

async function seed() {
  if (process.env.NODE_ENV === 'production' || process.env.ALLOW_DEV_SEED !== 'true') {
    console.error('Refusing to run dev seed. Set ALLOW_DEV_SEED=true in a non-production environment.');
    process.exit(1);
  }

  await mongoose.connect(MONGO_URI);
  try {
    for (const c of SAMPLE_CASES) {
      await Case.updateOne({ caseId: c.caseId }, { $setOnInsert: c }, { upsert: true });
    }
    console.log('Sample cases ensured. Provision users via src/scripts/createAccount.js.');
  } finally {
    await mongoose.disconnect();
  }
}

seed().catch((err) => {
  console.error('Seed failed:', err.message);
  process.exit(1);
});
