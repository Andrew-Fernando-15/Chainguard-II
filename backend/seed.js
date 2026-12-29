/**
 * Development-only sample case seeder.
 * Refuses to run in production or without ALLOW_DEV_SEED=true.
 * Does NOT create demo user accounts or hardcoded passwords;
 * use `npm run create-account` or POST /api/auth/admin/users instead.
 */
import mongoose from 'mongoose';
import dotenv from 'dotenv';
import Case from './src/models/Case.js';

dotenv.config();

const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/chainguard';

async function seed() {
  if (process.env.NODE_ENV === 'production' || process.env.ALLOW_DEV_SEED !== 'true') {
    console.error('Refusing to run dev seed. Set ALLOW_DEV_SEED=true in a non-production environment.');
    process.exit(1);
  }

  try {
    console.log('Connecting to MongoDB...');
    await mongoose.connect(MONGO_URI);

    const sampleCases = [
      { caseId: 'CASE-10231', name: 'Cyber Fraud Investigation', status: 'Active', allottedTo: [] },
      { caseId: 'CASE-10232', name: 'Narcotics Raid #42', status: 'Pending', allottedTo: [] },
      { caseId: 'CASE-10233', name: 'Arson at 5th Avenue', status: 'Closed', allottedTo: [] },
    ];

    for (const c of sampleCases) {
      await Case.updateOne({ caseId: c.caseId }, { $setOnInsert: c }, { upsert: true });
    }

    console.log('Sample case seeding complete. Provision personnel accounts via createAccount.js.');
  } catch (err) {
    console.error('Seeding failed:', err.message);
    process.exitCode = 1;
  } finally {
    await mongoose.disconnect();
  }
}

seed();
