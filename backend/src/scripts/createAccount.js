/**
 * Administrator CLI tool (Mr. Andrew) to provision an account for eligible personnel.
 *
 * Usage:
 *   node src/scripts/createAccount.js --name "Full Name" --email "user@domain" --password "StrongPassword@1"
 */
import 'dotenv/config';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import User from '../models/User.js';
import { checkCredential, PASSWORD_REGEX } from '../utils/credentials.js';

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--') && i + 1 < argv.length) {
      args[argv[i].slice(2)] = argv[i + 1];
      i++;
    }
  }
  return args;
}

async function main() {
  const { name, email, password, caseLimit } = parseArgs(process.argv.slice(2));
  if (!name || !email || !password) {
    console.error('Usage: node src/scripts/createAccount.js --name "<Name>" --email "<Email>" --password "<Password>" [--caseLimit <Number>]');
    process.exit(1);
  }

  if (!PASSWORD_REGEX.test(password)) {
    console.error('Error: Password must contain at least 1 uppercase letter, 1 lowercase letter, 1 number, 1 symbol, and be at least 8 characters long.');
    process.exit(1);
  }

  const authorizedDetails = checkCredential(name);
  if (!authorizedDetails) {
    console.error('Error: Person is not eligible for a ChainGuard account.');
    process.exit(1);
  }

  const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/chainguard';
  await mongoose.connect(MONGO_URI);

  try {
    const normalizedEmail = email.toLowerCase().trim();
    const existing = await User.findOne({ email: normalizedEmail });
    if (existing) {
      console.error('Error: An account with this email already exists.');
      process.exit(1);
    }

    const parsedLimit =
      caseLimit === undefined || Number.isNaN(Number(caseLimit)) || Number(caseLimit) <= 0
        ? null
        : Math.floor(Number(caseLimit));

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = await User.create({
      name: authorizedDetails.name,
      email: normalizedEmail,
      password: hashedPassword,
      position: authorizedDetails.position,
      role: authorizedDetails.role || 'N/A',
      employeeId: authorizedDetails.employeeId || null,
      caseLimit: parsedLimit,
    });

    console.log(`Account provisioned: ${user.name} (${user.position} / ${user.role}) [${user.email}]`);
  } finally {
    await mongoose.disconnect();
  }
}

main().catch((err) => {
  console.error('Account creation failed:', err.message);
  process.exit(1);
});
