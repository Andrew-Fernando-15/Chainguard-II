import 'dotenv/config';
import mongoose from 'mongoose';
import app from './app.js';
import { validateEncryptionKey } from './utils/crypto.js';
import { validateJwtSecret, validateAdminSecretIfConfigured } from './utils/secrets.js';

const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/chainguard';

async function start() {
  try {
    validateEncryptionKey();
    validateJwtSecret();
    validateAdminSecretIfConfigured();

    await mongoose.connect(MONGO_URI);
    console.log('✅ Connected to MongoDB');

    app.listen(PORT, () => {
      console.log(`✅ ChainGuard backend running on port ${PORT}`);
    });
  } catch (err) {
    console.error('❌ Failed to start server:', err.message);
    process.exit(1);
  }
}

start();
