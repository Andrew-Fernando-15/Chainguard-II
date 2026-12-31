import 'dotenv/config';
import mongoose from 'mongoose';
import { fileURLToPath } from 'url';
import path from 'path';
import app, { getAllowedOriginRegex } from './app.js';
import { validateEncryptionKey } from './utils/crypto.js';
import { validateJwtSecret, validateAdminSecretIfConfigured } from './utils/secrets.js';
import { validateStorageConfig } from './services/storage.js';
import { initHistoricalSnapshot } from './services/historicalChain.js';
import { validateBlockchainConfig } from './services/blockchain.js';

const PORT = process.env.PORT || 5000;

export function resolveMongoUri(env = process.env) {
  const configured = (env.MONGO_URI || '').trim();
  if (configured) return configured;
  if (env.NODE_ENV === 'production') {
    throw new Error('MONGO_URI environment variable is required when NODE_ENV=production.');
  }
  return 'mongodb://localhost:27017/chainguard';
}

export async function start() {
  try {
    validateEncryptionKey();
    validateJwtSecret();
    validateAdminSecretIfConfigured();
    validateStorageConfig();
    getAllowedOriginRegex();
    const mongoUri = resolveMongoUri();
    initHistoricalSnapshot();

    const blockchainStatus = await validateBlockchainConfig();
    if (blockchainStatus.enabled) {
      console.log(
        `✅ Blockchain preflight passed (chainId: ${blockchainStatus.chainId}, contract: ${blockchainStatus.contractAddress})`
      );
    } else {
      console.log('ℹ️  Blockchain live integration disabled (no blockchain env vars configured).');
    }

    await mongoose.connect(mongoUri, {
      maxPoolSize: 10,
      minPoolSize: 1,
      serverSelectionTimeoutMS: 10000,
      socketTimeoutMS: 45000,
    });
    console.log('✅ Connected to MongoDB');

    const HOST = '0.0.0.0';
    const server = app.listen(PORT, HOST, () => {
      console.log(`✅ ChainGuard backend running on http://${HOST}:${PORT}`);
    });

    const shutdown = async (signal) => {
      console.log(`Received ${signal}, shutting down gracefully...`);
      server.close(async () => {
        await mongoose.disconnect().catch(() => {});
        process.exit(0);
      });
    };
    process.on('SIGINT', () => shutdown('SIGINT'));
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    return server;
  } catch (err) {
    console.error('❌ Failed to start server:', err.message);
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  start();
}
