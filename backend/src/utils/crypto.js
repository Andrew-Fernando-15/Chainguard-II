import crypto from 'crypto';
import 'dotenv/config';
import { isPlaceholderSecret } from './secrets.js';

const algorithm = 'aes-256-ctr';

export function validateEncryptionKey(keyString = process.env.ENCRYPTION_KEY) {
  if (!keyString || typeof keyString !== 'string') {
    throw new Error('ENCRYPTION_KEY environment variable is required and must be a 32-byte key.');
  }
  if (isPlaceholderSecret(keyString)) {
    throw new Error('ENCRYPTION_KEY must be replaced with a real 32-byte key (placeholder values are rejected).');
  }
  const keyBuffer = Buffer.from(keyString, 'utf8');
  if (keyBuffer.length !== 32) {
    throw new Error(`ENCRYPTION_KEY must be exactly 32 UTF-8 bytes (received ${keyBuffer.length} bytes).`);
  }
  return keyBuffer;
}

/**
 * Validates byte length only for legacy backup decryption during one-time migration.
 * Never used for production server startup or new encryption.
 */
export function validateLegacyKeyBuffer(keyString) {
  if (!keyString || typeof keyString !== 'string') {
    throw new Error('LEGACY_ENCRYPTION_KEY is required for legacy backup decryption.');
  }
  const keyBuffer = Buffer.from(keyString, 'utf8');
  if (keyBuffer.length !== 32) {
    throw new Error(`LEGACY_ENCRYPTION_KEY must be exactly 32 UTF-8 bytes (received ${keyBuffer.length} bytes).`);
  }
  return keyBuffer;
}

export function createEncryptStreamWithKey(keyBuffer, ivHex) {
  if (!Buffer.isBuffer(keyBuffer) || keyBuffer.length !== 32) {
    throw new Error('Encryption requires a 32-byte key buffer.');
  }
  const ivBuffer = Buffer.from(ivHex, 'hex');
  if (ivBuffer.length !== 16) {
    throw new Error('Encryption requires a 16-byte hex-encoded IV.');
  }
  return crypto.createCipheriv(algorithm, keyBuffer, ivBuffer);
}

export function createDecryptStreamWithKey(keyBuffer, ivHex) {
  if (!Buffer.isBuffer(keyBuffer) || keyBuffer.length !== 32) {
    throw new Error('Decryption requires a 32-byte key buffer.');
  }
  const ivBuffer = Buffer.from(ivHex, 'hex');
  if (ivBuffer.length !== 16) {
    throw new Error('Decryption requires a 16-byte hex-encoded IV.');
  }
  return crypto.createDecipheriv(algorithm, keyBuffer, ivBuffer);
}

export function getEncryptStream(ivHex) {
  const keyBuffer = validateEncryptionKey();
  return createEncryptStreamWithKey(keyBuffer, ivHex);
}

export function getDecryptStream(ivHex) {
  const keyBuffer = validateEncryptionKey();
  return createDecryptStreamWithKey(keyBuffer, ivHex);
}
