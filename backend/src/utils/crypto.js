import crypto from 'crypto';
import 'dotenv/config';
import { isPlaceholderSecret } from './secrets.js';

const algorithm = 'aes-256-ctr';

export function validateEncryptionKey() {
  const keyString = process.env.ENCRYPTION_KEY;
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

const secretKey = validateEncryptionKey();

export function getEncryptStream(ivHex) {
  const ivBuffer = Buffer.from(ivHex, 'hex');
  return crypto.createCipheriv(algorithm, secretKey, ivBuffer);
}

export function getDecryptStream(ivHex) {
  const ivBuffer = Buffer.from(ivHex, 'hex');
  return crypto.createDecipheriv(algorithm, secretKey, ivBuffer);
}
