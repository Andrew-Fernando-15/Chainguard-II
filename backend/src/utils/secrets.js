const KNOWN_PLACEHOLDER_SECRETS = new Set([
  'replace-with-a-long-random-jwt-secret',
  'replace-with-a-32-plus-char-random-admin-secret',
  'replace-with-a-32-char-aes-key-00',
  '12345678901234567890123456789012',
]);

export function isPlaceholderSecret(value) {
  if (!value || typeof value !== 'string') return true;
  const normalized = value.trim().toLowerCase();
  if (!normalized) return true;
  if (KNOWN_PLACEHOLDER_SECRETS.has(normalized)) return true;
  return (
    normalized.startsWith('replace-with-') ||
    normalized.startsWith('changeme') ||
    normalized.startsWith('your-secret')
  );
}

export function validateJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (!secret || typeof secret !== 'string' || !secret.trim()) {
    throw new Error('JWT_SECRET environment variable is required.');
  }
  if (isPlaceholderSecret(secret)) {
    throw new Error('JWT_SECRET must be replaced with a real secret (placeholder values are rejected).');
  }
  return secret;
}

export function isAdminSecretValid(secret = process.env.ADMIN_SECRET) {
  return typeof secret === 'string' && secret.length >= 32 && !isPlaceholderSecret(secret);
}

export function validateAdminSecretIfConfigured() {
  const secret = process.env.ADMIN_SECRET;
  if (secret === undefined || secret === '') {
    return null;
  }
  if (isPlaceholderSecret(secret)) {
    throw new Error('ADMIN_SECRET must be replaced with a real secret (placeholder values are rejected).');
  }
  if (secret.length < 32) {
    throw new Error('ADMIN_SECRET must be at least 32 characters long.');
  }
  return secret;
}
