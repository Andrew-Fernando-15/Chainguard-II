import { rateLimit } from 'express-rate-limit';

function makeLimiter({ windowMs, maxEnvVar, defaultMax, message }) {
  return rateLimit({
    windowMs,
    max: () => {
      const parsed = Number(process.env[maxEnvVar]);
      return Number.isFinite(parsed) && parsed > 0 ? parsed : defaultMax;
    },
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: message },
  });
}

export const apiLimiter = makeLimiter({
  windowMs: 15 * 60 * 1000,
  maxEnvVar: 'API_RATE_LIMIT_MAX',
  defaultMax: 300,
  message: 'Too many requests. Please try again later.',
});

export const loginLimiter = makeLimiter({
  windowMs: 15 * 60 * 1000,
  maxEnvVar: 'LOGIN_RATE_LIMIT_MAX',
  defaultMax: 10,
  message: 'Too many login attempts. Please try again later.',
});

export const adminProvisionLimiter = makeLimiter({
  windowMs: 15 * 60 * 1000,
  maxEnvVar: 'ADMIN_RATE_LIMIT_MAX',
  defaultMax: 10,
  message: 'Too many provisioning requests. Please try again later.',
});

export const uploadLimiter = makeLimiter({
  windowMs: 15 * 60 * 1000,
  maxEnvVar: 'UPLOAD_RATE_LIMIT_MAX',
  defaultMax: 30,
  message: 'Too many evidence upload requests. Please try again later.',
});
