import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import multer from 'multer';
import fs from 'fs';
import authRoutes from './routes/auth.js';
import adminRoutes from './routes/admin.js';
import { createEvidenceRouter } from './routes/evidence.js';
import caseRoutes from './routes/case.js';
import aiRoutes from './routes/ai.js';
import { apiLimiter } from './middleware/rateLimiters.js';
import { sendServerError } from './utils/errors.js';

function getAllowedOrigins() {
  const configured = (process.env.CORS_ORIGIN || '')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);

  if (configured.length > 0) {
    return configured;
  }
  if (process.env.NODE_ENV === 'production') {
    return [];
  }
  return ['http://localhost:5173', 'http://127.0.0.1:5173'];
}

export function getAllowedOriginRegex(env = process.env) {
  const raw = (env.CORS_ORIGIN_REGEX || '').trim();
  if (!raw) return null;
  try {
    return new RegExp(raw);
  } catch (err) {
    throw new Error(`Invalid CORS_ORIGIN_REGEX: ${err.message}`);
  }
}

export function createApp({ evidenceDeps } = {}) {
  const app = express();
  const allowedOriginRegex = getAllowedOriginRegex();

  app.set('trust proxy', 1);

  app.use(
    helmet({
      crossOriginResourcePolicy: { policy: 'cross-origin' },
    })
  );

  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) return callback(null, true);
        const allowed = getAllowedOrigins();
        if (allowed.includes(origin)) {
          return callback(null, true);
        }
        if (allowedOriginRegex && allowedOriginRegex.test(origin)) {
          return callback(null, true);
        }
        const err = new Error('Origin not allowed by CORS');
        err.status = 403;
        return callback(err);
      },
      exposedHeaders: ['Content-Disposition'],
    })
  );

  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', message: 'ChainGuard backend is running' });
  });

  app.use('/api', apiLimiter);
  app.use('/api/auth', authRoutes);
  app.use('/api/admin', adminRoutes);
  app.use('/api/evidence', evidenceDeps ? createEvidenceRouter(evidenceDeps) : createEvidenceRouter());
  app.use('/api/cases', caseRoutes);
  app.use('/api/ai', aiRoutes);

  app.use((req, res) => {
    res.status(404).json({ error: 'Route not found' });
  });

  app.use((err, req, res, next) => {
    if (Array.isArray(req.files)) {
      for (const f of req.files) {
        if (f?.path) {
          try { fs.unlinkSync(f.path); } catch { /* ignore */ }
        }
      }
    }
    if (req.file?.path) {
      try { fs.unlinkSync(req.file.path); } catch { /* ignore */ }
    }

    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({ error: 'Uploaded file exceeds maximum allowed size' });
      }
      if (err.code === 'LIMIT_FILE_COUNT') {
        return res.status(400).json({ error: 'Too many files uploaded in a single request' });
      }
      return res.status(400).json({ error: err.message });
    }

    if (err?.status === 403) {
      return res.status(403).json({ error: err.message || 'Forbidden' });
    }

    if (err?.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'Invalid JSON request body' });
    }

    return sendServerError(res, 'UnhandledError', err, 'Internal server error');
  });

  return app;
}

const app = createApp();
export default app;
