import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import multer from 'multer';
import authRoutes from './routes/auth.js';
import evidenceRoutes from './routes/evidence.js';
import caseRoutes from './routes/case.js';
import aiRoutes from './routes/ai.js';
import { apiLimiter } from './middleware/rateLimiters.js';
import { sendServerError } from './utils/errors.js';

const app = express();

app.set('trust proxy', 1);

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  })
);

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

app.use(
  cors({
    origin(origin, callback) {
      // Allow requests without an Origin header (e.g., healthchecks, CLI, server-to-server)
      if (!origin) return callback(null, true);
      const allowed = getAllowedOrigins();
      if (allowed.includes(origin)) {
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

// Simple health check - visit /api/health to confirm the server is alive
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', message: 'ChainGuard backend is running' });
});

app.use('/api', apiLimiter);
app.use('/api/auth', authRoutes);
app.use('/api/evidence', evidenceRoutes);
app.use('/api/cases', caseRoutes);
app.use('/api/ai', aiRoutes);

// Catch-all for unmatched routes
app.use((req, res) => {
  res.status(404).json({ error: 'Route not found' });
});

// Global error handler (CORS, Multer limits, malformed JSON, unexpected errors)
app.use((err, req, res, next) => {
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

export default app;
