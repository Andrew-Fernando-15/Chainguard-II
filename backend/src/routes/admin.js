import express from 'express';
import bcrypt from 'bcryptjs';
import mongoose from 'mongoose';
import User from '../models/User.js';
import Case from '../models/Case.js';
import Evidence from '../models/Evidence.js';
import AccessLog from '../models/AccessLog.js';
import ConcealmentAudit from '../models/ConcealmentAudit.js';
import { verifyAdmin } from '../middleware/auth.js';
import { adminProvisionLimiter } from '../middleware/rateLimiters.js';
import { PASSWORD_REGEX } from '../utils/credentials.js';
import { sendServerError } from '../utils/errors.js';
import {
  DEFAULT_VISITOR_QUOTAS,
  generateVisitorPassword,
  getVisitorUsageSummary,
  resolveVisitorQuotas,
} from '../services/visitorQuota.js';

const router = express.Router();

const VISITOR_PRIMARY_ROLES = ['Police', 'Forensic', 'CBI', 'Judge'];
const PRIMARY_ROLE_LABEL = {
  Police: 'Investigating Officer',
  Forensic: 'Forensic Expert',
  CBI: 'CBI Officer',
  Judge: 'Judge',
};

function sanitizeQuotasInput(raw = {}) {
  const out = { ...DEFAULT_VISITOR_QUOTAS };
  const keys = [
    ['uploadsPerMinute', 1],
    ['uploadsPerHour', 1],
    ['uploadsPerDay', 1],
    ['maxFileSizeBytes', 1024],
    ['blockchainTxPerDay', 0],
    ['demoCasesPerDay', 0],
    ['sessionDurationMinutes', 1],
  ];
  for (const [key, min] of keys) {
    if (raw[key] !== undefined && raw[key] !== null && raw[key] !== '') {
      const n = Number(raw[key]);
      if (!Number.isFinite(n) || n < min) {
        throw new Error(`Invalid quota value for ${key}: must be a number >= ${min}.`);
      }
      out[key] = Math.floor(n);
    }
  }
  return out;
}

function serializeVisitor(user) {
  return {
    id: user._id,
    name: user.name,
    email: user.email,
    position: user.position,
    role: user.role,
    subRole: user.subRole,
    accountGroup: user.accountGroup,
    isSuspended: Boolean(user.isSuspended),
    suspendedAt: user.suspendedAt || null,
    suspendedReason: user.suspendedReason || null,
    expiresAt: user.expiresAt || null,
    visitorQuotas: resolveVisitorQuotas(user),
    createdAt: user.createdAt,
  };
}

// Strict admin-only authorization for every endpoint in /api/admin
router.use(verifyAdmin);

// System-wide no-delete policy guard
router.delete('*', (req, res) => {
  return res.status(403).json({
    error: 'Permanent deletion is prohibited under the immutable record policy.',
  });
});

// POST /api/admin/visitors - Create individual SPECIAL_VISITOR account
router.post('/visitors', adminProvisionLimiter, async (req, res) => {
  try {
    const { name, email, position, password, expiresAt, expiresInDays, quotas } = req.body || {};

    if (!name || !email || !position) {
      return res.status(400).json({ error: 'name, email, and position are required' });
    }
    if (!VISITOR_PRIMARY_ROLES.includes(position)) {
      return res.status(400).json({
        error: `position must be one of: ${VISITOR_PRIMARY_ROLES.join(', ')}`,
      });
    }

    const normalizedEmail = String(email).toLowerCase().trim();
    const existing = await User.findOne({ email: normalizedEmail });
    if (existing) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }

    let plainPassword = password;
    let passwordGenerated = false;
    if (!plainPassword) {
      plainPassword = generateVisitorPassword();
      passwordGenerated = true;
    } else if (!PASSWORD_REGEX.test(plainPassword)) {
      return res.status(400).json({
        error: 'Password must contain at least 1 uppercase letter, 1 lowercase letter, 1 number, 1 symbol, and be at least 8 characters long.',
      });
    }

    let resolvedExpiry;
    if (expiresAt) {
      resolvedExpiry = new Date(expiresAt);
      if (Number.isNaN(resolvedExpiry.getTime()) || resolvedExpiry.getTime() <= Date.now()) {
        return res.status(400).json({ error: 'expiresAt must be a valid future date' });
      }
    } else {
      const days = Number(expiresInDays ?? 7);
      if (!Number.isFinite(days) || days <= 0 || days > 365) {
        return res.status(400).json({ error: 'expiresInDays must be between 1 and 365' });
      }
      resolvedExpiry = new Date(Date.now() + days * 24 * 60 * 60 * 1000);
    }

    let visitorQuotas;
    try {
      visitorQuotas = sanitizeQuotasInput(quotas || {});
    } catch (err) {
      return res.status(400).json({ error: err.message });
    }

    const hashedPassword = await bcrypt.hash(plainPassword, 10);
    const visitor = await User.create({
      name: String(name).trim(),
      email: normalizedEmail,
      password: hashedPassword,
      position,
      role: PRIMARY_ROLE_LABEL[position],
      subRole: 'SPECIAL_VISITOR',
      accountGroup: 'visitor',
      isSuspended: false,
      expiresAt: resolvedExpiry,
      tokenVersion: 0,
      visitorQuotas,
      caseLimit: null,
    });

    await AccessLog.create({
      userId: visitor._id,
      userName: String(req.body?.adminIdentity || 'Administrator'),
      role: 'ADMIN',
      action: 'VISITOR_CREATED',
      details: `Created SPECIAL_VISITOR (${position}) expiring ${resolvedExpiry.toISOString()}`,
    }).catch(() => {});

    return res.status(201).json({
      message: 'Visitor account created successfully',
      visitor: serializeVisitor(visitor),
      ...(passwordGenerated ? { generatedPassword: plainPassword } : {}),
    });
  } catch (err) {
    return sendServerError(res, 'createVisitor', err, 'Failed to create visitor account');
  }
});

// GET /api/admin/visitors - List all visitor accounts and usage summary
router.get('/visitors', async (req, res) => {
  try {
    const visitors = await User.find({ subRole: 'SPECIAL_VISITOR' }).sort({ createdAt: -1 }).lean();
    const withUsage = await Promise.all(
      visitors.map(async (v) => ({
        ...serializeVisitor(v),
        usage: await getVisitorUsageSummary(v),
      }))
    );
    return res.json(withUsage);
  } catch (err) {
    return sendServerError(res, 'listVisitors', err, 'Failed to list visitor accounts');
  }
});

// GET /api/admin/visitors/:id
router.get('/visitors/:id', async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid visitor ID' });
    }
    const visitor = await User.findOne({ _id: req.params.id, subRole: 'SPECIAL_VISITOR' }).lean();
    if (!visitor) return res.status(404).json({ error: 'Visitor account not found' });

    const usage = await getVisitorUsageSummary(visitor);
    const activity = await AccessLog.find({ userId: visitor._id }).sort({ createdAt: -1 }).limit(50).lean();
    return res.json({ visitor: serializeVisitor(visitor), usage, activity });
  } catch (err) {
    return sendServerError(res, 'getVisitor', err, 'Failed to fetch visitor account');
  }
});

// PATCH /api/admin/visitors/:id/status - Suspend or reactivate
router.patch('/visitors/:id/status', async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid visitor ID' });
    }
    const { isSuspended, reason } = req.body || {};
    if (typeof isSuspended !== 'boolean') {
      return res.status(400).json({ error: 'isSuspended (boolean) is required' });
    }

    const visitor = await User.findOne({ _id: req.params.id, subRole: 'SPECIAL_VISITOR' });
    if (!visitor) return res.status(404).json({ error: 'Visitor account not found' });

    visitor.isSuspended = isSuspended;
    visitor.suspendedAt = isSuspended ? new Date() : null;
    visitor.suspendedReason = isSuspended ? String(reason || 'Suspended by administrator').trim() : null;
    if (isSuspended) {
      visitor.tokenVersion = (visitor.tokenVersion || 0) + 1;
    }
    await visitor.save();

    await AccessLog.create({
      userId: visitor._id,
      userName: String(req.body?.adminIdentity || 'Administrator'),
      role: 'ADMIN',
      action: isSuspended ? 'VISITOR_SUSPENDED' : 'VISITOR_REACTIVATED',
      details: String(reason || (isSuspended ? 'Suspended by administrator' : 'Reactivated by administrator')).trim(),
    }).catch(() => {});

    return res.json({
      message: isSuspended ? 'Visitor account suspended' : 'Visitor account reactivated',
      visitor: serializeVisitor(visitor),
    });
  } catch (err) {
    return sendServerError(res, 'updateVisitorStatus', err, 'Failed to update visitor status');
  }
});

// POST /api/admin/visitors/:id/reset-credentials
router.post('/visitors/:id/reset-credentials', adminProvisionLimiter, async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid visitor ID' });
    }
    const visitor = await User.findOne({ _id: req.params.id, subRole: 'SPECIAL_VISITOR' });
    if (!visitor) return res.status(404).json({ error: 'Visitor account not found' });

    let plainPassword = req.body?.password;
    let passwordGenerated = false;
    if (!plainPassword) {
      plainPassword = generateVisitorPassword();
      passwordGenerated = true;
    } else if (!PASSWORD_REGEX.test(plainPassword)) {
      return res.status(400).json({
        error: 'Password must contain at least 1 uppercase letter, 1 lowercase letter, 1 number, 1 symbol, and be at least 8 characters long.',
      });
    }

    visitor.password = await bcrypt.hash(plainPassword, 10);
    visitor.tokenVersion = (visitor.tokenVersion || 0) + 1;
    await visitor.save();

    await AccessLog.create({
      userId: visitor._id,
      userName: String(req.body?.adminIdentity || 'Administrator'),
      role: 'ADMIN',
      action: 'VISITOR_CREDENTIALS_RESET',
      details: 'Visitor credentials rotated and active sessions revoked.',
    }).catch(() => {});

    return res.json({
      message: 'Visitor credentials reset successfully',
      visitor: serializeVisitor(visitor),
      ...(passwordGenerated ? { generatedPassword: plainPassword } : {}),
    });
  } catch (err) {
    return sendServerError(res, 'resetVisitorCredentials', err, 'Failed to reset visitor credentials');
  }
});

// PUT /api/admin/visitors/:id/quotas
router.put('/visitors/:id/quotas', async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid visitor ID' });
    }
    const visitor = await User.findOne({ _id: req.params.id, subRole: 'SPECIAL_VISITOR' });
    if (!visitor) return res.status(404).json({ error: 'Visitor account not found' });

    const { quotas, expiresAt } = req.body || {};
    if (quotas) {
      try {
        visitor.visitorQuotas = sanitizeQuotasInput({
          ...resolveVisitorQuotas(visitor),
          ...quotas,
        });
      } catch (err) {
        return res.status(400).json({ error: err.message });
      }
    }
    if (expiresAt !== undefined) {
      const nextExpiry = new Date(expiresAt);
      if (Number.isNaN(nextExpiry.getTime()) || nextExpiry.getTime() <= Date.now()) {
        return res.status(400).json({ error: 'expiresAt must be a valid future date' });
      }
      visitor.expiresAt = nextExpiry;
    }

    await visitor.save();

    await AccessLog.create({
      userId: visitor._id,
      userName: String(req.body?.adminIdentity || 'Administrator'),
      role: 'ADMIN',
      action: 'VISITOR_QUOTAS_UPDATED',
      details: 'Visitor quotas/expiry updated by administrator.',
    }).catch(() => {});

    return res.json({
      message: 'Visitor quotas updated',
      visitor: serializeVisitor(visitor),
    });
  } catch (err) {
    return sendServerError(res, 'updateVisitorQuotas', err, 'Failed to update visitor quotas');
  }
});

// GET /api/admin/visitors/:id/activity
router.get('/visitors/:id/activity', async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid visitor ID' });
    }
    const visitor = await User.findOne({ _id: req.params.id, subRole: 'SPECIAL_VISITOR' }).lean();
    if (!visitor) return res.status(404).json({ error: 'Visitor account not found' });

    const activity = await AccessLog.find({ userId: visitor._id }).sort({ createdAt: -1 }).limit(200).lean();
    return res.json({ visitorId: visitor._id, activity });
  } catch (err) {
    return sendServerError(res, 'getVisitorActivity', err, 'Failed to fetch visitor activity');
  }
});

// --- Administrative Concealment & Restoration (NOT deletion) ---

async function updateCaseVisibility(req, res, conceal) {
  try {
    const reason = String(req.body?.reason || '').trim();
    const adminIdentity = String(req.body?.adminIdentity || 'Administrator').trim();
    if (!reason) {
      return res.status(400).json({ error: 'A reason is required to conceal or restore a record.' });
    }

    const idParam = req.params.id;
    const caseDoc = mongoose.Types.ObjectId.isValid(idParam)
      ? await Case.findById(idParam)
      : await Case.findOne({ caseId: idParam });

    if (!caseDoc) return res.status(404).json({ error: 'Case not found' });

    const previousVisible = !caseDoc.isConcealed;
    const newVisible = !conceal;

    caseDoc.isConcealed = conceal;
    caseDoc.concealedAt = conceal ? new Date() : null;
    caseDoc.concealedBy = conceal ? adminIdentity : null;
    caseDoc.concealedReason = conceal ? reason : null;
    await caseDoc.save();

    const audit = await ConcealmentAudit.create({
      recordId: caseDoc._id,
      recordIdentifier: caseDoc.caseId,
      recordType: 'case',
      adminIdentity,
      action: conceal ? 'CONCEAL' : 'RESTORE',
      reason,
      previousVisible,
      newVisible,
    });

    return res.json({
      message: conceal ? 'Case concealed from normal listings' : 'Case visibility restored',
      caseId: caseDoc.caseId,
      isConcealed: caseDoc.isConcealed,
      audit,
    });
  } catch (err) {
    return sendServerError(res, 'updateCaseVisibility', err, 'Failed to update case visibility');
  }
}

async function updateEvidenceVisibility(req, res, conceal) {
  try {
    const reason = String(req.body?.reason || '').trim();
    const adminIdentity = String(req.body?.adminIdentity || 'Administrator').trim();
    if (!reason) {
      return res.status(400).json({ error: 'A reason is required to conceal or restore a record.' });
    }

    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid evidence ID' });
    }
    const evidenceDoc = await Evidence.findById(req.params.id);
    if (!evidenceDoc) return res.status(404).json({ error: 'Evidence not found' });

    const previousVisible = !evidenceDoc.isConcealed;
    const newVisible = !conceal;

    evidenceDoc.isConcealed = conceal;
    evidenceDoc.concealedAt = conceal ? new Date() : null;
    evidenceDoc.concealedBy = conceal ? adminIdentity : null;
    evidenceDoc.concealedReason = conceal ? reason : null;
    await evidenceDoc.save();

    const audit = await ConcealmentAudit.create({
      recordId: evidenceDoc._id,
      recordIdentifier: String(evidenceDoc._id),
      recordType: 'evidence',
      adminIdentity,
      action: conceal ? 'CONCEAL' : 'RESTORE',
      reason,
      previousVisible,
      newVisible,
      originalHash: evidenceDoc.fileHash || null,
    });

    return res.json({
      message: conceal ? 'Evidence concealed from normal listings' : 'Evidence visibility restored',
      evidenceId: evidenceDoc._id,
      isConcealed: evidenceDoc.isConcealed,
      originalHash: evidenceDoc.fileHash,
      audit,
    });
  } catch (err) {
    return sendServerError(res, 'updateEvidenceVisibility', err, 'Failed to update evidence visibility');
  }
}

router.post('/cases/:id/conceal', (req, res) => updateCaseVisibility(req, res, true));
router.post('/cases/:id/restore', (req, res) => updateCaseVisibility(req, res, false));
router.post('/evidence/:id/conceal', (req, res) => updateEvidenceVisibility(req, res, true));
router.post('/evidence/:id/restore', (req, res) => updateEvidenceVisibility(req, res, false));

// GET /api/admin/concealment-audit - Append-only concealment history
router.get('/concealment-audit', async (req, res) => {
  try {
    const query = {};
    if (req.query.recordType === 'case' || req.query.recordType === 'evidence') {
      query.recordType = req.query.recordType;
    }
    const entries = await ConcealmentAudit.find(query).sort({ createdAt: -1 }).limit(500).lean();
    return res.json(entries);
  } catch (err) {
    return sendServerError(res, 'listConcealmentAudit', err, 'Failed to fetch concealment audit history');
  }
});

export default router;
