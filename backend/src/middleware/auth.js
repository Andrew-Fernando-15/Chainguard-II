import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import Case from '../models/Case.js';
import User from '../models/User.js';
import { logActivity } from '../services/aiAnomalyEngine.js';
import { sendServerError } from '../utils/errors.js';
import { isPlaceholderSecret, isAdminSecretValid } from '../utils/secrets.js';

export function isSpecialVisitor(user) {
  if (!user) return false;
  return user.subRole === 'SPECIAL_VISITOR' || user.accountGroup === 'visitor';
}

export function isVisitorExpired(user, now = new Date()) {
  if (!isSpecialVisitor(user) || !user.expiresAt) return false;
  return new Date(user.expiresAt).getTime() <= now.getTime();
}

export function checkVisitorAccountStatus(user, decodedToken = null) {
  if (!user) {
    return { active: false, status: 401, error: 'User not found' };
  }
  if (!isSpecialVisitor(user)) {
    return { active: true };
  }
  if (user.isSuspended) {
    return { active: false, status: 403, error: 'Visitor account is suspended.' };
  }
  if (isVisitorExpired(user)) {
    return { active: false, status: 403, error: 'Visitor account has expired.' };
  }
  if (
    decodedToken &&
    typeof decodedToken.tokenVersion === 'number' &&
    typeof user.tokenVersion === 'number' &&
    decodedToken.tokenVersion !== user.tokenVersion
  ) {
    return { active: false, status: 401, error: 'Session has been revoked. Please log in again.' };
  }
  return { active: true };
}

export function buildNamespaceQuery(user, { includeConcealed = false } = {}) {
  const query = isSpecialVisitor(user)
    ? { namespace: 'demo', ownerVisitorId: user._id || user.id }
    : { $or: [{ namespace: 'operational' }, { namespace: { $exists: false } }] };

  if (!includeConcealed) {
    query.isConcealed = { $ne: true };
  }
  return query;
}

export function isRecordVisibleToUser(user, record, { allowConcealed = false } = {}) {
  if (!record) return false;
  if (!allowConcealed && record.isConcealed === true) return false;

  const recordNamespace = record.namespace || 'operational';
  if (isSpecialVisitor(user)) {
    if (recordNamespace !== 'demo') return false;
    const ownerId = record.ownerVisitorId?.toString?.() || (record.ownerVisitorId ? String(record.ownerVisitorId) : '');
    const userId = user._id?.toString?.() || String(user.id || '');
    return Boolean(ownerId && userId && ownerId === userId);
  }

  return recordNamespace === 'operational';
}

export function isOversightUser(user) {
  if (!user || isSpecialVisitor(user)) return false;
  return (
    user.position === 'CBI' ||
    user.position === 'Judge' ||
    user.role === 'CBI' ||
    user.role === 'Judge'
  );
}

export function verifyToken(req, res, next) {
  if (!process.env.JWT_SECRET || isPlaceholderSecret(process.env.JWT_SECRET)) {
    return res.status(500).json({ error: 'Authentication service is not configured' });
  }

  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided' });
  }

  const token = header.split(' ')[1];
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

/**
 * Authorizes requests using the configured administrator secret (Mr. Andrew).
 * Fails closed if ADMIN_SECRET is missing, shorter than 32 characters, or a placeholder.
 */
export function verifyAdmin(req, res, next) {
  const configuredSecret = process.env.ADMIN_SECRET;
  if (!isAdminSecretValid(configuredSecret)) {
    return res.status(503).json({ error: 'Administrator provisioning is not configured' });
  }

  const provided = req.headers['x-admin-secret'];
  if (typeof provided !== 'string' || !provided) {
    return res.status(403).json({ error: 'Administrator authorization required' });
  }

  const expectedDigest = crypto.createHash('sha256').update(configuredSecret, 'utf8').digest();
  const providedDigest = crypto.createHash('sha256').update(provided, 'utf8').digest();
  if (!crypto.timingSafeEqual(expectedDigest, providedDigest)) {
    return res.status(403).json({ error: 'Administrator authorization required' });
  }

  next();
}

/**
 * Restricts a route to users whose live DB position or role matches one of the allowed values.
 */
export function requireRole(...roles) {
  return async (req, res, next) => {
    try {
      if (!req.user?.id) {
        return res.status(401).json({ error: 'Authentication required' });
      }
      const user = await User.findById(req.user.id).select(
        'name position role subRole accountGroup isSuspended expiresAt tokenVersion'
      );
      const status = checkVisitorAccountStatus(user, req.user);
      if (!status.active) {
        return res.status(status.status).json({ error: status.error });
      }
      if (isSpecialVisitor(user)) {
        return res.status(403).json({ error: 'Special visitor accounts are not authorized for this administrative action' });
      }
      if (!roles.includes(user.position) && !roles.includes(user.role)) {
        return res.status(403).json({ error: 'Not authorized for this action' });
      }
      req.currentUser = user;
      next();
    } catch (err) {
      return sendServerError(res, 'requireRole', err, 'Failed to verify authorization');
    }
  };
}

export async function checkCaseAllotment(req, res, next) {
  try {
    const caseId = req.params.id || req.params.caseId || req.body.caseId || req.query.caseId;
    if (!caseId) {
      return res.status(400).json({ error: 'Case ID is required' });
    }

    const user = await User.findById(req.user.id);
    const status = checkVisitorAccountStatus(user, req.user);
    if (!status.active) {
      return res.status(status.status).json({ error: status.error });
    }

    let caseDoc;
    if (caseId.match(/^[0-9a-fA-F]{24}$/)) {
      caseDoc = await Case.findById(caseId);
    } else {
      caseDoc = await Case.findOne({ caseId: caseId });
    }

    if (!caseDoc || !isRecordVisibleToUser(user, caseDoc)) {
      return res.status(404).json({ error: 'Case not found in database' });
    }

    if (isOversightUser(user)) {
      return next(); // Operational CBI and Judge can access any operational non-concealed case
    }

    if (caseDoc.status === 'Closed' && !isOversightUser(user)) {
      await logActivity({ user, action: 'ACCESS_DENIED', caseId: caseDoc.caseId, details: 'Rule 10: Access after case is closed', req });
      return res.status(403).json({ error: 'This case is closed. You no longer have access.' });
    }

    const isAllotted = caseDoc.allottedTo.includes(user.name);
    if (!isAllotted) {
      await logActivity({ user, action: 'ACCESS_DENIED', caseId: caseDoc.caseId, details: 'Rule 5: Access to non-allotted case', req });
      return res.status(403).json({ error: 'You are not allotted to this case' });
    }

    next();
  } catch (err) {
    sendServerError(res, 'checkCaseAllotment', err, 'Failed to verify case allotment');
  }
}

