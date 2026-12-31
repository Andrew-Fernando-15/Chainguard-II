import express from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';
import User from '../models/User.js';
import Case from '../models/Case.js';
import { verifyToken, verifyAdmin, requireRole, isSpecialVisitor, checkVisitorAccountStatus } from '../middleware/auth.js';
import { resolveVisitorQuotas } from '../services/visitorQuota.js';
import { loginLimiter, adminProvisionLimiter } from '../middleware/rateLimiters.js';
import { checkCredential, PASSWORD_REGEX } from '../utils/credentials.js';
import { sendServerError } from '../utils/errors.js';
import { isPlaceholderSecret } from '../utils/secrets.js';

const router = express.Router();

// Public self-registration is disabled under ChainGuard access policy.
router.post('/register', (req, res) => {
  return res.status(403).json({
    error: 'Public registration is disabled. Accounts must be created by the administrator.',
  });
});

// POST /api/auth/admin/users - Administrator-only account provisioning (Mr. Andrew)
router.post('/admin/users', adminProvisionLimiter, verifyAdmin, async (req, res) => {
  try {
    const { name, email, password, position, role, caseLimit } = req.body;
    if (!name || !email || !password) {
      return res.status(400).json({ error: 'name, email, and password are required' });
    }

    if (!PASSWORD_REGEX.test(password)) {
      return res.status(400).json({
        error: 'Password must contain at least 1 uppercase letter, 1 lowercase letter, 1 number, 1 symbol, and be at least 8 characters long.',
      });
    }

    // Verify eligibility against official Credential data.txt without exposing its contents
    const authorizedDetails = checkCredential(name);
    if (!authorizedDetails) {
      return res.status(403).json({
        error: 'Person is not eligible for a ChainGuard account.',
      });
    }

    if (position && position !== authorizedDetails.position) {
      return res.status(400).json({
        error: 'Requested position does not match the official eligibility record.',
      });
    }
    if (role && role !== authorizedDetails.role) {
      return res.status(400).json({
        error: 'Requested role does not match the official eligibility record.',
      });
    }

    const normalizedEmail = String(email).toLowerCase().trim();
    const existing = await User.findOne({ email: normalizedEmail });
    if (existing) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }

    const parsedLimit =
      caseLimit === null || caseLimit === '' || caseLimit === undefined || Number(caseLimit) <= 0 || Number.isNaN(Number(caseLimit))
        ? null
        : Math.floor(Number(caseLimit));

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = await User.create({
      name: authorizedDetails.name,
      email: normalizedEmail,
      password: hashedPassword,
      position: authorizedDetails.position,
      role: authorizedDetails.role || 'N/A',
      employeeId: authorizedDetails.employeeId || null,
      caseLimit: parsedLimit,
    });

    return res.status(201).json({
      message: 'Account created successfully',
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        position: user.position,
        role: user.role,
        caseLimit: user.caseLimit ?? null,
      },
    });
  } catch (err) {
    return sendServerError(res, 'adminCreateUser', err, 'Account creation failed');
  }
});

// POST /api/auth/login
router.post('/login', loginLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'email and password are required' });
    }
    if (!process.env.JWT_SECRET || isPlaceholderSecret(process.env.JWT_SECRET)) {
      return res.status(500).json({ error: 'Authentication service is not configured' });
    }

    const normalizedEmail = String(email).toLowerCase().trim();
    const user = await User.findOne({ email: normalizedEmail });
    if (!user) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const passwordMatches = await bcrypt.compare(password, user.password);
    if (!passwordMatches) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const visitorStatus = checkVisitorAccountStatus(user);
    if (!visitorStatus.active) {
      return res.status(visitorStatus.status).json({ error: visitorStatus.error });
    }

    const isVisitor = isSpecialVisitor(user);
    const quotas = isVisitor ? resolveVisitorQuotas(user) : null;
    const expiresIn = isVisitor ? `${quotas.sessionDurationMinutes}m` : '8h';

    const tokenPayload = {
      id: user._id,
      position: user.position,
      role: user.role,
      name: user.name,
      ...(isVisitor
        ? {
            subRole: 'SPECIAL_VISITOR',
            accountGroup: 'visitor',
            tokenVersion: user.tokenVersion || 0,
          }
        : {
            subRole: null,
            accountGroup: 'operational',
          }),
    };

    const token = jwt.sign(tokenPayload, process.env.JWT_SECRET, { expiresIn });

    return res.json({
      message: 'Login successful',
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        position: user.position,
        role: user.role,
        subRole: isVisitor ? 'SPECIAL_VISITOR' : null,
        accountGroup: isVisitor ? 'visitor' : 'operational',
        ...(isVisitor ? { expiresAt: user.expiresAt || null, visitorQuotas: quotas } : {}),
        caseLimit: user.caseLimit ?? null,
      },
    });
  } catch (err) {
    return sendServerError(res, 'login', err, 'Login failed');
  }
});

// GET /api/auth/users - Restricted to Judge and CBI oversight roles
router.get('/users', verifyToken, requireRole('Judge', 'CBI', 'CBI Officer'), async (req, res) => {
  try {
    const users = await User.find(
      { subRole: { $ne: 'SPECIAL_VISITOR' } },
      'name position role caseLimit'
    ).lean();

    const usersWithCounts = await Promise.all(
      users.map(async (u) => {
        const count = await Case.countDocuments({ allottedTo: u.name });
        return {
          ...u,
          caseLimit: u.caseLimit ?? null,
          activeCasesCount: count,
        };
      })
    );

    return res.json(usersWithCounts);
  } catch (err) {
    return sendServerError(res, 'listUsers', err, 'Failed to fetch users');
  }
});

// PUT /api/auth/users/:id/case-limit - Restricted to Judge and CBI oversight roles
router.put('/users/:id/case-limit', verifyToken, requireRole('Judge', 'CBI', 'CBI Officer'), async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid user ID' });
    }

    const { caseLimit } = req.body;
    const numericLimit = Number(caseLimit);
    const parsedLimit =
      caseLimit === null || caseLimit === '' || caseLimit === undefined || Number.isNaN(numericLimit) || numericLimit <= 0
        ? null
        : Math.floor(numericLimit);

    const updatedUser = await User.findOneAndUpdate(
      { _id: req.params.id, subRole: { $ne: 'SPECIAL_VISITOR' } },
      { $set: { caseLimit: parsedLimit } },
      { new: true, select: 'name position role caseLimit' }
    );

    if (!updatedUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    const activeCasesCount = await Case.countDocuments({ allottedTo: updatedUser.name });

    return res.json({
      message: `Case limit updated for ${updatedUser.name}`,
      user: {
        ...updatedUser.toObject(),
        caseLimit: updatedUser.caseLimit ?? null,
        activeCasesCount,
      },
    });
  } catch (err) {
    return sendServerError(res, 'updateCaseLimit', err, 'Failed to update case limit');
  }
});

export default router;
