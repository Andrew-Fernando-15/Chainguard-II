import mongoose from 'mongoose';
import { applyNoDeletePolicy } from './immutability.js';

const accessLogSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    userName: { type: String },
    role: { type: String },
    action: {
      type: String,
      enum: [
        'UPLOAD',
        'VIEW',
        'DOWNLOAD',
        'ACCESS_DENIED',
        'CASE_OPENED',
        'CASE_REOPENED',
        'CASE_CLOSED',
        'CASE_ASSIGNED',
        'STATUS_CHANGED',
        'EVIDENCE_STATUS_CHANGED',
        'EVIDENCE_CONCEALED',
        'EVIDENCE_RESTORED',
        'CASE_CONCEALED',
        'CASE_RESTORED',
        'VISITOR_CREATED',
        'VISITOR_SUSPENDED',
        'VISITOR_REACTIVATED',
        'VISITOR_CREDENTIALS_RESET',
        'VISITOR_QUOTAS_UPDATED',
      ],
      required: true,
    },
    caseId: { type: String, trim: true },
    evidenceId: { type: mongoose.Schema.Types.ObjectId, ref: 'Evidence' },
    fileName: { type: String },
    ipAddress: { type: String },
    suspiciousFlag: { type: Boolean, default: false },
    triggeredRules: [{ type: String }],
    details: { type: String },
    blockchainTxHash: { type: String, default: null },
  },
  { timestamps: true }
);

accessLogSchema.index({ suspiciousFlag: 1, createdAt: -1 });
accessLogSchema.index({ caseId: 1, createdAt: 1 });
accessLogSchema.index({ userId: 1, action: 1, createdAt: -1 });
applyNoDeletePolicy(accessLogSchema, 'AccessLog', { appendOnly: true });

export default mongoose.model('AccessLog', accessLogSchema);
