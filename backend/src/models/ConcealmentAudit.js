import mongoose from 'mongoose';
import { applyNoDeletePolicy } from './immutability.js';

const concealmentAuditSchema = new mongoose.Schema(
  {
    recordId: { type: mongoose.Schema.Types.ObjectId, required: true, index: true },
    recordIdentifier: { type: String, required: true, trim: true },
    recordType: {
      type: String,
      enum: ['case', 'evidence'],
      required: true,
      index: true,
    },
    adminIdentity: { type: String, required: true, trim: true },
    action: {
      type: String,
      enum: ['CONCEAL', 'RESTORE'],
      required: true,
    },
    reason: { type: String, required: true, trim: true },
    previousVisible: { type: Boolean, required: true },
    newVisible: { type: Boolean, required: true },
    originalHash: { type: String, default: null },
  },
  { timestamps: true }
);

concealmentAuditSchema.index({ recordType: 1, recordId: 1, createdAt: -1 });
applyNoDeletePolicy(concealmentAuditSchema, 'ConcealmentAudit', { appendOnly: true });

export default mongoose.model('ConcealmentAudit', concealmentAuditSchema);
