import mongoose from 'mongoose';
import { applyNoDeletePolicy } from './immutability.js';

const quotaEventSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    scope: {
      type: String,
      enum: ['user', 'global'],
      default: 'user',
      index: true,
    },
    eventType: {
      type: String,
      enum: ['UPLOAD', 'BLOCKCHAIN_TX', 'CASE_CREATE'],
      required: true,
      index: true,
    },
    namespace: {
      type: String,
      enum: ['demo'],
      default: 'demo',
    },
    details: { type: String, default: null },
  },
  { timestamps: true }
);

quotaEventSchema.index({ userId: 1, eventType: 1, createdAt: -1 });
quotaEventSchema.index({ scope: 1, eventType: 1, createdAt: -1 });
applyNoDeletePolicy(quotaEventSchema, 'QuotaEvent', { appendOnly: true });

export default mongoose.model('QuotaEvent', quotaEventSchema);
