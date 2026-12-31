import mongoose from 'mongoose';
import { applyNoDeletePolicy } from './immutability.js';

const caseSchema = new mongoose.Schema(
  {
    caseId: { type: String, required: true, unique: true, trim: true },
    name: { type: String, required: true, trim: true },
    status: {
      type: String,
      enum: ['Pending', 'Active', 'Closed'],
      default: 'Pending',
    },
    allottedTo: [
      { type: String, trim: true, index: true }
    ],
    folders: [
      { type: String, trim: true }
    ],
    namespace: {
      type: String,
      enum: ['operational', 'demo'],
      default: 'operational',
      index: true,
    },
    ownerVisitorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
      index: true,
    },
    isConcealed: {
      type: Boolean,
      default: false,
      index: true,
    },
    concealedAt: { type: Date, default: null },
    concealedBy: { type: String, default: null },
    concealedReason: { type: String, default: null },
  },
  { timestamps: true }
);

applyNoDeletePolicy(caseSchema, 'Case');

export default mongoose.model('Case', caseSchema);
