import mongoose from 'mongoose';
import { applyNoDeletePolicy } from './immutability.js';

const evidenceSchema = new mongoose.Schema(
  {
    caseId: { type: String, required: true, trim: true, index: true },
    folder: { type: String, default: 'Root', trim: true },
    category: { type: String, required: true },
    title: { type: String },
    description: { type: String },
    collectedDate: { type: Date },
    fileName: { type: String, required: true },
    fileHash: { type: String, required: true }, // SHA-256, computed in the frontend
    uploadedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    filePath: { type: String, required: true },
    storageProvider: {
      type: String,
      enum: ['supabase', 'local'],
      default: 'supabase',
    },
    storageKey: { type: String, trim: true, default: null },
    fileSize: { type: Number, required: true }, // Size in bytes
    iv: { type: String, required: true },
    blockchainEvidenceId: { type: Number }, // The smart contract's uint256 evidenceId
    blockchainMode: {
      type: String,
      enum: ['historical_snapshot', 'live', 'none'],
      default: null,
    },
    blockchainContractAddress: { type: String, default: null },
    status: {
      type: String,
      enum: ['pending', 'verified', 'flagged', 'REVOKED', 'SUPERSEDED'],
      default: 'pending',
    },
    replacesEvidenceId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Evidence',
      default: null,
    },
    correctionReason: { type: String, default: null },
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
    blockchainTxId: { type: String, default: null }, // filled in once Step 5 (blockchain) is wired up
  },
  { timestamps: true }
);

applyNoDeletePolicy(evidenceSchema, 'Evidence');

export default mongoose.model('Evidence', evidenceSchema);
