import mongoose from 'mongoose';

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
      enum: ['pending', 'verified', 'flagged'],
      default: 'pending',
    },
    blockchainTxId: { type: String, default: null }, // filled in once Step 5 (blockchain) is wired up
  },
  { timestamps: true }
);

export default mongoose.model('Evidence', evidenceSchema);
