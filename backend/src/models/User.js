import mongoose from 'mongoose';

const visitorQuotaSchema = new mongoose.Schema(
  {
    uploadsPerMinute: { type: Number, default: 2, min: 1 },
    uploadsPerHour: { type: Number, default: 5, min: 1 },
    uploadsPerDay: { type: Number, default: 15, min: 1 },
    maxFileSizeBytes: { type: Number, default: 5 * 1024 * 1024, min: 1 },
    blockchainTxPerDay: { type: Number, default: 3, min: 0 },
    demoCasesPerDay: { type: Number, default: 5, min: 0 },
    sessionDurationMinutes: { type: Number, default: 60, min: 1 },
  },
  { _id: false }
);

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    password: { type: String, required: true }, // stored hashed, never plain text
    position: {
      type: String,
      enum: ['Police', 'Forensic', 'Judge', 'CBI', 'Investigator'],
      required: true,
    },
    role: {
      type: String,
      enum: ['Investigating Officer', 'Normal Officer', 'Judge', 'CBI', 'N/A', 'Forensic Expert', 'CBI Officer'],
      default: 'N/A',
    },
    subRole: {
      type: String,
      enum: [null, 'SPECIAL_VISITOR'],
      default: null,
      index: true,
    },
    accountGroup: {
      type: String,
      enum: ['operational', 'visitor'],
      default: 'operational',
      index: true,
    },
    isSuspended: {
      type: Boolean,
      default: false,
    },
    suspendedAt: {
      type: Date,
      default: null,
    },
    suspendedReason: {
      type: String,
      default: null,
    },
    expiresAt: {
      type: Date,
      default: null,
    },
    tokenVersion: {
      type: Number,
      default: 0,
    },
    visitorQuotas: {
      type: visitorQuotaSchema,
      default: undefined,
    },
    caseLimit: {
      type: Number,
      default: null, // null means unlimited, or positive integer limit set by Judge / CBI
    },
    employeeId: {
      type: String,
      trim: true,
      default: null,
    },
  },
  { timestamps: true }
);

export default mongoose.model('User', userSchema);
