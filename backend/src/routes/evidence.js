import express from 'express';
import multer from 'multer';
import crypto from 'crypto';
import os from 'os';
import path from 'path';
import fs from 'fs';
import { pipeline } from 'stream/promises';
import mongoose from 'mongoose';
import Evidence from '../models/Evidence.js';
import User from '../models/User.js';
import Case from '../models/Case.js';
import {
  verifyToken,
  checkCaseAllotment,
  isOversightUser,
  isSpecialVisitor,
  checkVisitorAccountStatus,
  buildNamespaceQuery,
  isRecordVisibleToUser,
} from '../middleware/auth.js';
import {
  reserveVisitorUploadQuota,
  reserveVisitorBlockchainTxQuota,
} from '../services/visitorQuota.js';
import { uploadLimiter } from '../middleware/rateLimiters.js';
import {
  addEvidenceOnChain,
  verifyEvidenceOnChain,
  getEvidenceInfoOnChain,
  logCustodyOnChain,
  getContractAddress,
  getCustodyLogFromChain,
} from '../services/blockchain.js';
import { isHistoricalEvidenceId, getHistoricalContractAddress } from '../services/historicalChain.js';
import { getEncryptStream, getDecryptStream } from '../utils/crypto.js';
import { logActivity } from '../services/aiAnomalyEngine.js';
import { sendServerError } from '../utils/errors.js';
import { getStorageAdapter, normalizeStorageKey, StorageNotFoundError } from '../services/storage.js';

const tempUploadsDir = path.join(os.tmpdir(), 'chainguard-uploads');
fs.mkdirSync(tempUploadsDir, { recursive: true });

const MAX_FILE_SIZE = Number(process.env.MAX_UPLOAD_FILE_SIZE_BYTES) || 25 * 1024 * 1024;
const MAX_FILES = Number(process.env.MAX_UPLOAD_FILES) || 5;

const upload = multer({
  dest: tempUploadsDir,
  limits: {
    fileSize: MAX_FILE_SIZE,
    files: MAX_FILES,
  },
});

function cleanupTempFile(filePath) {
  if (!filePath) return;
  try {
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  } catch {
    // ignore cleanup error
  }
}

function attachTempUploadCleanup(req, res, next) {
  const cleanupAll = () => {
    if (Array.isArray(req.files)) {
      for (const f of req.files) cleanupTempFile(f?.path);
    }
    if (req.file?.path) cleanupTempFile(req.file.path);
  };
  res.once('finish', cleanupAll);
  res.once('close', cleanupAll);
  next();
}

function sanitizeFilename(rawName) {
  const base = path.basename(String(rawName || 'evidence'));
  const cleaned = base.replace(/[\x00-\x1f\x7f"\\;]/g, '_').trim();
  return cleaned || 'evidence';
}

function buildContentDisposition(disposition, rawName) {
  const safeName = sanitizeFilename(rawName);
  const asciiFallback = safeName.replace(/[^\x20-\x7e]/g, '_') || 'evidence';
  return `${disposition}; filename="${asciiFallback}"; filename*=UTF-8''${encodeURIComponent(safeName)}`;
}

async function computeFileSha256(filePath) {
  const hash = crypto.createHash('sha256');
  await pipeline(fs.createReadStream(filePath), hash);
  return hash.digest('hex');
}

async function encryptTempFileToDisk(tempPlainPath) {
  const ivHex = crypto.randomBytes(16).toString('hex');
  const tempEncPath = path.join(tempUploadsDir, `${Date.now()}_${ivHex}.enc.tmp`);
  try {
    await pipeline(
      fs.createReadStream(tempPlainPath),
      getEncryptStream(ivHex),
      fs.createWriteStream(tempEncPath)
    );
    return { tempEncPath, ivHex };
  } catch (err) {
    cleanupTempFile(tempEncPath);
    throw err;
  }
}

async function authorizeEvidenceAccess(user, evidence, req, { logDenied = false } = {}) {
  if (!isRecordVisibleToUser(user, evidence)) {
    if (logDenied) {
      await logActivity({
        user,
        action: 'ACCESS_DENIED',
        caseId: evidence.caseId,
        evidenceId: evidence._id,
        details: isSpecialVisitor(user)
          ? 'Visitor denied access outside own demo namespace'
          : 'Denied access to concealed or cross-namespace evidence',
        req,
      });
    }
    return { allowed: false, status: 404, error: 'Evidence not found' };
  }

  if (isOversightUser(user)) {
    return { allowed: true };
  }

  const caseDoc = await Case.findOne({ caseId: evidence.caseId });
  if (!caseDoc || !isRecordVisibleToUser(user, caseDoc) || !caseDoc.allottedTo.includes(user.name)) {
    if (logDenied) {
      await logActivity({
        user,
        action: 'ACCESS_DENIED',
        caseId: evidence.caseId,
        evidenceId: evidence._id,
        details: 'Rule 5: Access to non-allotted case',
        req,
      });
    }
    return { allowed: false, status: 403, error: 'You are not allowed to access any data in this case' };
  }

  if (caseDoc.status === 'Closed') {
    if (logDenied) {
      await logActivity({
        user,
        action: 'ACCESS_DENIED',
        caseId: evidence.caseId,
        evidenceId: evidence._id,
        details: 'Rule 10: Access after case is closed',
        req,
      });
    }
    return { allowed: false, status: 403, error: 'This case is closed. You no longer have access.' };
  }

  return { allowed: true };
}

export function createEvidenceRouter({
  storageProvider = null,
  blockchain = {
    addEvidenceOnChain,
    verifyEvidenceOnChain,
    getEvidenceInfoOnChain,
    logCustodyOnChain,
    getContractAddress,
    getCustodyLogFromChain,
  },
} = {}) {
  const router = express.Router();
  const resolveStorage = () => storageProvider || getStorageAdapter();

  router.use(verifyToken);

  // System-wide no-delete policy guard
  router.delete('*', (req, res) => {
    return res.status(403).json({
      error: 'Permanent deletion of evidence records is prohibited under the immutable record policy.',
    });
  });

  router.post('/upload', uploadLimiter, upload.any(), attachTempUploadCleanup, checkCaseAllotment, async (req, res) => {
    const uploadedFiles = req.files || [];
    try {
      const { caseId, category, title, description, collectedDate, folder = 'Root' } = req.body;

      if (!caseId || !category || uploadedFiles.length === 0) {
        return res.status(400).json({ error: 'caseId, category, and at least one file are required' });
      }

      const user = await User.findById(req.user.id);
      const accountStatus = checkVisitorAccountStatus(user, req.user);
      if (!accountStatus.active) {
        return res.status(accountStatus.status).json({ error: accountStatus.error });
      }
      const isVisitor = isSpecialVisitor(user);

      if (isVisitor) {
        try {
          await reserveVisitorUploadQuota(user, {
            fileCount: uploadedFiles.length,
            files: uploadedFiles,
            details: `Demo upload batch (${uploadedFiles.length} file(s))`,
          });
        } catch (qErr) {
          return res.status(qErr.statusCode || 429).json(qErr.payload || { error: qErr.message });
        }
      }

      if (user.position === 'Forensic') {
        const forensicCats = [
          'Blood Sample', 'DNA Report', 'Fingerprint', 'Autopsy Report',
          'Toxicology Report', 'Ballistics Report', 'Medical Report',
        ];
        if (!forensicCats.includes(category)) {
          await logActivity({
            user,
            action: 'ACCESS_DENIED',
            caseId,
            details: 'Rule 9: Category not allowed for Position+Role',
            req,
          });
          return res.status(403).json({ error: 'Forensic users can only upload forensic category evidence' });
        }
      }

      let fileHashes = [];
      if (Array.isArray(req.body.fileHash)) {
        fileHashes = req.body.fileHash;
      } else if (req.body.fileHashes) {
        try {
          fileHashes = JSON.parse(req.body.fileHashes);
        } catch {
          fileHashes = [req.body.fileHashes];
        }
      } else if (req.body.fileHash) {
        fileHashes = [req.body.fileHash];
      }

      let fileNames = [];
      if (Array.isArray(req.body.fileName)) {
        fileNames = req.body.fileName;
      } else if (req.body.fileNames) {
        try {
          fileNames = JSON.parse(req.body.fileNames);
        } catch {
          fileNames = [req.body.fileNames];
        }
      } else if (req.body.fileName) {
        fileNames = [req.body.fileName];
      }

      const targetFolder = (folder || 'Root').trim();
      if (targetFolder && targetFolder.toLowerCase() !== 'root') {
        try {
          const caseDoc = await Case.findOne({ caseId, ...buildNamespaceQuery(user) });
          if (caseDoc) {
            if (!caseDoc.folders) caseDoc.folders = [];
            if (!caseDoc.folders.includes(targetFolder)) {
              caseDoc.folders.push(targetFolder);
              await caseDoc.save();
            }
          }
        } catch (err) {
          console.error('Failed to update case folders:', err.message);
        }
      }

      const storage = resolveStorage();
      const createdEvidences = [];
      const chainInfos = [];
      const failedFiles = [];

      // Process sequentially to bound RAM and temporary disk footprint on Render Free (512 MB).
      for (let i = 0; i < uploadedFiles.length; i++) {
        const currentFile = uploadedFiles[i];
        const curFileName = fileNames[i] || currentFile.originalname || currentFile.filename;
        let tempEncPath = null;
        let uploadedObjectKey = null;
        let dbCommitted = false;

        try {
          const actualFileHash = await computeFileSha256(currentFile.path);
          let curFileHash = actualFileHash;
          const suppliedHash = fileHashes[i];
          if (suppliedHash !== undefined && suppliedHash !== null && String(suppliedHash).trim() !== '') {
            const normalizedSupplied = String(suppliedHash).trim().toLowerCase();
            if (!/^[0-9a-f]{64}$/.test(normalizedSupplied) || normalizedSupplied !== actualFileHash) {
              const hashErr = new Error('Client-supplied fileHash does not match uploaded file SHA-256');
              hashErr.statusCode = 400;
              throw hashErr;
            }
            curFileHash = normalizedSupplied;
          }

          const encrypted = await encryptTempFileToDisk(currentFile.path);
          tempEncPath = encrypted.tempEncPath;
          const ivHex = encrypted.ivHex;
          const objectKey = normalizeStorageKey(
            isVisitor
              ? `demo/${user._id}/${Date.now()}_${ivHex}.enc`
              : `uploads/${Date.now()}_${ivHex}.enc`
          );

          await storage.uploadFileStream(objectKey, tempEncPath, {
            contentType: 'application/octet-stream',
            upsert: false,
          });
          uploadedObjectKey = objectKey;

          const curTitle =
            uploadedFiles.length > 1 && title
              ? `${title} (${i + 1})`
              : title || curFileName.split('.').slice(0, -1).join('.') || curFileName;

          const evidence = await Evidence.create({
            caseId,
            folder: targetFolder || 'Root',
            category,
            title: curTitle,
            description,
            collectedDate,
            fileName: curFileName,
            fileHash: curFileHash,
            uploadedBy: req.user.id,
            filePath: objectKey,
            storageProvider: 'supabase',
            storageKey: objectKey,
            fileSize: currentFile.size,
            iv: ivHex,
            blockchainMode: 'none',
            namespace: isVisitor ? 'demo' : 'operational',
            ownerVisitorId: isVisitor ? user._id : null,
            isConcealed: false,
          });
          dbCommitted = true;

          await logActivity({
            user,
            action: 'UPLOAD',
            caseId,
            evidenceId: evidence._id,
            fileName: curFileName,
            fileHash: curFileHash,
            fileSize: currentFile.size,
            req,
          });

          let chainInfo = null;
          try {
            let allowChainTx = true;
            if (isVisitor) {
              const txCheck = await reserveVisitorBlockchainTxQuota(user, {
                details: `Demo tx for ${curFileName}`,
              });
              allowChainTx = txCheck.allowed;
              if (!allowChainTx) {
                console.warn('Skipping demo blockchain tx due to quota:', txCheck.reason);
              }
            }
            if (allowChainTx) {
              chainInfo = await blockchain.addEvidenceOnChain(caseId, curFileHash);
              if (chainInfo) {
                evidence.blockchainTxId = chainInfo.txHash;
                evidence.blockchainEvidenceId = chainInfo.evidenceId;
                evidence.blockchainMode = 'live';
                evidence.blockchainContractAddress = chainInfo.contractAddress || null;
                evidence.status = 'verified';
                await evidence.save();
              }
            }
          } catch (chainErr) {
            console.error('Blockchain commit failed for file:', curFileName, chainErr.message);
          }

          createdEvidences.push(evidence);
          chainInfos.push(chainInfo);
        } catch (fileErr) {
          // Only roll back uncommitted storage object; never delete earlier committed records.
          if (uploadedObjectKey && !dbCommitted) {
            await storage.deleteObject(uploadedObjectKey).catch(() => {});
          }
          if (uploadedFiles.length === 1) {
            throw fileErr;
          }
          console.error('[uploadEvidence:fileFailed]', curFileName, fileErr);
          const publicErr =
            fileErr?.statusCode === 400
              ? fileErr.message
              : process.env.NODE_ENV === 'production'
              ? 'File upload failed'
              : fileErr.message || 'File upload failed';
          failedFiles.push({
            index: i,
            fileName: curFileName,
            error: publicErr,
            statusCode: fileErr?.statusCode || 500,
          });
        } finally {
          cleanupTempFile(currentFile.path);
          cleanupTempFile(tempEncPath);
        }
      }

      if (failedFiles.length > 0) {
        if (createdEvidences.length === 0) {
          const allClientErrors = failedFiles.every((f) => f.statusCode === 400);
          return res.status(allClientErrors ? 400 : 500).json({
            error: allClientErrors ? failedFiles[0].error : 'Upload failed',
            failedFiles,
          });
        }
        return res.status(207).json({
          partialSuccess: true,
          message: `${createdEvidences.length} of ${uploadedFiles.length} evidence files recorded and encrypted; ${failedFiles.length} failed`,
          evidence: createdEvidences[0],
          evidences: createdEvidences,
          chainInfo: chainInfos[0],
          chainInfos,
          failedFiles,
        });
      }

      if (createdEvidences.length === 1) {
        return res.status(201).json({
          message: 'Evidence recorded and encrypted',
          evidence: createdEvidences[0],
          evidences: createdEvidences,
          chainInfo: chainInfos[0],
          chainInfos,
        });
      }

      return res.status(201).json({
        message: `${createdEvidences.length} evidence files recorded and encrypted`,
        evidence: createdEvidences[0],
        evidences: createdEvidences,
        chainInfo: chainInfos[0],
        chainInfos,
      });
    } catch (err) {
      if (err?.statusCode === 400) {
        return res.status(400).json({ error: err.message });
      }
      return sendServerError(res, 'uploadEvidence', err, 'Upload failed');
    } finally {
      uploadedFiles.forEach((f) => cleanupTempFile(f.path));
    }
  });

  router.get('/', async (req, res) => {
    try {
      const user = await User.findById(req.user.id);
      const accountStatus = checkVisitorAccountStatus(user, req.user);
      if (!accountStatus.active) return res.status(accountStatus.status).json({ error: accountStatus.error });

      let query = buildNamespaceQuery(user);
      if (!isOversightUser(user)) {
        const allottedCases = await Case.find({ ...query, allottedTo: user.name });
        const allottedCaseIds = allottedCases.map((c) => c.caseId);
        query = { ...query, caseId: { $in: allottedCaseIds } };
      }

      const items = await Evidence.find(query).populate('uploadedBy', 'name role position').sort({ createdAt: -1 }).lean();
      const caseIds = [...new Set(items.map((i) => i.caseId).filter(Boolean))];
      const caseDocs = await Case.find({ caseId: { $in: caseIds }, ...buildNamespaceQuery(user) }, 'caseId name').lean();
      const caseNameMap = Object.fromEntries(caseDocs.map((c) => [c.caseId, c.name]));
      const itemsWithCase = items.map((item) => ({
        ...item,
        caseName: caseNameMap[item.caseId] || item.caseId || '',
      }));
      return res.json(itemsWithCase);
    } catch (err) {
      return sendServerError(res, 'listEvidence', err, 'Failed to fetch evidence');
    }
  });

  // POST /api/evidence/verify-integrity
  // Authorized integrity verification by evidenceId or SHA-256 hash (works for concealed records
  // without exposing download paths or granting file download access).
  router.post('/verify-integrity', async (req, res) => {
    try {
      const user = await User.findById(req.user.id);
      const accountStatus = checkVisitorAccountStatus(user, req.user);
      if (!accountStatus.active) return res.status(accountStatus.status).json({ error: accountStatus.error });

      const { evidenceId, fileHash } = req.body || {};
      if (!evidenceId && !fileHash) {
        return res.status(400).json({ error: 'evidenceId or fileHash is required' });
      }

      const namespaceFilter = buildNamespaceQuery(user, { includeConcealed: true });
      let record = null;

      if (evidenceId) {
        if (!mongoose.Types.ObjectId.isValid(evidenceId)) {
          return res.status(400).json({ error: 'Invalid evidenceId' });
        }
        record = await Evidence.findOne({ _id: evidenceId, ...namespaceFilter }).lean();
      } else {
        const normalizedHash = String(fileHash).trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(normalizedHash)) {
          return res.status(400).json({ error: 'fileHash must be a valid 64-character SHA-256 hex string' });
        }
        record = await Evidence.findOne({
          fileHash: { $regex: `^${normalizedHash}$`, $options: 'i' },
          ...namespaceFilter,
        }).lean();
      }

      if (!record) {
        return res.json({ exists: false, message: 'No matching authorized evidence record found.' });
      }

      // Authorization check: operational oversight can verify any operational record; others must be allotted or owner.
      if (!isOversightUser(user)) {
        const caseDoc = await Case.findOne({ caseId: record.caseId, ...namespaceFilter }).lean();
        if (!caseDoc || !caseDoc.allottedTo.includes(user.name)) {
          return res.status(403).json({ error: 'Not authorized to verify this evidence record.' });
        }
      }

      const isHistorical =
        record.blockchainEvidenceId != null && isHistoricalEvidenceId(record.blockchainEvidenceId, record);

      let hashMatch = null;
      if (fileHash) {
        const normalizedSupplied = String(fileHash).trim().toLowerCase();
        hashMatch = normalizedSupplied === String(record.fileHash || '').toLowerCase();
      }

      const verificationStatus = record.isConcealed
        ? hashMatch === false
          ? 'hash_mismatch'
          : 'concealed_record_verified'
        : hashMatch === false
        ? 'hash_mismatch'
        : 'verified';

      let custodyLogSummary = [];
      if (record.blockchainEvidenceId != null) {
        const log = await blockchain.getCustodyLogFromChain(record.blockchainEvidenceId, record);
        if (Array.isArray(log)) {
          custodyLogSummary = log.map((entry) => ({
            action: entry.action,
            actor: entry.actor,
            timestamp: entry.timestamp,
          }));
        }
      }

      return res.json({
        exists: true,
        isConcealed: Boolean(record.isConcealed),
        status: record.status,
        verificationStatus,
        hashMatch,
        originalHash: record.fileHash,
        blockchainTxId: record.blockchainTxId || null,
        blockchainEvidenceId: record.blockchainEvidenceId ?? null,
        blockchainMode: record.blockchainMode || 'none',
        verificationSource: isHistorical ? 'historical_snapshot' : record.blockchainEvidenceId != null ? 'live_blockchain' : 'database_hash',
        downloadGranted: false,
        custodyLogSummary,
      });
    } catch (err) {
      return sendServerError(res, 'verifyIntegrity', err, 'Integrity verification failed');
    }
  });

  // POST /api/evidence/:id/status - Mark evidence REVOKED or SUPERSEDED (no deletion, preserves original)
  router.post('/:id/status', async (req, res) => {
    try {
      if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ error: 'Invalid evidence ID' });
      }
      const { status: nextStatus, reason, replacesEvidenceId } = req.body || {};
      if (!['REVOKED', 'SUPERSEDED'].includes(nextStatus)) {
        return res.status(400).json({ error: 'status must be REVOKED or SUPERSEDED' });
      }
      const trimmedReason = String(reason || '').trim();
      if (!trimmedReason) {
        return res.status(400).json({ error: 'A reason is required to revoke or supersede evidence.' });
      }

      const user = await User.findById(req.user.id);
      const accountStatus = checkVisitorAccountStatus(user, req.user);
      if (!accountStatus.active) return res.status(accountStatus.status).json({ error: accountStatus.error });
      if (isSpecialVisitor(user)) {
        return res.status(403).json({ error: 'Special visitor accounts cannot alter evidence status.' });
      }

      const item = await Evidence.findById(req.params.id);
      if (!item) return res.status(404).json({ error: 'Evidence not found' });

      const access = await authorizeEvidenceAccess(user, item, req, { logDenied: true });
      if (!access.allowed) return res.status(access.status).json({ error: access.error });

      const previousStatus = item.status;
      item.status = nextStatus;
      item.correctionReason = trimmedReason;
      if (replacesEvidenceId && mongoose.Types.ObjectId.isValid(replacesEvidenceId)) {
        item.replacesEvidenceId = replacesEvidenceId;
      }
      await item.save();

      await logActivity({
        user,
        action: 'EVIDENCE_STATUS_CHANGED',
        caseId: item.caseId,
        evidenceId: item._id,
        fileName: item.fileName,
        details: `Status changed from ${previousStatus} to ${nextStatus}: ${trimmedReason}`,
        req,
      });

      return res.json({
        message: `Evidence marked as ${nextStatus}; original file, hash, and history remain preserved.`,
        evidence: item,
      });
    } catch (err) {
      return sendServerError(res, 'updateEvidenceStatus', err, 'Failed to update evidence status');
    }
  });

  router.get('/:id', async (req, res) => {
    try {
      if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ error: 'Invalid evidence ID' });
      }
      const item = await Evidence.findById(req.params.id).populate('uploadedBy', 'name role position');
      if (!item) return res.status(404).json({ error: 'Evidence not found' });

      const user = await User.findById(req.user.id);
      const accountStatus = checkVisitorAccountStatus(user, req.user);
      if (!accountStatus.active) return res.status(accountStatus.status).json({ error: accountStatus.error });

      const access = await authorizeEvidenceAccess(user, item, req, { logDenied: true });
      if (!access.allowed) {
        return res.status(access.status).json({ error: access.error });
      }

      return res.json(item);
    } catch (err) {
      return sendServerError(res, 'getEvidenceById', err, 'Failed to fetch evidence');
    }
  });

  router.get('/download/:id', async (req, res) => {
    try {
      if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ error: 'Invalid evidence ID' });
      }
      const item = await Evidence.findById(req.params.id);
      if (!item) return res.status(404).json({ error: 'Evidence not found' });

      const user = await User.findById(req.user.id);
      const accountStatus = checkVisitorAccountStatus(user, req.user);
      if (!accountStatus.active) return res.status(accountStatus.status).json({ error: accountStatus.error });

      const access = await authorizeEvidenceAccess(user, item, req, { logDenied: true });
      if (!access.allowed) {
        return res.status(access.status).json({ error: access.error });
      }

      if (user.position === 'Forensic') {
        await logActivity({
          user,
          action: 'ACCESS_DENIED',
          caseId: item.caseId,
          evidenceId: item._id,
          details: 'Rule 9: Forensic users cannot download',
          req,
        });
        return res.status(403).json({ error: 'Forensic users are restricted to View only. Downloading is forbidden.' });
      }

      const objectKey = normalizeStorageKey(item.storageKey || item.filePath);
      const storage = resolveStorage();
      let cipherStream = null;
      let streamHandedToPipeline = false;
      try {
        try {
          cipherStream = await storage.downloadObjectStream(objectKey);
        } catch (err) {
          if (err instanceof StorageNotFoundError || err?.statusCode === 404) {
            return res.status(404).json({ error: 'Encrypted evidence object not found in storage' });
          }
          throw err;
        }

        const decryptStream = getDecryptStream(item.iv);

        res.setHeader('Content-Disposition', buildContentDisposition('attachment', item.fileName));
        res.setHeader('Content-Type', 'application/octet-stream');

        await logActivity({ user, action: 'DOWNLOAD', caseId: item.caseId, evidenceId: item._id, req });

        if (res.destroyed || res.closed || req.destroyed) {
          cipherStream.destroy();
          return;
        }

        if (item.blockchainEvidenceId != null) {
          blockchain
            .logCustodyOnChain(item.blockchainEvidenceId, `downloaded by ${user.name} (${user.position})`, item)
            .catch(() => {});
        }

        streamHandedToPipeline = true;
        await pipeline(cipherStream, decryptStream, res);
      } finally {
        if (!streamHandedToPipeline && cipherStream && !cipherStream.destroyed) {
          cipherStream.destroy();
        }
      }
    } catch (err) {
      if (!res.headersSent) {
        return sendServerError(res, 'downloadEvidence', err, 'Failed to download evidence');
      }
      res.destroy(err);
    }
  });

  router.get('/view/:id', async (req, res) => {
    try {
      if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ error: 'Invalid evidence ID' });
      }
      const item = await Evidence.findById(req.params.id);
      if (!item) return res.status(404).json({ error: 'Evidence not found' });

      const user = await User.findById(req.user.id);
      const accountStatus = checkVisitorAccountStatus(user, req.user);
      if (!accountStatus.active) return res.status(accountStatus.status).json({ error: accountStatus.error });

      const access = await authorizeEvidenceAccess(user, item, req, { logDenied: true });
      if (!access.allowed) {
        return res.status(access.status).json({ error: access.error });
      }

      const objectKey = normalizeStorageKey(item.storageKey || item.filePath);
      const storage = resolveStorage();
      let cipherStream = null;
      let streamHandedToPipeline = false;
      try {
        try {
          cipherStream = await storage.downloadObjectStream(objectKey);
        } catch (err) {
          if (err instanceof StorageNotFoundError || err?.statusCode === 404) {
            return res.status(404).json({ error: 'Encrypted evidence object not found in storage' });
          }
          throw err;
        }

        const decryptStream = getDecryptStream(item.iv);

        res.setHeader('Content-Disposition', buildContentDisposition('inline', item.fileName));
        let mimeType = 'application/octet-stream';
        const lowerName = item.fileName.toLowerCase();
        if (lowerName.endsWith('.pdf')) mimeType = 'application/pdf';
        else if (lowerName.endsWith('.png')) mimeType = 'image/png';
        else if (lowerName.endsWith('.jpg') || lowerName.endsWith('.jpeg')) mimeType = 'image/jpeg';
        else if (lowerName.endsWith('.webp')) mimeType = 'image/webp';
        else if (lowerName.endsWith('.gif')) mimeType = 'image/gif';
        else if (lowerName.endsWith('.mp4')) mimeType = 'video/mp4';
        else if (lowerName.endsWith('.webm')) mimeType = 'video/webm';
        else if (lowerName.endsWith('.mp3')) mimeType = 'audio/mpeg';
        else if (lowerName.endsWith('.wav')) mimeType = 'audio/wav';
        else if (lowerName.endsWith('.txt')) mimeType = 'text/plain; charset=utf-8';
        res.setHeader('Content-Type', mimeType);

        await logActivity({ user, action: 'VIEW', caseId: item.caseId, evidenceId: item._id, req });

        if (res.destroyed || res.closed || req.destroyed) {
          cipherStream.destroy();
          return;
        }

        if (item.blockchainEvidenceId != null) {
          blockchain
            .logCustodyOnChain(item.blockchainEvidenceId, `viewed by ${user.name} (${user.position})`, item)
            .catch(() => {});
        }

        streamHandedToPipeline = true;
        await pipeline(cipherStream, decryptStream, res);
      } finally {
        if (!streamHandedToPipeline && cipherStream && !cipherStream.destroyed) {
          cipherStream.destroy();
        }
      }
    } catch (err) {
      if (!res.headersSent) {
        return sendServerError(res, 'viewEvidence', err, 'Failed to view evidence');
      }
      res.destroy(err);
    }
  });

  router.post('/verify', async (req, res) => {
    try {
      const { evidenceDbId, currentHash } = req.body;
      if (!evidenceDbId) {
        return res.status(400).json({ error: 'evidenceDbId is required' });
      }
      if (!mongoose.Types.ObjectId.isValid(evidenceDbId)) {
        return res.status(400).json({ error: 'Invalid evidenceDbId' });
      }

      const evidence = await Evidence.findById(evidenceDbId);
      if (!evidence) return res.status(404).json({ error: 'Evidence record not found in database' });

      const user = await User.findById(req.user.id);
      const accountStatus = checkVisitorAccountStatus(user, req.user);
      if (!accountStatus.active) return res.status(accountStatus.status).json({ error: accountStatus.error });

      const access = await authorizeEvidenceAccess(user, evidence, req, { logDenied: true });
      if (!access.allowed) {
        return res.status(access.status).json({ error: access.error });
      }

      if (evidence.blockchainEvidenceId === undefined || evidence.blockchainEvidenceId === null) {
        return res.status(400).json({ error: 'This evidence was not recorded on the blockchain.' });
      }

      const isHistorical = isHistoricalEvidenceId(evidence.blockchainEvidenceId, evidence);
      if (
        isHistorical &&
        evidence.blockchainContractAddress &&
        evidence.blockchainContractAddress.toLowerCase() !== getHistoricalContractAddress().toLowerCase()
      ) {
        return res.status(409).json({
          error: 'Evidence contract address conflicts with the verified historical snapshot namespace.',
        });
      }
      let hashToCheck = currentHash;
      let isMissingFile = false;

      if (!hashToCheck) {
        const objectKey = normalizeStorageKey(evidence.storageKey || evidence.filePath);
        const storage = resolveStorage();
        let cipherStream = null;
        let streamHandedToPipeline = false;
        try {
          try {
            cipherStream = await storage.downloadObjectStream(objectKey);
          } catch (storageErr) {
            if (storageErr instanceof StorageNotFoundError || storageErr?.statusCode === 404) {
              isMissingFile = true;
              hashToCheck = 'FILE_MISSING';
            } else if (storageErr?.name === 'StorageTimeoutError' || storageErr?.statusCode === 504) {
              console.error('[verifyEvidenceStorageTimeout]', storageErr);
              return res.status(504).json({
                error: 'Storage request timed out while reading evidence for verification.',
                storageUnavailable: true,
              });
            } else {
              console.error('[verifyEvidenceStorageError]', storageErr);
              return res.status(503).json({
                error: 'Evidence storage is temporarily unavailable. Verification could not be completed.',
                storageUnavailable: true,
              });
            }
          }

          if (!isMissingFile && cipherStream) {
            const decryptStream = getDecryptStream(evidence.iv);
            const hashStream = crypto.createHash('sha256');
            streamHandedToPipeline = true;
            await pipeline(cipherStream, decryptStream, hashStream);
            hashToCheck = hashStream.digest('hex');
          }
        } catch (pipeErr) {
          if (pipeErr?.name === 'StorageTimeoutError' || pipeErr?.statusCode === 504) {
            console.error('[verifyEvidenceStreamTimeout]', pipeErr);
            return res.status(504).json({
              error: 'Storage request timed out while reading evidence for verification.',
              storageUnavailable: true,
            });
          }
          const isUpstreamStorageFailure = Boolean(
            cipherStream?.errored ||
              (typeof pipeErr?.statusCode === 'number' && pipeErr.statusCode >= 500) ||
              ['ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'ERR_STREAM_PREMATURE_CLOSE'].includes(pipeErr?.code) ||
              /terminated|socket|upstream/i.test(String(pipeErr?.message || ''))
          );
          if (isUpstreamStorageFailure) {
            console.error('[verifyEvidenceStreamFailure]', pipeErr);
            return res.status(503).json({
              error: 'Evidence storage stream was interrupted. Verification could not be completed.',
              storageUnavailable: true,
            });
          }
          return sendServerError(res, 'verifyEvidence', pipeErr, 'Failed to decrypt evidence for verification');
        } finally {
          if (!streamHandedToPipeline && cipherStream && !cipherStream.destroyed) {
            cipherStream.destroy();
          }
        }
      }

      const match = isMissingFile
        ? false
        : await blockchain.verifyEvidenceOnChain(evidence.blockchainEvidenceId, hashToCheck, evidence);
      if (match === null) {
        return res.status(404).json({ error: 'On-chain evidence record is unavailable for verification.' });
      }

      const info = await blockchain.getEvidenceInfoOnChain(evidence.blockchainEvidenceId, evidence);
      const custodyLog = (await blockchain.getCustodyLogFromChain(evidence.blockchainEvidenceId, evidence)) || [];
      const contractAddr = (await blockchain.getContractAddress(evidence)) || 'Unavailable';
      const verificationStatus = isMissingFile
        ? 'missing_file'
        : match
        ? 'verified'
        : 'hash_mismatch';

      return res.json({
        match,
        verificationStatus,
        originalHash: info ? info[1] : evidence.fileHash,
        currentHash: hashToCheck,
        txHash: evidence.blockchainTxId,
        timestamp: info ? new Date(Number(info[3]) * 1000).toLocaleString() : 'N/A',
        contract: contractAddr,
        custodyLog,
        verificationSource: isHistorical ? 'historical_snapshot' : 'live_blockchain',
        trustNotice: isHistorical
          ? 'Compared decrypted file hash against the verified 2026-12-30 historical Ganache snapshot (not an independent live RPC query).'
          : 'Verified against live blockchain RPC.',
      });
    } catch (err) {
      return sendServerError(res, 'verifyEvidence', err, 'Verification failed');
    }
  });

  return router;
}

export default createEvidenceRouter();
