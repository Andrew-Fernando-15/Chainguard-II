function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function isValidEvidenceRecord(record) {
  return (
    isPlainObject(record) &&
    (typeof record._id === 'string' ||
      typeof record.fileName === 'string' ||
      typeof record.storageKey === 'string')
  );
}

export function extractSafeChainInfo(result) {
  if (!isPlainObject(result)) return null;
  let candidate = null;
  if (isPlainObject(result.chainInfo)) {
    candidate = result.chainInfo;
  } else if (Array.isArray(result.chainInfos) && isPlainObject(result.chainInfos[0])) {
    candidate = result.chainInfos[0];
  }
  if (!candidate || typeof candidate.txHash !== 'string' || !candidate.txHash.trim()) {
    return null;
  }
  return candidate;
}

function parseFailedFiles(rawFailedFiles) {
  if (rawFailedFiles === undefined) {
    return { valid: true, items: [] };
  }
  if (!Array.isArray(rawFailedFiles)) {
    return { valid: false, items: [] };
  }
  const items = [];
  for (const entry of rawFailedFiles) {
    if (!isPlainObject(entry) || typeof entry.fileName !== 'string' || !entry.fileName.trim()) {
      return { valid: false, items: [] };
    }
    items.push({
      index: Number.isInteger(entry.index) ? entry.index : items.length,
      fileName: entry.fileName,
      error: typeof entry.error === 'string' && entry.error.trim() ? entry.error : 'File upload failed',
      statusCode: Number.isInteger(entry.statusCode) ? entry.statusCode : 500,
    });
  }
  return { valid: true, items };
}

function buildInvalidResponseResult(expectedCount, reason, failedFiles = []) {
  return {
    valid: false,
    invalidReason: reason,
    partialSuccess: false,
    uploadedCount: 0,
    failedCount: expectedCount,
    uploadedFiles: [],
    failedFiles,
    safeChainInfo: null,
    toastType: 'warning',
    toastMessage:
      'Upload response could not be verified. Do not blindly resubmit without checking the case folder for already committed files.',
    autoRedirect: false,
    summaryMessage: reason,
  };
}

export function interpretUploadResponse(result, totalSelected, folderName = 'Root') {
  const expected = Number.isInteger(totalSelected) && totalSelected > 0 ? totalSelected : 0;
  const targetFolder = typeof folderName === 'string' && folderName.trim() ? folderName.trim() : 'Root';

  if (!isPlainObject(result)) {
    return buildInvalidResponseResult(expected, 'Unexpected or non-object upload response from server.');
  }

  const parsedFailed = parseFailedFiles(result.failedFiles);
  if (!parsedFailed.valid) {
    return buildInvalidResponseResult(expected, 'Malformed failedFiles list in server upload response.');
  }
  const failedFiles = parsedFailed.items;

  let uploadedFiles = null;
  if (result.evidences !== undefined) {
    if (!Array.isArray(result.evidences) || !result.evidences.every(isValidEvidenceRecord)) {
      return buildInvalidResponseResult(expected, 'Malformed evidences list in server upload response.', failedFiles);
    }
    uploadedFiles = result.evidences;
  } else if (result.evidence !== undefined) {
    if (!isValidEvidenceRecord(result.evidence)) {
      return buildInvalidResponseResult(expected, 'Malformed evidence record in server upload response.', failedFiles);
    }
    uploadedFiles = [result.evidence];
  } else {
    return buildInvalidResponseResult(expected, 'Upload response missing required evidence records.', failedFiles);
  }

  if (uploadedFiles.length === 0) {
    return buildInvalidResponseResult(expected, 'Server returned zero committed evidence records.', failedFiles);
  }

  const safeChainInfo = extractSafeChainInfo(result);
  const partialSuccess = Boolean(result.partialSuccess === true || failedFiles.length > 0);

  if (partialSuccess) {
    if (result.partialSuccess !== true || failedFiles.length === 0) {
      return buildInvalidResponseResult(
        expected,
        'Inconsistent partial-success upload response from server.',
        failedFiles
      );
    }
    if (expected > 0 && uploadedFiles.length + failedFiles.length !== expected) {
      return buildInvalidResponseResult(
        expected,
        `Upload count mismatch (expected ${expected}, received ${uploadedFiles.length} uploaded + ${failedFiles.length} failed).`,
        failedFiles
      );
    }
    const uploadedCount = uploadedFiles.length;
    const failedCount = failedFiles.length;
    return {
      valid: true,
      invalidReason: null,
      partialSuccess: true,
      uploadedCount,
      failedCount,
      uploadedFiles,
      failedFiles,
      safeChainInfo,
      toastType: 'warning',
      toastMessage: `${uploadedCount} file${uploadedCount === 1 ? '' : 's'} uploaded, ${failedCount} file${failedCount === 1 ? '' : 's'} failed. Review failed files below.`,
      autoRedirect: false,
      summaryMessage:
        typeof result.message === 'string' && result.message.trim()
          ? result.message
          : `${uploadedCount} uploaded to "${targetFolder}"; ${failedCount} failed.`,
    };
  }

  if (expected > 0 && uploadedFiles.length !== expected) {
    return buildInvalidResponseResult(
      expected,
      `Incomplete upload confirmation (expected ${expected} committed files, received ${uploadedFiles.length}).`,
      failedFiles
    );
  }

  const uploadedCount = uploadedFiles.length;
  return {
    valid: true,
    invalidReason: null,
    partialSuccess: false,
    uploadedCount,
    failedCount: 0,
    uploadedFiles,
    failedFiles: [],
    safeChainInfo,
    toastType: 'success',
    toastMessage: `${uploadedCount} evidence file${uploadedCount === 1 ? '' : 's'} saved into folder "${targetFolder}" and committed to blockchain.`,
    autoRedirect: true,
    summaryMessage:
      typeof result.message === 'string' && result.message.trim()
        ? result.message
        : 'Upload & Blockchain Verified!',
  };
}

export function interpretUploadError(err) {
  const data = err?.response?.data;
  const parsedFailed = parseFailedFiles(isPlainObject(data) ? data.failedFiles : undefined);
  const failedFiles = parsedFailed.valid ? parsedFailed.items : [];
  let message = 'Failed to save evidence. Is the backend running?';
  if (isPlainObject(data) && typeof data.error === 'string' && data.error.trim()) {
    message = data.error;
  } else if (err?.code === 'ECONNABORTED' || /timeout/i.test(String(err?.message || ''))) {
    message = 'Upload request timed out while waiting for the server. Check the case folder before retrying.';
  } else if (!err?.response && typeof err?.message === 'string' && err.message.trim()) {
    message = `Network error during upload: ${err.message}`;
  }
  return {
    message,
    failedFiles,
  };
}
