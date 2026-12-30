/**
 * Logs full error details server-side and returns a sanitized HTTP error JSON payload
 * (preserving safe known application status codes like 504 StorageTimeoutError while
 * omitting internal error messages/stacks in production).
 */
export function sendServerError(res, context, err, publicMessage = 'Internal server error') {
  console.error(`[${context}]`, err);
  const isStorageTimeout = err?.name === 'StorageTimeoutError' && err?.statusCode === 504;
  const status = isStorageTimeout ? 504 : 500;
  const safeMessage = isStorageTimeout ? 'Storage request timed out' : publicMessage;

  if (process.env.NODE_ENV === 'production') {
    return res.status(status).json({ error: safeMessage });
  }
  return res.status(status).json({ error: safeMessage, details: err?.message });
}
