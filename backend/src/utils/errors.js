/**
 * Logs full error details server-side and returns a sanitized HTTP 500 JSON payload
 * (omitting internal error messages in production).
 */
export function sendServerError(res, context, err, publicMessage = 'Internal server error') {
  console.error(`[${context}]`, err);
  if (process.env.NODE_ENV === 'production') {
    return res.status(500).json({ error: publicMessage });
  }
  return res.status(500).json({ error: publicMessage, details: err?.message });
}
