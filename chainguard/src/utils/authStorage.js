export const TOKEN_STORAGE_KEY = 'chainguard_token';
export const USER_STORAGE_KEY = 'chainguard_user';

function isValidStoredUser(value) {
  return Boolean(
    value &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      (typeof value.name === 'string' ||
        typeof value.email === 'string' ||
        typeof value.id === 'string' ||
        typeof value._id === 'string')
  );
}

export function clearStoredSession(storage) {
  if (!storage) return;
  try {
    storage.removeItem(TOKEN_STORAGE_KEY);
    storage.removeItem(USER_STORAGE_KEY);
  } catch {
    // Ignore storage access errors in restricted environments
  }
}

export function persistStoredSession(storage, userData, token) {
  if (!storage) return;
  storage.setItem(TOKEN_STORAGE_KEY, token);
  storage.setItem(USER_STORAGE_KEY, JSON.stringify(userData));
}

/**
 * Reads and validates persisted auth session data from Web Storage.
 * Clears corrupted or incomplete entries and returns an unauthenticated state.
 */
export function readStoredSession(storage) {
  if (!storage) {
    return { token: null, user: null, clearedCorrupt: false };
  }

  let savedToken = null;
  let savedUserRaw = null;
  try {
    savedToken = storage.getItem(TOKEN_STORAGE_KEY);
    savedUserRaw = storage.getItem(USER_STORAGE_KEY);
  } catch {
    return { token: null, user: null, clearedCorrupt: false };
  }

  if (!savedToken && !savedUserRaw) {
    return { token: null, user: null, clearedCorrupt: false };
  }

  if (typeof savedToken !== 'string' || !savedToken.trim() || typeof savedUserRaw !== 'string' || !savedUserRaw.trim()) {
    clearStoredSession(storage);
    return { token: null, user: null, clearedCorrupt: true };
  }

  try {
    const parsedUser = JSON.parse(savedUserRaw);
    if (!isValidStoredUser(parsedUser)) {
      clearStoredSession(storage);
      return { token: null, user: null, clearedCorrupt: true };
    }
    return { token: savedToken, user: parsedUser, clearedCorrupt: false };
  } catch {
    clearStoredSession(storage);
    return { token: null, user: null, clearedCorrupt: true };
  }
}
