/**
 * Coordinates single-flight expired-session (HTTP 401) handling without
 * triggering redirect loops, duplicate logout calls, or false logouts on /auth/login.
 */
export function createUnauthorizedCoordinator() {
  let unauthorizedHandler = null;
  let handlingUnauthorized = false;

  function setHandler(fn) {
    unauthorizedHandler = typeof fn === 'function' ? fn : null;
  }

  function reset() {
    handlingUnauthorized = false;
  }

  function isLoginRequest(config) {
    const rawUrl = String(config?.url || '');
    return /(?:^|\/)auth\/login(?:$|[?#])/i.test(rawUrl);
  }

  function handleError(error, { currentPath, storage, redirectFallback } = {}) {
    if (error?.response?.status !== 401) {
      return false;
    }
    if (isLoginRequest(error?.config)) {
      return false;
    }

    const activePath =
      currentPath !== undefined
        ? currentPath
        : typeof window !== 'undefined'
        ? window.location.pathname
        : '/';

    const hasStoredToken = (() => {
      try {
        return Boolean(storage?.getItem?.('chainguard_token'));
      } catch {
        return false;
      }
    })();

    // Prevent duplicate logout calls & redirect loops if already unauthenticated on /login
    if (handlingUnauthorized) {
      return true;
    }
    if (activePath === '/login' && !hasStoredToken && !unauthorizedHandler) {
      return true;
    }

    handlingUnauthorized = true;
    try {
      if (unauthorizedHandler) {
        unauthorizedHandler({ currentPath: activePath });
      } else {
        if (storage) {
          try {
            storage.removeItem('chainguard_token');
            storage.removeItem('chainguard_user');
          } catch {
            // ignore
          }
        }
        if (activePath !== '/login' && typeof redirectFallback === 'function') {
          redirectFallback('/login');
        }
      }
    } finally {
      // Allow future session expiry handling once current microtask wave finishes
      queueMicrotask(() => {
        handlingUnauthorized = false;
      });
    }
    return true;
  }

  return {
    setHandler,
    reset,
    handleError,
  };
}
