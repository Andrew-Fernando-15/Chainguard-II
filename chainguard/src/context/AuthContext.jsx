import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  clearStoredSession,
  persistStoredSession,
  readStoredSession,
} from '../utils/authStorage';
import { resetAuthSessionHandling, setUnauthorizedHandler } from '../services/api';

const AuthContext = createContext();

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [token, setToken] = useState(null);
  const [loading, setLoading] = useState(true);
  const tokenRef = useRef(null);
  const navigate = useNavigate();
  const location = useLocation();

  // On first load, restore validated session from localStorage safely
  useEffect(() => {
    const storage = typeof window !== 'undefined' ? window.localStorage : null;
    const restored = readStoredSession(storage);
    tokenRef.current = restored.token;
    setToken(restored.token);
    setUser(restored.user);
    setLoading(false);
  }, []);

  const login = useCallback((userData, jwt) => {
    const storage = typeof window !== 'undefined' ? window.localStorage : null;
    resetAuthSessionHandling();
    tokenRef.current = jwt;
    setUser(userData);
    setToken(jwt);
    persistStoredSession(storage, userData, jwt);
  }, []);

  const logout = useCallback(() => {
    const storage = typeof window !== 'undefined' ? window.localStorage : null;
    tokenRef.current = null;
    setUser(null);
    setToken(null);
    clearStoredSession(storage);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      if (tokenRef.current) {
        logout();
      } else {
        const storage = typeof window !== 'undefined' ? window.localStorage : null;
        clearStoredSession(storage);
      }
      if (location.pathname !== '/login') {
        navigate('/login', { replace: true });
      }
    });
    return () => setUnauthorizedHandler(null);
  }, [logout, navigate, location.pathname]);

  return (
    <AuthContext.Provider value={{ user, token, loading, login, logout, isAuthenticated: !!token }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
