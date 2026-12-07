import axios from 'axios';

// During local Vite development, this panel's backend runs on port 8001
// (8000 is the WireGuard panel). In containerized production, frontend and
// backend share the same origin, so the base URL is empty.
const API_URL = import.meta.env.DEV ? 'http://localhost:8001' : '';

const client = axios.create({
  baseURL: API_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Interceptor to inject authentication tokens automatically
client.interceptors.request.use(
  (config) => {
    // We check if the request is for the user portal or admin panel
    const isPortalRoute = config.url?.includes('/api/portal');
    const tokenKey = isPortalRoute ? 'portal_token' : 'admin_token';
    const token = localStorage.getItem(tokenKey);
    
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

// Interceptor to handle authentication failures gracefully
client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response && error.response.status === 401) {
      const isPortalRoute = error.config?.url?.includes('/api/portal');
      if (isPortalRoute) {
        localStorage.removeItem('portal_token');
        // Do not force reload immediately if already on portal login
        if (!window.location.pathname.includes('/portal/login')) {
          window.location.href = '/portal/login';
        }
      } else {
        localStorage.removeItem('admin_token');
        if (!window.location.pathname.includes('/admin/login')) {
          window.location.href = '/admin/login';
        }
      }
    }
    return Promise.reject(error);
  }
);

export default client;
export { API_URL };

/** Extract the FastAPI error detail from an Axios error, or return the fallback.
 *  Handles both string details (HTTPException) and the 422 validation array
 *  ([{loc, msg, type}, ...]) which would otherwise render as "[object Object]". */
export function apiError(err: unknown, fallback = 'Beklenmeyen bir hata oluştu'): string {
  if (typeof err === 'object' && err !== null && 'response' in err) {
    const detail = (err as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === 'string') return detail;
    if (Array.isArray(detail)) {
      const msgs = detail
        .map((d) => (d && typeof d === 'object' && 'msg' in d ? String((d as { msg: unknown }).msg) : null))
        .filter(Boolean);
      if (msgs.length) return msgs.join(', ');
    }
  }
  if (err instanceof Error) return err.message || fallback;
  return fallback;
}
