import axios from 'axios';

const configuredBaseURL = import.meta.env.VITE_API_BASE_URL?.trim().replace(/\/+$/, '');
const baseURL = configuredBaseURL || '/api';

const api = axios.create({
  baseURL,
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json'
  }
});

export const AUTH_UNAUTHORIZED_EVENT = 'sentinelai-auth-unauthorized';

let accessTokenProvider = null;

export const setAccessTokenProvider = (provider) => {
  accessTokenProvider = provider;
};

api.interceptors.request.use(async (config) => {
  const token = accessTokenProvider ? await accessTokenProvider() : '';
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      window.dispatchEvent(new CustomEvent(AUTH_UNAUTHORIZED_EVENT));
    }
    return Promise.reject(error);
  }
);

export const getAPIURL = (path) => {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${baseURL}${normalizedPath}`;
};

// API Functions
export const dashboardAPI = {
  getHealth: () => api.get('/health'),
  getEvents: (limit=100) => api.get(`/events?limit=${limit}`)
};

export const ingestAPI = {
  uploadFile: (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return api.post('/ingest', formData, {
      headers: {
        'Content-Type': 'multipart/form-data'
      }
    });
  }
};

export const detectAPI = {
  detect: (payload = {}) => api.post('/detect', payload)
};

export const behaviorAPI = {
  analyze: (payload = {}) => api.post('/behavior/analyze', payload)
};

export const riskAPI = {
  assess: (payload) => api.post('/risk/assess', payload)
};

export const alertsAPI = {
  getAlerts: (status) => api.get('/alerts', { params: { status } }),
  getStats: () => api.get('/alerts/stats'),
  getAlertById: (id) => api.get(`/alerts/${id}`),
  correlate: (payload = { limit: 100 }) => api.post('/alerts/correlate', payload)
};

export const incidentsAPI = {
  list: (params = {}) => api.get('/incidents', { params }),
  get: (incidentId) => api.get(`/incidents/${encodeURIComponent(incidentId)}`),
  create: (payload) => api.post('/incidents', payload),
  update: (incidentId, payload) => api.patch(`/incidents/${encodeURIComponent(incidentId)}`, payload),
  addEvidence: (incidentId, payload) => api.post(`/incidents/${encodeURIComponent(incidentId)}/evidence`, payload),
  addTimeline: (incidentId, payload) => api.post(`/incidents/${encodeURIComponent(incidentId)}/timeline`, payload),
  getAudit: (incidentId) => api.get(`/incidents/${encodeURIComponent(incidentId)}/audit`)
};

export const graphAPI = {
  getSummary: () => api.get('/graph/summary'),
  getEntity: (entity_id) => api.get(`/graph/entity/${encodeURIComponent(entity_id)}`),
  getNeighborhood: (entity_id, max_depth=1) => api.get(`/graph/neighborhood/${encodeURIComponent(entity_id)}`, { params: { depth: max_depth } }),
  findPath: (source, target) => api.get(`/graph/path`, { params: { source_id: source, target_id: target } }),
  update: (payload = {}) => api.post('/graph/update', payload)
};

export const copilotAPI = {
  query: (queryStr, history = []) => api.post('/copilot/query', { query: queryStr, history })
};

export const responseAPI = {
  recommend: (alert_id) => api.post(`/response/recommend/${alert_id}`),
  getActions: (alert_id) => api.get('/response/actions', { params: { alert_id } }),
  getActionDetail: (action_id) => api.get(`/response/actions/${action_id}`),
  updateStatus: (action_id, status, reason) => api.patch(`/response/actions/${action_id}/status`, { status, reason }),
  simulate: (action_id) => api.post(`/response/simulate/${action_id}`)
};

export const reportsAPI = {
  generate: (alert_id) => api.post(`/reports/generate/${alert_id}`),
  generateForIncident: (incident_id) => api.post(`/reports/generate/incident/${encodeURIComponent(incident_id)}`),
  getReports: (alert_id) => api.get('/reports', { params: { alert_id } }),
  getReportById: (report_id) => api.get(`/reports/${report_id}`),
  download: (report_id) => api.get(`/reports/${report_id}/download`, { responseType: 'blob' })
};

export const sampleAPI = {
  download: (filename) => api.get(`/samples/${filename}`, { responseType: 'blob' })
};
