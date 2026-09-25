import axios from 'axios';

const api = axios.create({
  baseURL: '/api',
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json'
  }
});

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
  getAlertById: (id) => api.get(`/alerts/${id}`),
  correlate: (payload = { limit: 100 }) => api.post('/alerts/correlate', payload)
};

export const graphAPI = {
  getSummary: () => api.get('/graph/summary'),
  getNeighborhood: (entity_id, max_depth=1) => api.get(`/graph/neighborhood/${entity_id}`, { params: { depth: max_depth } }),
  findPath: (source, target) => api.get(`/graph/path`, { params: { source_id: source, target_id: target } }),
  update: () => api.post('/graph/update', {})
};

export const copilotAPI = {
  query: (queryStr) => api.post('/copilot/query', { query: queryStr })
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
  getReports: (alert_id) => api.get('/reports', { params: { alert_id } }),
  getReportById: (report_id) => api.get(`/reports/${report_id}`)
};
