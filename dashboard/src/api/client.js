import axios from 'axios'

const BASE = import.meta.env.VITE_API_BASE_URL || '/api/v1'

const api = axios.create({ baseURL: BASE, timeout: 15000 })

export const scanUrl = (url, includeLiveCti = false) =>
  api.post('/scans', { url, include_live_cti: includeLiveCti }).then(r => r.data)

export const getScan = (id) => api.get(`/scans/${id}`).then(r => r.data)

export const listScans = (params = {}) =>
  api.get('/scans', { params }).then(r => r.data)

export const getStats = () => api.get('/stats').then(r => r.data)

export const getReport = (id) => api.get(`/reports/${id}`).then(r => r.data)

export const downloadReport = (id, format = 'json') =>
  `${BASE}/reports/${id}/download?format=${format}`

export default api
