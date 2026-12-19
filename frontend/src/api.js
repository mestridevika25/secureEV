const API_BASE = (import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000').replace(/\/$/, '');

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers: {
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...(options.headers || {}),
      },
    });
  } catch (error) {
    if (error instanceof TypeError) {
      throw new Error(`SecureEV API is unreachable at ${API_BASE}. Start CARLA and SecureEV, then retry.`);
    }
    throw error;
  }

  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const body = await response.json();
      detail = body.detail || JSON.stringify(body);
    } catch {
      // Keep the status text.
    }
    throw new Error(detail);
  }
  return response.json();
}

export const api = {
  getSnapshot: () => request('/snapshot'),
  getHealth: () => request('/health'),
  getSummary: () => request('/reports/summary'),
  getEvaluation: () => request('/reports/evaluation'),
  getSecurityAlerts: () => request('/security/alerts?limit=50'),
  getBlockchainStatus: () => request('/blockchain/status'),
  getBlockchainAnchors: () => request('/blockchain/anchors?limit=50'),
  verifyBlockchainAnchor: (eventId) => request(`/blockchain/anchors/${encodeURIComponent(eventId)}/verify`),
  getProtectionMode: () => request('/security/protection-mode'),
  setProtectionMode: (mode) => request('/security/protection-mode', {
    method: 'PUT', body: JSON.stringify({ mode }),
  }),
  getAttacks: () => request('/history/attacks?limit=50'),
  getResponses: () => request('/history/responses?limit=50'),
  getSecurityHistory: () => request('/history/security?limit=100'),
  getRecoveryHistory: () => request('/history/recovery?limit=50'),
  getMaintenanceRecords: () => request('/maintenance/records?limit=200'),
  getMaintenanceRecord: (recordId) => request(`/maintenance/records/${encodeURIComponent(recordId)}`),
  getMaintenanceAudit: (recordId = '') => request(`/maintenance/audit?limit=200${recordId ? `&record_id=${encodeURIComponent(recordId)}` : ''}`),
  startRuntime: () => request('/runtime/start', { method: 'POST' }),
  stopRuntime: () => request('/runtime/stop', { method: 'POST' }),
  recoverRuntime: () => request('/runtime/recover', { method: 'POST' }),
  startCamera: (view = 'rear') => request(`/camera/start?view=${encodeURIComponent(view)}`, { method: 'POST' }),
  stopCamera: () => request('/camera/stop', { method: 'POST' }),
  emergencyBrake: () => request('/vehicle/emergency-brake', { method: 'POST' }),
  startAutonomous: (targetSpeedKmh = 28) => request('/vehicle/autonomous/start', { method: 'POST', body: JSON.stringify({ target_speed_kmh: targetSpeedKmh }) }),
  stopAutonomous: () => request('/vehicle/autonomous/stop', { method: 'POST' }),
  replanAutonomous: () => request('/vehicle/autonomous/replan', { method: 'POST' }),
  vehicleControl: (control) => request('/vehicle/control', {
    method: 'POST',
    body: JSON.stringify(control),
  }),
  launchAttack: (name) => request('/attacks/launch', {
    method: 'POST',
    body: JSON.stringify({ name }),
  }),
  launchAttackExecution: (attackId, parameters = {}) => request(`/attacks/${encodeURIComponent(attackId)}/executions`, {
    method: 'POST', body: JSON.stringify({ parameters }),
  }),
  getAttackCatalogue: () => request('/attacks/catalogue'),
  getAttackExecutions: () => request('/attacks/executions?limit=50'),
  getAttackExecution: (executionId) => request(`/attacks/executions/${encodeURIComponent(executionId)}`),
  stopAttackExecution: (executionId) => request(`/attacks/executions/${encodeURIComponent(executionId)}/stop`, { method: 'POST' }),
};

export function websocketUrl() {
  const url = new URL(API_BASE);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  url.pathname = '/ws/live';
  url.search = '';
  url.hash = '';
  return url.toString();
}

export function cameraMjpegUrl(cacheKey = '') {
  return `${API_BASE}/camera/mjpeg${cacheKey ? `?stream=${encodeURIComponent(cacheKey)}` : ''}`;
}

export function reportUrl(kind) {
  return `${API_BASE}/reports/export.${kind}`;
}
