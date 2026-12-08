/**
 * Centralised API Service for CYBER PATROL AI
 * Reads backend URL exclusively from VITE_API_BASE_URL environment variable.
 * Provides standardized error handling, timeout protection, and response validation.
 */

export const API_CONFIG = {
  baseUrl: (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, ''),
  useDemoData: import.meta.env.VITE_USE_DEMO_DATA === 'true',
  appVersion: 'v1.0.0',
};

export const ENDPOINTS = {
  health: '/health',
  systemStatus: '/system/status',
  complaints: '/complaints',
  complaintsUpload: '/complaints/upload',
  investigations: '/investigations',
  indicators: '/intelligence/indicators',
  threats: '/intelligence/threats',
  findings: '/intelligence/findings',
  agents: '/agents',
  agentsStatus: '/agents/status',
  agentsLogs: '/agents/logs',
  orchestratorStatus: '/agents/orchestrator/status',
  orchestratorRun: '/agents/orchestrator/run',
  orchestratorRuns: '/agents/orchestrator/runs',
  complaintIntelResults: '/agents/complaint-intelligence/results',
  threatResults: '/agents/threat-intelligence/results',
  threatCorrelations: '/agents/threat-intelligence/correlations',
  threatNetwork: '/agents/threat-intelligence/network',
  websiteResults: '/agents/website-investigation/results',
  websiteFindings: '/agents/website-investigation/findings',
  websiteInspect: '/agents/website-investigation/inspect',
  websiteInspections: '/agents/website-investigation/inspections',
  websiteScreenshots: '/agents/website-investigation/screenshots',
  paymentResults: '/agents/payment-intelligence/results',
  paymentCorrelations: '/agents/payment-intelligence/correlations',
  paymentFindings: '/agents/payment-intelligence/findings',
  paymentEvidence: '/agents/payment-intelligence/evidence',
  classificationResults: '/agents/classification-reporting/results',
  classificationReports: '/agents/classification-reporting/reports',
  reports: '/reports',
};

export class ApiClientError extends Error {
  constructor(message, status = 0, code = 'API_ERROR') {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

function validateResponseShape(data, expectedType) {
  if (expectedType === 'array' && !Array.isArray(data)) {
    throw new ApiClientError('Invalid API response: expected an array.', 502, 'INVALID_SCHEMA');
  }
  if (expectedType === 'object' && (data === null || typeof data !== 'object' || Array.isArray(data))) {
    throw new ApiClientError('Invalid API response: expected an object.', 502, 'INVALID_SCHEMA');
  }
  return data;
}

export async function apiRequest(endpoint, options = {}, expectedType = null) {
  if (API_CONFIG.useDemoData || !API_CONFIG.baseUrl) {
    throw new ApiClientError(
      'Backend not connected: operating in Demo Data mode.',
      0,
      'DEMO_MODE'
    );
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), options.timeoutMs || 8000);
  const isFormData = options.body instanceof FormData;

  try {
    const response = await fetch(`${API_CONFIG.baseUrl}${endpoint}`, {
      ...options,
      signal: controller.signal,
      headers: {
        ...(isFormData ? {} : { 'Content-Type': 'application/json' }),
        ...options.headers,
      },
    });

    const contentType = response.headers.get('content-type') || '';
    const payload = contentType.includes('application/json') ? await response.json() : null;

    if (!response.ok) {
      const msg =
        payload?.error?.message ||
        payload?.detail ||
        `API Error (${response.status}): ${response.statusText}`;
      const code = payload?.error?.code || `HTTP_${response.status}`;
      throw new ApiClientError(msg, response.status, code);
    }

    return expectedType ? validateResponseShape(payload, expectedType) : payload;
  } catch (err) {
    if (err instanceof ApiClientError) throw err;
    if (err?.name === 'AbortError') {
      throw new ApiClientError('Backend request timed out.', 408, 'TIMEOUT');
    }
    throw new ApiClientError(
      err?.message || 'Unable to reach FastAPI backend.',
      0,
      'NETWORK_ERROR'
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

export const cyberPatrolApi = {
  getHealth: () => apiRequest(ENDPOINTS.health, {}, 'object'),
  getSystemStatus: () => apiRequest(ENDPOINTS.systemStatus, {}, 'object'),
  listComplaints: (params = '') =>
    apiRequest(`${ENDPOINTS.complaints}${params}`, {}, 'array'),
  createComplaint: (payload) =>
    apiRequest(
      ENDPOINTS.complaints,
      { method: 'POST', body: JSON.stringify(payload) },
      'object'
    ),
  uploadComplaintsDataset: (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return apiRequest(
      ENDPOINTS.complaintsUpload,
      { method: 'POST', body: formData, timeoutMs: 20000 },
      'object'
    );
  },
  listInvestigations: (params = '') =>
    apiRequest(`${ENDPOINTS.investigations}${params}`, {}, 'array'),
  getInvestigation: (caseId) =>
    apiRequest(`${ENDPOINTS.investigations}/${encodeURIComponent(caseId)}`, {}, 'object'),
  listIndicators: () => apiRequest(ENDPOINTS.indicators, {}, 'array'),
  listThreats: () => apiRequest(ENDPOINTS.threats, {}, 'array'),
  listFindings: () => apiRequest(ENDPOINTS.findings, {}, 'array'),
  listAgents: () => apiRequest(ENDPOINTS.agents, {}, 'array'),
  getAgentsStatus: () => apiRequest(ENDPOINTS.agentsStatus, {}, 'array'),
  getAgentLogs: () => apiRequest(ENDPOINTS.agentsLogs, {}, 'array'),
  getOrchestratorStatus: () => apiRequest(ENDPOINTS.orchestratorStatus, {}, 'object'),
  runOrchestrator: (payload = {}) =>
    apiRequest(
      ENDPOINTS.orchestratorRun,
      { method: 'POST', body: JSON.stringify(payload), timeoutMs: 45000 },
      'object'
    ),
  listOrchestratorRuns: (params = '?limit=20') =>
    apiRequest(`${ENDPOINTS.orchestratorRuns}${params}`, {}, 'object'),
  getOrchestratorRun: (runCode) =>
    apiRequest(`${ENDPOINTS.orchestratorRuns}/${encodeURIComponent(runCode)}`, {}, 'object'),
  getComplaintIntelligenceResult: (complaintId) =>
    apiRequest(`${ENDPOINTS.complaintIntelResults}/${encodeURIComponent(complaintId)}`, {}, 'object'),
  listThreatResults: (params = '?limit=5') =>
    apiRequest(`${ENDPOINTS.threatResults}${params}`, {}, 'object'),
  listThreatCorrelations: (params = '?limit=50') =>
    apiRequest(`${ENDPOINTS.threatCorrelations}${params}`, {}, 'object'),
  getThreatNetwork: (params = '?limit=100') =>
    apiRequest(`${ENDPOINTS.threatNetwork}${params}`, {}, 'object'),
  listWebsiteResults: (params = '?limit=10') =>
    apiRequest(`${ENDPOINTS.websiteResults}${params}`, {}, 'object'),
  getWebsiteResultsForComplaint: (complaintId) =>
    apiRequest(`${ENDPOINTS.websiteResults}/${encodeURIComponent(complaintId)}`, {}, 'object'),
  listWebsiteFindings: (params = '?limit=50') =>
    apiRequest(`${ENDPOINTS.websiteFindings}${params}`, {}, 'object'),
  inspectWebsite: (payload) =>
    apiRequest(
      ENDPOINTS.websiteInspect,
      { method: 'POST', body: JSON.stringify(payload), timeoutMs: 45000 },
      'object'
    ),
  listWebsiteInspections: (params = '?limit=50') =>
    apiRequest(`${ENDPOINTS.websiteInspections}${params}`, {}, 'object'),
  getWebsiteScreenshotUrl: (evidenceCode) => {
    if (!evidenceCode) return '';
    return `${API_CONFIG.baseUrl}${ENDPOINTS.websiteScreenshots}/${encodeURIComponent(evidenceCode)}`;
  },
  listPaymentResults: (params = '?limit=10') =>
    apiRequest(`${ENDPOINTS.paymentResults}${params}`, {}, 'object'),
  listPaymentCorrelations: (params = '?limit=50') =>
    apiRequest(`${ENDPOINTS.paymentCorrelations}${params}`, {}, 'object'),
  getPaymentResultsForComplaint: (complaintId) =>
    apiRequest(`${ENDPOINTS.paymentResults}/${encodeURIComponent(complaintId)}`, {}, 'object'),
  listPaymentFindings: (params = '?limit=50') =>
    apiRequest(`${ENDPOINTS.paymentFindings}${params}`, {}, 'object'),
  listPaymentEvidence: (params = '?limit=50') =>
    apiRequest(`${ENDPOINTS.paymentEvidence}${params}`, {}, 'object'),
  verifyPaymentFinding: (findingCode, payload, analysisCode = '') => {
    const qs = analysisCode ? `?analysis_code=${encodeURIComponent(analysisCode)}` : '';
    return apiRequest(
      `${ENDPOINTS.paymentFindings}/${encodeURIComponent(findingCode)}/verify${qs}`,
      { method: 'POST', body: JSON.stringify(payload) },
      'object'
    );
  },
  listClassificationResults: (params = '?limit=5') =>
    apiRequest(`${ENDPOINTS.classificationResults}${params}`, {}, 'object'),
  getClassificationResultForTarget: (targetId) =>
    apiRequest(`${ENDPOINTS.classificationResults}/${encodeURIComponent(targetId)}`, {}, 'object'),
  getClassificationReportByCode: (reportCode) =>
    apiRequest(`${ENDPOINTS.classificationReports}/${encodeURIComponent(reportCode)}`, {}, 'object'),
  listReports: () => apiRequest(ENDPOINTS.reports, {}, 'array'),
  getReport: (reportId) =>
    apiRequest(`${ENDPOINTS.reports}/${encodeURIComponent(reportId)}`, {}, 'object'),
};
