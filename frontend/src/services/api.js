// Centralized API client communicating exclusively with CIPHERON FastAPI backend (/api/v1)
const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "") || "/api/v1";

export class ApiError extends Error {
  constructor(message, status, detail) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail || message;
  }
}

async function request(path, init) {
  const url = path.startsWith("/api/") ? path : `${API_BASE}${path}`;
  let response;
  try {
    response = await fetch(url, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers || {}),
      },
    });
  } catch {
    throw new ApiError(
      "Unable to reach the CIPHERON backend API. Ensure FastAPI is running on port 8000.",
      0,
      "Network connection failed"
    );
  }

  if (!response.ok) {
    let detail = response.statusText;
    try {
      const payload = await response.json();
      if (typeof payload.detail === "string") {
        detail = payload.detail;
      } else if (Array.isArray(payload.detail)) {
        detail = payload.detail.map((d) => d.msg || JSON.stringify(d)).join("; ");
      } else if (payload.error) {
        detail = payload.error;
      }
    } catch {
      // Keep statusText
    }
    throw new ApiError(detail, response.status, detail);
  }

  return await response.json();
}

export const cipheronApi = {
  getHealth: () => request("/health"),

  scanPrompt: (payload) =>
    request("/scan", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  scanBatch: (payload) =>
    request("/scan/batch", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  gatewayChat: (payload) =>
    request("/gateway/chat", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  executeLiveDemo: (payload) =>
    request("/demo/execute", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getDashboardStats: () => request("/dashboard/stats"),

  getLogs: (params = {}) => {
    const sp = new URLSearchParams();
    if (params.page) sp.set("page", String(params.page));
    if (params.page_size) sp.set("page_size", String(params.page_size));
    if (params.verdict && params.verdict !== "ALL") sp.set("verdict", params.verdict);
    if (params.severity && params.severity !== "ALL") sp.set("severity", params.severity);
    if (params.category && params.category !== "ALL") sp.set("category", params.category);
    if (params.q?.trim()) sp.set("q", params.q.trim());
    if (params.sort_by) sp.set("sort_by", params.sort_by);
    if (params.sort_dir) sp.set("sort_dir", params.sort_dir);
    return request(`/logs?${sp.toString()}`);
  },

  getLogDetail: (id) => request(`/logs/${encodeURIComponent(id)}`),

  deleteLog: (id) => request(`/logs/${encodeURIComponent(id)}`, { method: "DELETE" }),

  clearLogs: () => request("/logs", { method: "DELETE" }),

  runRedteam: (payload) =>
    request("/redteam/run", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getRedteamSuite: () => request("/redteam/suite"),

  runRedteamSuite: (payload) =>
    request("/redteam/suite/run", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getDatasets: () => request("/datasets"),

  runBenchmark: (payload) =>
    request("/datasets/run-benchmark", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getBenchmarkResults: (limit = 15) => request(`/benchmark/results?limit=${limit}`),

  getPolicies: () => request("/policies"),

  updatePolicy: (policyId, payload) =>
    request(`/policies/${policyId}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  activatePolicy: (policyId) =>
    request(`/policies/${policyId}/activate`, {
      method: "POST",
    }),

  getRules: () => request("/rules"),

  getProviderStatus: () => request("/provider"),

  setProvider: (provider) =>
    request("/provider", {
      method: "PUT",
      body: JSON.stringify({ provider }),
    }),

  executeRaw: async (method, fullPath, bodyObj, extraHeaders = {}) => {
    const t0 = performance.now();
    const res = await fetch(fullPath, {
      method,
      headers: { "Content-Type": "application/json", ...extraHeaders },
      ...(method !== "GET" && bodyObj !== undefined ? { body: JSON.stringify(bodyObj) } : {}),
    });
    const elapsed = (performance.now() - t0).toFixed(1);
    const text = await res.text();
    let parsed = text;
    try {
      parsed = JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      // Keep raw text
    }
    return {
      status: res.status,
      ok: res.ok,
      latencyMs: elapsed,
      body: parsed,
    };
  },
};
