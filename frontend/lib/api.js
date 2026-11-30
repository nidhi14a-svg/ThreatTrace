const API_BASE_URL = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000").replace(/\/+$/, "");

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE_URL}${path}`, options);
  const contentType = res.headers.get("content-type") || "";

  if (!contentType.includes("application/json")) {
    if (!res.ok) {
      throw new Error(`Request failed with status ${res.status}`);
    }
    return res;
  }

  const payload = await res.json();
  if (!res.ok || payload?.success === false) {
    throw new Error(payload?.message || `Request failed with status ${res.status}`);
  }

  // Handle both wrapped responses ({ success: true, data: ... }) and direct unwrapped JSON payloads
  if (payload && typeof payload === "object" && "data" in payload && payload.data !== undefined) {
    return payload.data;
  }
  return payload;
}

export async function createScan(file) {
  const formData = new FormData();
  formData.append("file", file);
  return request("/api/scans", {
    method: "POST",
    body: formData,
  });
}

export async function listScans({ limit = 50, offset = 0, status } = {}) {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (status) params.set("status", status);
  return request(`/api/scans?${params.toString()}`);
}

export async function getScan(scanId) {
  return request(`/api/scans/${encodeURIComponent(scanId)}`);
}

export async function deleteScan(scanId) {
  return request(`/api/scans/${encodeURIComponent(scanId)}`, {
    method: "DELETE",
  });
}

export async function listFindings(scanId, filters = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) {
      if (value.length > 0) params.set(key, value.join(","));
    } else {
      params.set(key, String(value));
    }
  }
  const query = params.toString();
  return request(
    `/api/scans/${encodeURIComponent(scanId)}/findings${query ? `?${query}` : ""}`
  );
}

export async function getReport(scanId, format = "json") {
  const query = format ? `?format=${encodeURIComponent(format)}` : "";
  return request(`/api/scans/${encodeURIComponent(scanId)}/report${query}`);
}

export function getReportDownloadUrl(scanId, format = "json") {
  return `${API_BASE_URL}/api/scans/${encodeURIComponent(scanId)}/report?format=${encodeURIComponent(format)}`;
}

export async function downloadReport(scanId, format = "json") {
  const query = format ? `?format=${encodeURIComponent(format)}` : "";
  const res = await fetch(`${API_BASE_URL}/api/scans/${encodeURIComponent(scanId)}/report${query}`);

  if (!res.ok) {
    let errorMsg = `Report download failed with status ${res.status}`;
    try {
      const errJson = await res.json();
      if (errJson?.message) errorMsg = errJson.message;
    } catch {
      // not JSON
    }
    throw new Error(errorMsg);
  }

  const blob = await res.blob();
  const disposition = res.headers.get("content-disposition") || "";
  let filename = `threattrace-${scanId}.${format}`;
  const match = disposition.match(/filename="?([^";]+)"?/i);
  if (match && match[1]) {
    filename = match[1].trim();
  }

  const url = window.URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.URL.revokeObjectURL(url);
  return { filename };
}
