'use client';
import { useState, useMemo, useEffect, useCallback } from 'react';
import Link from 'next/link';
import {
  Shield, CheckCircle2, FileCode, Terminal, Zap, Download,
  Search, X, Copy, Check, Lock, RefreshCw, ChevronRight,
  Layers, FileArchive, Wrench, FileText, ChevronDown, CheckCircle, Trash2
} from 'lucide-react';
import { useTheme } from '@/components/ThemeContext';
import {
  listScans,
  getScan,
  deleteScan,
  listFindings,
  getReport,
  getReportDownloadUrl,
} from '@/lib/api';

const DOMAIN_OPTIONS = [
  { id: 'all', label: 'ALL DOMAINS' },
  { id: 'SECRETS MANAGEMENT', label: 'SECRETS MANAGEMENT' },
  { id: 'WEB APP SECURITY', label: 'WEB APP SECURITY' },
  { id: 'NETWORK & TLS PROTOCOLS', label: 'NETWORK & TLS' },
  { id: 'AUTHENTICATION & ACCESS', label: 'AUTH & ACCESS' },
  { id: 'DEPENDENCY CVE VULNERABILITIES', label: 'DEPENDENCY CVE' },
];

const SEVERITY_CONFIG = {
  critical: {
    label: 'CRITICAL',
    darkColor: 'text-red-400',
    lightColor: 'text-red-700',
    darkBg: 'bg-red-950/40',
    lightBg: 'bg-red-100',
    darkBorder: 'border-red-500/40',
    lightBorder: 'border-red-300',
  },
  high: {
    label: 'HIGH',
    darkColor: 'text-amber-400',
    lightColor: 'text-amber-700',
    darkBg: 'bg-amber-950/40',
    lightBg: 'bg-amber-100',
    darkBorder: 'border-amber-500/40',
    lightBorder: 'border-amber-300',
  },
  medium: {
    label: 'MEDIUM',
    darkColor: 'text-emerald-400',
    lightColor: 'text-emerald-700',
    darkBg: 'bg-emerald-950/40',
    lightBg: 'bg-emerald-100',
    darkBorder: 'border-emerald-500/40',
    lightBorder: 'border-emerald-300',
  },
  low: {
    label: 'LOW',
    darkColor: 'text-cyan-400',
    lightColor: 'text-cyan-700',
    darkBg: 'bg-cyan-950/40',
    lightBg: 'bg-cyan-100',
    darkBorder: 'border-cyan-500/40',
    lightBorder: 'border-cyan-300',
  },
};

function normalizeFinding(raw, index = 0) {
  const sev = String(raw?.severity ?? 'low').toLowerCase();
  const safeSeverity = SEVERITY_CONFIG[sev] ? sev : 'low';
  const lineVal = raw?.line !== null && raw?.line !== undefined ? raw.line : 'N/A';
  const evidenceText = raw?.evidence ?? 'No code snippet available.';
  const explanationText = raw?.explanation ?? 'No threat explanation provided for this finding.';
  const recommendationText = raw?.recommendation ?? 'Review and remediate according to security guidelines.';
  const remediationSteps = Array.isArray(raw?.remediationSteps) && raw.remediationSteps.length > 0
    ? raw.remediationSteps
    : [recommendationText];

  return {
    id: raw?.id ?? `FINDING-${index + 1}`,
    domain: raw?.domain_display ?? raw?.domain ?? 'N/A',
    ruleId: raw?.ruleId ?? raw?.rule_id ?? 'N/A',
    cwe: raw?.cwe ?? 'N/A',
    severity: safeSeverity,
    title: raw?.title ?? 'Untitled finding',
    file: raw?.file ?? 'unknown',
    line: lineVal,
    redactedEvidence: evidenceText,
    rawSnippet: evidenceText,
    explanation: explanationText,
    remediationSteps,
    beforePatch: raw?.beforePatch ?? evidenceText,
    afterPatch: raw?.afterPatch ?? recommendationText,
  };
}

export default function VulnerabilitiesPage() {
  const { theme } = useTheme();
  const isLight = theme === 'light';

  const [scanId, setScanId] = useState(null);
  const [recentScans, setRecentScans] = useState([]);
  const [scanMeta, setScanMeta] = useState(null);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [activeDomain, setActiveDomain] = useState('all');
  const [activeSeverity, setActiveSeverity] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedVuln, setSelectedVuln] = useState(null);
  const [copiedPatch, setCopiedPatch] = useState(false);
  const [copiedFixId, setCopiedFixId] = useState(null);
  const [resolvedIds, setResolvedIds] = useState([]);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [deletingScan, setDeletingScan] = useState(false);

  const loadScanData = useCallback(async (targetScanId) => {
    setLoading(true);
    setError('');
    try {
      const listRes = await listScans({ limit: 20, offset: 0 });
      const scans = Array.isArray(listRes?.scans) ? listRes.scans : [];
      setRecentScans(scans);

      let activeId = targetScanId;
      if (!activeId && typeof window !== 'undefined') {
        const params = new URLSearchParams(window.location.search);
        activeId = params.get('scanId') || sessionStorage.getItem('tt_latest_scan_id') || scans[0]?.scan_id || null;
      }

      if (!activeId) {
        setScanId(null);
        setScanMeta(null);
        setFindings([]);
        setLoading(false);
        return;
      }

      setScanId(activeId);
      if (typeof window !== 'undefined') {
        sessionStorage.setItem('tt_latest_scan_id', activeId);
      }

      const [scanDetails, findingsRes] = await Promise.all([
        getScan(activeId),
        listFindings(activeId),
      ]);

      setScanMeta(scanDetails ?? null);
      const rawList = Array.isArray(findingsRes?.findings) ? findingsRes.findings : [];
      setFindings(rawList.map((item, idx) => normalizeFinding(item, idx)));
    } catch (err) {
      setError(err?.message || 'Failed to load scan results from backend.');
      setFindings([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadScanData(null);
  }, [loadScanData]);

  const counts = useMemo(() => {
    const sevCounts = scanMeta?.severity_counts && typeof scanMeta.severity_counts === 'object'
      ? scanMeta.severity_counts
      : {};
    const c = {
      critical: sevCounts.critical ?? findings.filter((f) => f.severity === 'critical').length,
      high: sevCounts.high ?? findings.filter((f) => f.severity === 'high').length,
      medium: sevCounts.medium ?? findings.filter((f) => f.severity === 'medium').length,
      low: sevCounts.low ?? findings.filter((f) => f.severity === 'low').length,
      total: scanMeta?.finding_count ?? findings.length,
    };
    return c;
  }, [scanMeta, findings]);

  const domainCounts = useMemo(() => {
    const dMap = {};
    findings.forEach((f) => {
      const key = String(f.domain ?? 'N/A').toUpperCase();
      dMap[key] = (dMap[key] || 0) + 1;
    });
    return dMap;
  }, [findings]);

  const rawScore = scanMeta?.security_score;
  const hasNumericScore = typeof rawScore === 'number' && !Number.isNaN(rawScore);

  const securityScore = useMemo(() => {
    if (!hasNumericScore) return null;
    let bonus = 0;
    resolvedIds.forEach((id) => {
      const finding = findings.find((f) => f.id === id);
      if (finding) {
        if (finding.severity === 'critical') bonus += 20;
        else if (finding.severity === 'high') bonus += 10;
        else if (finding.severity === 'medium') bonus += 6;
        else bonus += 3;
      }
    });
    return Math.min(rawScore + bonus, 100);
  }, [hasNumericScore, rawScore, resolvedIds, findings]);

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      if (activeDomain !== 'all' && String(f.domain).toUpperCase() !== activeDomain) return false;
      if (activeSeverity !== 'all' && f.severity !== activeSeverity) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchesTitle = String(f.title ?? '').toLowerCase().includes(q);
        const matchesFile = String(f.file ?? '').toLowerCase().includes(q);
        const matchesRule = String(f.ruleId ?? '').toLowerCase().includes(q);
        const matchesDomain = String(f.domain ?? '').toLowerCase().includes(q);
        if (!matchesTitle && !matchesFile && !matchesRule && !matchesDomain) return false;
      }
      return true;
    });
  }, [findings, activeDomain, activeSeverity, searchQuery]);

  const handleCopyPatch = (text, id = null) => {
    navigator.clipboard.writeText(text ?? '');
    if (id) {
      setCopiedFixId(id);
      setTimeout(() => setCopiedFixId(null), 2000);
    } else {
      setCopiedPatch(true);
      setTimeout(() => setCopiedPatch(false), 2000);
    }
  };

  const toggleResolved = (id) => {
    setResolvedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleDownloadReport = async () => {
    if (!scanId || downloadingPdf) return;
    setDownloadingPdf(true);
    try {
      const reportData = await getReport(scanId, 'json');
      const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `ThreatTrace-Report-${scanId}.json`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch (err) {
      window.open(getReportDownloadUrl(scanId, 'json'), '_blank', 'noopener,noreferrer');
    } finally {
      setTimeout(() => setDownloadingPdf(false), 800);
    }
  };

  const handleDeleteCurrentScan = async () => {
    if (!scanId || deletingScan) return;
    setDeletingScan(true);
    try {
      await deleteScan(scanId);
      if (typeof window !== 'undefined') {
        sessionStorage.removeItem('tt_latest_scan_id');
      }
      await loadScanData(null);
    } catch (err) {
      setError(err?.message || 'Failed to delete scan.');
    } finally {
      setDeletingScan(false);
    }
  };

  const handleScrollToFixes = () => {
    const el = document.getElementById('recommended-fixes');
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  const scoreBadge = useMemo(() => {
    if (securityScore === null) {
      return { label: 'PENDING', color: 'text-emerald-400', bg: 'bg-emerald-950/80', border: 'border-emerald-500/40', stroke: '#10b981' };
    }
    if (securityScore >= 90) return { label: 'EXCELLENT', color: 'text-emerald-400', bg: 'bg-emerald-950/80', border: 'border-emerald-400', stroke: '#10b981' };
    if (securityScore >= 80) return { label: 'GOOD', color: 'text-green-400', bg: 'bg-green-950/80', border: 'border-green-400', stroke: '#22c55e' };
    if (securityScore >= 65) return { label: 'MODERATE RISK', color: 'text-amber-400', bg: 'bg-amber-950/80', border: 'border-amber-400', stroke: '#f59e0b' };
    return { label: 'CRITICAL RISK', color: 'text-red-400', bg: 'bg-red-950/80', border: 'border-red-400', stroke: '#ef4444' };
  }, [securityScore]);

  const circumference = 2 * Math.PI * 45;
  const strokeDashoffset = circumference - ((securityScore ?? 0) / 100) * circumference;

  const projectName = scanMeta?.filename ?? 'N/A';
  const filesScannedDisplay = scanMeta?.files_scanned ?? 'N/A';
  const durationDisplay =
    scanMeta?.duration_seconds !== null && scanMeta?.duration_seconds !== undefined
      ? `${scanMeta.duration_seconds}s`
      : 'Pending';
  const statusDisplay = String(scanMeta?.status ?? 'pending').toUpperCase();

  return (
    <div className="min-h-screen text-emerald-100 pt-24 pb-20 px-4 sm:px-6 lg:px-8">
      <div className="max-w-6xl mx-auto space-y-8">

        {error && (
          <div className="cyber-card rounded-2xl p-4 border border-red-500/40 bg-red-950/30 font-mono-code text-xs text-red-300 flex items-center justify-between gap-4">
            <span>{error}</span>
            <button
              type="button"
              onClick={() => loadScanData(scanId)}
              className="px-3 py-1.5 rounded-lg bg-red-500/20 border border-red-400/40 text-red-200 font-bold shrink-0"
            >
              RETRY
            </button>
          </div>
        )}

        <div className="cyber-card rounded-3xl p-6 sm:p-8 relative overflow-hidden">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2 font-mono-code text-xs">
                <span className="text-emerald-400 font-bold flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                  {'//'} SCAN_{statusDisplay}
                </span>
                <span className="text-emerald-700">•</span>
                <span className="bg-emerald-950/80 text-emerald-300 px-2.5 py-0.5 rounded border border-emerald-500/30 font-bold">
                  {scanId ?? 'N/A'}
                </span>
                {recentScans.length > 1 && (
                  <select
                    aria-label="Select scan"
                    value={scanId ?? ''}
                    onChange={(e) => loadScanData(e.target.value)}
                    className="bg-[#030e06] border border-emerald-500/30 rounded px-2 py-0.5 text-xs text-emerald-200 outline-none"
                  >
                    {recentScans.map((s) => (
                      <option key={s.scan_id} value={s.scan_id}>
                        {s.filename ?? s.scan_id} ({s.status})
                      </option>
                    ))}
                  </select>
                )}
              </div>

              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-emerald-950/70 border border-emerald-500/40 flex items-center justify-center shrink-0">
                  <FileArchive className="w-5 h-5 text-emerald-400" />
                </div>
                <div>
                  <h1 className="font-display font-extrabold text-2xl sm:text-3xl text-white tracking-tight">
                    {loading ? 'LOADING SCAN...' : projectName}
                  </h1>
                  <p className="font-mono-code text-xs text-emerald-300">
                    FILES SCANNED: {filesScannedDisplay} • DURATION: {durationDisplay} • COVERAGE: {scanMeta?.scanner_coverage ?? 'Pending'}
                  </p>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 font-mono-code text-xs">
              <button
                type="button"
                onClick={handleDownloadReport}
                disabled={!scanId || downloadingPdf}
                className="inline-flex items-center gap-2 bg-[#051408] border border-emerald-500/30 hover:border-emerald-400 disabled:opacity-50 text-emerald-300 px-4 py-2.5 rounded-xl transition-all"
              >
                <Download className="w-4 h-4" /> {downloadingPdf ? 'EXPORTING...' : 'DOWNLOAD REPORT'}
              </button>
              {scanId && (
                <button
                  type="button"
                  onClick={handleDeleteCurrentScan}
                  disabled={deletingScan}
                  className="inline-flex items-center gap-2 bg-red-950/40 border border-red-500/30 hover:border-red-400 disabled:opacity-50 text-red-300 px-4 py-2.5 rounded-xl transition-all"
                >
                  <Trash2 className="w-4 h-4" /> {deletingScan ? 'DELETING...' : 'DELETE SCAN'}
                </button>
              )}
              <Link
                href="/scan"
                className="inline-flex items-center gap-2 bg-gradient-to-r from-emerald-400 via-green-400 to-emerald-500 hover:from-emerald-300 hover:to-green-300 text-black font-extrabold px-5 py-2.5 rounded-xl transition-all shadow-[0_0_15px_rgba(34,197,94,0.4)]"
              >
                <Terminal className="w-4 h-4" /> AUDIT ANOTHER FILE
              </Link>
            </div>
          </div>
        </div>

        <div className="cyber-card rounded-3xl p-6 sm:p-8 relative overflow-hidden border border-emerald-500/30">
          <div className="flex flex-col md:flex-row items-center justify-between gap-8">
            <div className="flex items-center gap-6">
              <div className="relative w-32 h-32 flex items-center justify-center shrink-0">
                <svg className="w-full h-full transform -rotate-90" viewBox="0 0 100 100">
                  <circle
                    cx="50"
                    cy="50"
                    r="45"
                    stroke={isLight ? '#e2e8f0' : '#082012'}
                    strokeWidth="8"
                    fill="transparent"
                  />
                  <circle
                    cx="50"
                    cy="50"
                    r="45"
                    stroke={scoreBadge.stroke}
                    strokeWidth="8"
                    strokeDasharray={circumference}
                    strokeDashoffset={strokeDashoffset}
                    strokeLinecap="round"
                    fill="transparent"
                    className="transition-all duration-1000 ease-out"
                  />
                </svg>

                <div className="absolute inset-0 flex flex-col items-center justify-center font-mono-code text-center">
                  <span className={`font-display font-black text-2xl sm:text-3xl leading-none ${
                    isLight ? 'text-slate-900' : 'text-white'
                  }`}>
                    {securityScore !== null ? securityScore : 'Pending'}
                  </span>
                  {securityScore !== null && (
                    <span className="text-[10px] text-emerald-400 font-bold mt-0.5">/ 100</span>
                  )}
                </div>
              </div>

              <div className="space-y-1.5 font-mono-code">
                <div className="flex items-center gap-2">
                  <span className={`text-[11px] font-extrabold px-2.5 py-0.5 rounded border uppercase ${
                    isLight
                      ? 'bg-emerald-100 text-emerald-800 border-emerald-300'
                      : `${scoreBadge.bg} ${scoreBadge.color} ${scoreBadge.border}`
                  }`}>
                    {scoreBadge.label}
                  </span>
                  <span className="text-[11px] text-emerald-400 font-bold">
                    TOTAL FINDINGS: {counts.total}
                  </span>
                </div>

                <h2 className="font-display font-extrabold text-2xl text-white">
                  CODEBASE SECURITY SCORE
                </h2>

                <p className="text-xs text-emerald-200 max-w-md leading-relaxed">
                  {securityScore === null
                    ? 'Security score is Pending until scanner coverage completes.'
                    : `Found ${counts.critical} Critical and ${counts.high} High severity issues across scanned files.`}
                </p>

                {resolvedIds.length > 0 && hasNumericScore && (
                  <p className="text-[11px] text-emerald-400 font-bold pt-1 flex items-center gap-1.5">
                    <CheckCircle className="w-3.5 h-3.5" />
                    {resolvedIds.length} vulnerability fix(es) marked resolved (+{securityScore - rawScore} pts)
                  </p>
                )}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 sm:gap-4 mt-6 pt-6 border-t border-emerald-500/20 font-mono-code">
            {Object.entries(SEVERITY_CONFIG).map(([sevKey, cfg]) => {
              const count = counts[sevKey] ?? 0;
              const isSelected = activeSeverity === sevKey;

              return (
                <button
                  key={sevKey}
                  type="button"
                  onClick={() => setActiveSeverity(isSelected ? 'all' : sevKey)}
                  className={`cyber-card rounded-2xl p-3.5 text-left transition-all relative overflow-hidden group ${
                    isSelected
                      ? isLight
                        ? 'border-emerald-600 bg-emerald-50 ring-2 ring-emerald-500/40'
                        : 'border-emerald-400 bg-emerald-950/60 ring-2 ring-emerald-400/50'
                      : ''
                  }`}
                >
                  <div className="flex items-center justify-between mb-1.5">
                    <span className={`text-[10px] font-extrabold px-2 py-0.5 rounded border uppercase ${
                      isLight
                        ? `${cfg.lightBg} ${cfg.lightColor} ${cfg.lightBorder}`
                        : `${cfg.darkBg} ${cfg.darkColor} ${cfg.darkBorder}`
                    }`}>
                      {cfg.label}
                    </span>
                    <span className="text-[10px] text-emerald-500 font-semibold group-hover:text-emerald-300">
                      {isSelected ? 'FILTERED' : 'FILTER'}
                    </span>
                  </div>

                  <div className={`font-display text-2xl sm:text-3xl font-black ${
                    isLight ? cfg.lightColor : cfg.darkColor
                  }`}>
                    {count}
                  </div>
                  <div className="text-[10px] text-emerald-400/80 font-medium">
                    {cfg.label} Flags
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-4">
          <div className="flex items-center gap-2 overflow-x-auto pb-2 font-mono-code text-xs no-scrollbar">
            <span className="text-emerald-400 font-bold shrink-0 flex items-center gap-1">
              <Layers className="w-3.5 h-3.5" /> DOMAINS:
            </span>

            {DOMAIN_OPTIONS.map((dom) => {
              const count = dom.id === 'all' ? findings.length : (domainCounts[dom.id] || 0);
              const isActive = activeDomain === dom.id;

              return (
                <button
                  key={dom.id}
                  type="button"
                  onClick={() => setActiveDomain(dom.id)}
                  className={`shrink-0 px-3.5 py-2 rounded-xl transition-all font-bold flex items-center gap-2 border ${
                    isActive
                      ? isLight
                        ? 'bg-emerald-600 text-white border-emerald-700 shadow-sm'
                        : 'bg-emerald-400 text-black border-emerald-300 shadow-[0_0_15px_rgba(74,222,128,0.4)]'
                      : isLight
                      ? 'bg-white/80 text-slate-800 border-emerald-200 hover:bg-emerald-50'
                      : 'bg-[#041208] text-emerald-300 border-emerald-950 hover:border-emerald-500/40 hover:text-white'
                  }`}
                >
                  <span>{dom.label}</span>
                  <span className={`text-[10px] px-1.5 py-0.2 rounded-full font-extrabold ${
                    isActive
                      ? isLight ? 'bg-emerald-800 text-white' : 'bg-black text-emerald-400'
                      : isLight ? 'bg-slate-100 text-slate-700' : 'bg-emerald-950 text-emerald-400'
                  }`}>
                    {count}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 font-mono-code text-xs">
            <div className="relative flex-1">
              <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-emerald-400" />
              <input
                type="text"
                placeholder="Search vulnerabilities, rules, domains, or file paths..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full bg-[#030e06] border border-emerald-500/30 focus:border-emerald-400 rounded-xl pl-10 pr-4 py-2.5 text-xs text-white placeholder-emerald-600 outline-none transition-all"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-emerald-500 hover:text-white"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            {(activeDomain !== 'all' || activeSeverity !== 'all' || searchQuery) && (
              <button
                type="button"
                onClick={() => {
                  setActiveDomain('all');
                  setActiveSeverity('all');
                  setSearchQuery('');
                }}
                className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl text-emerald-400 hover:text-white bg-emerald-950/60 border border-emerald-500/30 transition-colors"
              >
                <RefreshCw className="w-3.5 h-3.5" /> RESET FILTERS
              </button>
            )}
          </div>
        </div>

        <div className="space-y-4">
          <div className="flex items-center justify-between font-mono-code text-xs text-emerald-400 font-bold border-b border-emerald-500/20 pb-2">
            <span>DETECTED VULNERABILITIES ({filteredFindings.length})</span>
            <span className="text-emerald-500 font-normal">Click any card to inspect code evidence & remediation</span>
          </div>

          {loading ? (
            <div className="cyber-card rounded-2xl p-12 text-center font-mono-code text-xs text-emerald-400">
              Loading findings from backend...
            </div>
          ) : filteredFindings.length === 0 ? (
            <div className="cyber-card rounded-2xl p-12 text-center font-mono-code space-y-3">
              <CheckCircle2 className="w-12 h-12 text-emerald-400 mx-auto" />
              <h3 className="text-white font-display text-lg font-bold">NO VULNERABILITIES FOUND OR MATCHING FILTER</h3>
              <p className="text-xs text-emerald-400/80">Upload a scan archive or adjust active filters to view findings.</p>
            </div>
          ) : (
            filteredFindings.map((finding) => {
              const cfg = SEVERITY_CONFIG[finding.severity] || SEVERITY_CONFIG.low;
              const isResolved = resolvedIds.includes(finding.id);

              return (
                <div
                  key={finding.id}
                  onClick={() => setSelectedVuln(finding)}
                  className={`cyber-card rounded-2xl p-5 sm:p-6 transition-all cursor-pointer font-mono-code border relative group hover:scale-[1.008] ${
                    isResolved
                      ? 'opacity-65 border-emerald-950 bg-emerald-950/15'
                      : isLight
                      ? 'border-emerald-300 hover:border-emerald-500'
                      : 'border-emerald-500/25 hover:border-emerald-400/60'
                  }`}
                >
                  <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-3">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className={`font-bold px-2.5 py-0.5 rounded text-[10px] tracking-wider uppercase border ${
                        isLight
                          ? `${cfg.lightBg} ${cfg.lightColor} ${cfg.lightBorder}`
                          : `${cfg.darkBg} ${cfg.darkColor} ${cfg.darkBorder}`
                      }`}>
                        {cfg.label}
                      </span>
                      <span className="text-emerald-500 font-bold">[{finding.ruleId}]</span>
                      <span className="text-emerald-700">•</span>
                      <span className="text-emerald-400 font-semibold">{finding.domain}</span>
                      {isResolved && (
                        <span className="bg-emerald-500/20 text-emerald-400 border border-emerald-500/40 text-[10px] px-2 py-0.5 rounded font-bold">
                          RESOLVED
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-1.5 text-xs text-emerald-300">
                      <FileCode className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <span className="font-semibold">{finding.file}:{finding.line}</span>
                    </div>
                  </div>

                  <h3 className="font-display font-bold text-lg sm:text-xl text-white group-hover:text-emerald-300 transition-colors mb-3">
                    {finding.title}
                  </h3>

                  <div className="space-y-1 mb-4">
                    <div className="flex items-center justify-between text-[10px] text-emerald-500 uppercase font-bold">
                      <span className="flex items-center gap-1 text-emerald-400">
                        <Lock className="w-3 h-3" /> CODE EVIDENCE
                      </span>
                      <span className="text-emerald-600">{'//'} SANITIZED OUTPUT</span>
                    </div>
                    <div className="bg-[#030904] border border-emerald-950 p-3 rounded-xl text-xs text-emerald-300 overflow-x-auto font-mono">
                      <code>{finding.redactedEvidence}</code>
                    </div>
                  </div>

                  <div className="flex items-center justify-between pt-3 border-t border-emerald-500/15 text-xs text-emerald-400">
                    <span className="text-[11px] text-emerald-500">
                      CWE: {finding.cwe}
                    </span>
                    <span className="inline-flex items-center gap-1 font-bold group-hover:translate-x-1 transition-transform text-emerald-300">
                      Inspect Finding Details <ChevronRight className="w-4 h-4" />
                    </span>
                  </div>
                </div>
              );
            })
          )}
        </div>

        <div className="cyber-card rounded-3xl p-6 sm:p-8 border border-emerald-400/40 bg-gradient-to-br from-[#051c0d]/90 to-[#020b05]/95 text-center font-mono-code shadow-[0_0_40px_rgba(34,197,94,0.15)]">
          <div className="max-w-2xl mx-auto space-y-3 mb-6">
            <span className="text-xs text-emerald-400 font-bold tracking-widest uppercase">
              {'//'} NEXT ACTIONS & REMEDIATION
            </span>
            <h3 className="font-display font-extrabold text-2xl sm:text-3xl text-white">
              READY TO SECURE YOUR REPOSITORY?
            </h3>
            <p className="text-xs text-emerald-200 leading-relaxed">
              Download the scan report JSON or jump to remediation guidance for the detected findings.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row items-center justify-center gap-4 max-w-xl mx-auto">
            <button
              type="button"
              onClick={handleDownloadReport}
              disabled={!scanId || downloadingPdf}
              className="w-full sm:w-1/2 inline-flex items-center justify-center gap-2.5 bg-[#062010] hover:bg-[#0b3319] border border-emerald-400/60 hover:border-emerald-300 disabled:opacity-50 text-emerald-200 hover:text-white font-extrabold px-6 py-4 rounded-2xl transition-all text-xs tracking-wider"
            >
              <FileText className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{downloadingPdf ? 'EXPORTING...' : 'Download the Report'}</span>
            </button>

            <button
              type="button"
              onClick={handleScrollToFixes}
              className="w-full sm:w-1/2 inline-flex items-center justify-center gap-2.5 bg-gradient-to-r from-emerald-400 via-green-400 to-emerald-500 hover:from-emerald-300 hover:to-green-300 text-black font-extrabold px-6 py-4 rounded-2xl transition-all text-xs tracking-wider"
            >
              <Zap className="w-4 h-4 text-black shrink-0" />
              <span>See the Fixes</span>
              <ChevronDown className="w-4 h-4 text-black shrink-0" />
            </button>
          </div>
        </div>

        <section id="recommended-fixes" className="space-y-6 pt-4">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between border-b border-emerald-500/25 pb-4 gap-2 font-mono-code">
            <div>
              <span className="text-xs text-emerald-400 font-bold uppercase tracking-widest flex items-center gap-1.5">
                <Wrench className="w-4 h-4" /> {'//'} RECOMMENDED REMEDIATION PLAYBOOK
              </span>
              <h2 className="font-display font-extrabold text-2xl sm:text-3xl text-white mt-1">
                REMEDIATION STEPS & GUIDANCE
              </h2>
            </div>
            <span className="text-xs text-emerald-300">
              {findings.length} Finding(s)
            </span>
          </div>

          <div className="space-y-6 font-mono-code">
            {findings.map((finding, idx) => {
              const cfg = SEVERITY_CONFIG[finding.severity] || SEVERITY_CONFIG.low;
              const isResolved = resolvedIds.includes(finding.id);

              return (
                <div
                  key={`fix-${finding.id}`}
                  className={`cyber-card rounded-2xl p-6 sm:p-7 border relative space-y-5 transition-all ${
                    isResolved
                      ? 'border-emerald-500/40 bg-emerald-950/20'
                      : isLight
                      ? 'border-emerald-300 bg-white'
                      : 'border-emerald-500/30 bg-[#040f07]'
                  }`}
                >
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-emerald-500/20 pb-4">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-bold text-emerald-400">ITEM #{idx + 1}</span>
                        <span className="text-emerald-700">•</span>
                        <span className={`font-bold px-2 py-0.5 rounded text-[10px] uppercase border ${
                          isLight
                            ? `${cfg.lightBg} ${cfg.lightColor} ${cfg.lightBorder}`
                            : `${cfg.darkBg} ${cfg.darkColor} ${cfg.darkBorder}`
                        }`}>
                          {cfg.label}
                        </span>
                        <span className="text-emerald-500 font-bold">[{finding.ruleId}]</span>
                        <span className="text-emerald-300">• {finding.domain}</span>
                      </div>
                      <h3 className="font-display font-extrabold text-xl text-white">
                        {finding.title}
                      </h3>
                      <div className="flex items-center gap-2 text-xs text-emerald-400/80">
                        <FileCode className="w-3.5 h-3.5" />
                        <span>{finding.file}:{finding.line}</span>
                        <span className="text-emerald-700">•</span>
                        <span>CWE: {finding.cwe}</span>
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => toggleResolved(finding.id)}
                      className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-bold transition-all shrink-0 ${
                        isResolved
                          ? 'bg-emerald-500/25 text-emerald-400 border border-emerald-400 shadow-sm'
                          : 'bg-[#051408] text-emerald-300 border border-emerald-500/30 hover:border-emerald-400'
                      }`}
                    >
                      <Check className="w-3.5 h-3.5" />
                      <span>{isResolved ? 'RESOLVED' : 'MARK RESOLVED'}</span>
                    </button>
                  </div>

                  <div className="space-y-1.5 text-xs">
                    <div className="text-[10px] text-emerald-400 uppercase font-bold flex items-center gap-1">
                      <Zap className="w-3 h-3" /> THREAT EXPLANATION
                    </div>
                    <p className={`p-4 rounded-xl leading-relaxed border ${
                      isLight
                        ? 'bg-slate-50 text-slate-800 border-slate-200'
                        : 'bg-[#030904] text-emerald-200 border-emerald-950'
                    }`}>
                      {finding.explanation}
                    </p>
                  </div>

                  <div className="space-y-2 text-xs">
                    <div className="flex items-center justify-between text-[10px] font-bold text-emerald-400 uppercase">
                      <span>RECOMMENDATION</span>
                      <button
                        type="button"
                        onClick={() => handleCopyPatch(finding.remediationSteps.join('\n'), finding.id)}
                        className="inline-flex items-center gap-1 text-emerald-300 hover:text-white transition-colors"
                      >
                        {copiedFixId === finding.id ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        <span>{copiedFixId === finding.id ? 'COPIED!' : 'COPY GUIDANCE'}</span>
                      </button>
                    </div>
                    <div className="space-y-2">
                      {finding.remediationSteps.map((step, sIdx) => (
                        <div
                          key={`${finding.id}-step-${sIdx}`}
                          className={`flex items-start gap-2.5 p-3 rounded-xl border ${
                            isLight
                              ? 'bg-white border-slate-200 text-slate-800'
                              : 'bg-[#020703] border-emerald-950 text-emerald-200'
                          }`}
                        >
                          <span className="w-5 h-5 rounded-full bg-emerald-500/20 text-emerald-400 border border-emerald-500/40 flex items-center justify-center font-bold text-[10px] shrink-0">
                            {sIdx + 1}
                          </span>
                          <span className="leading-relaxed">{step}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      {selectedVuln && (
        <div className="fixed inset-0 z-[70] flex justify-end bg-black/80 backdrop-blur-md transition-opacity">
          <div className="flex-1 cursor-pointer" onClick={() => setSelectedVuln(null)} />

          <div
            className={`w-full max-w-2xl h-full shadow-2xl flex flex-col font-mono-code relative z-20 overflow-hidden border-l ${
              isLight
                ? 'bg-white text-slate-900 border-emerald-300'
                : 'bg-[#040e07] text-emerald-100 border-emerald-500/40'
            }`}
          >
            <div className={`pt-7 pb-6 px-6 sm:px-8 border-b flex items-start justify-between gap-4 ${
              isLight ? 'border-emerald-100 bg-emerald-50/70' : 'border-emerald-500/25 bg-[#030b05]'
            }`}>
              <div className="space-y-2 pr-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`px-2.5 py-0.5 rounded text-[10px] font-bold uppercase border ${
                    isLight
                      ? `${SEVERITY_CONFIG[selectedVuln.severity].lightBg} ${SEVERITY_CONFIG[selectedVuln.severity].lightColor} ${SEVERITY_CONFIG[selectedVuln.severity].lightBorder}`
                      : `${SEVERITY_CONFIG[selectedVuln.severity].darkBg} ${SEVERITY_CONFIG[selectedVuln.severity].darkColor} ${SEVERITY_CONFIG[selectedVuln.severity].darkBorder}`
                  }`}>
                    {selectedVuln.severity.toUpperCase()}
                  </span>
                  <span className="text-emerald-500 font-bold text-xs">[{selectedVuln.ruleId}]</span>
                  <span className="text-xs text-emerald-400/80">• {selectedVuln.domain}</span>
                </div>
                <h2 className={`font-display font-extrabold text-xl sm:text-2xl leading-snug break-words ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  {selectedVuln.title}
                </h2>
                <div className="flex items-center gap-2 text-xs text-emerald-500">
                  <FileCode className="w-3.5 h-3.5" />
                  <span>{selectedVuln.file}:{selectedVuln.line}</span>
                </div>
              </div>

              <button
                type="button"
                onClick={() => setSelectedVuln(null)}
                aria-label="Close detail drawer"
                className={`p-2 rounded-xl transition-colors shrink-0 ${
                  isLight ? 'hover:bg-slate-200 text-slate-700' : 'hover:bg-emerald-950 text-emerald-400 hover:text-white'
                }`}
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-6 text-xs">
              <div className="flex items-center justify-between p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/25">
                <div>
                  <div className="text-[10px] text-emerald-500 uppercase font-bold">CWE IDENTIFIER</div>
                  <div className="text-emerald-300 font-semibold mt-0.5">{selectedVuln.cwe}</div>
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between text-[11px] font-bold text-emerald-400 uppercase">
                  <span className="flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5" /> EVIDENCE
                  </span>
                  <span className="text-emerald-600 font-normal">Line {selectedVuln.line}</span>
                </div>
                <div className="bg-[#020703] border border-emerald-900/80 rounded-xl p-4 overflow-x-auto text-emerald-300">
                  <pre className="font-mono text-xs leading-relaxed">
                    {selectedVuln.rawSnippet}
                  </pre>
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-[11px] font-bold text-emerald-400 uppercase">
                  <Zap className="w-3.5 h-3.5" /> THREAT EXPLANATION
                </div>
                <div className={`p-4 rounded-xl leading-relaxed border ${
                  isLight
                    ? 'bg-slate-50 text-slate-800 border-slate-200'
                    : 'bg-[#05180c80] text-emerald-100 border-emerald-500/20'
                }`}>
                  {selectedVuln.explanation}
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-[11px] font-bold text-emerald-400 uppercase">
                  <Shield className="w-3.5 h-3.5" /> REMEDIATION GUIDANCE
                </div>
                <div className="space-y-2">
                  {selectedVuln.remediationSteps.map((step, idx) => (
                    <div
                      key={`${selectedVuln.id}-drawer-step-${idx}`}
                      className={`flex items-start gap-3 p-3 rounded-xl border ${
                        isLight
                          ? 'bg-white border-slate-200 text-slate-800'
                          : 'bg-[#030d06] border-emerald-950 text-emerald-200'
                      }`}
                    >
                      <span className="w-5 h-5 rounded-full bg-emerald-500/20 text-emerald-400 border border-emerald-500/40 flex items-center justify-center font-bold text-[10px] shrink-0">
                        {idx + 1}
                      </span>
                      <p className="leading-relaxed">{step}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className={`p-4 border-t flex items-center justify-between gap-3 ${
              isLight ? 'border-emerald-100 bg-emerald-50/50' : 'border-emerald-500/25 bg-[#030b05]'
            }`}>
              <button
                type="button"
                onClick={() => toggleResolved(selectedVuln.id)}
                className={`flex-1 flex items-center justify-center gap-2 py-3 rounded-xl font-bold transition-all ${
                  resolvedIds.includes(selectedVuln.id)
                    ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
                    : 'bg-[#051408] hover:bg-[#0a2610] text-emerald-300 border border-emerald-500/30'
                }`}
              >
                <Check className="w-4 h-4" />
                {resolvedIds.includes(selectedVuln.id) ? 'MARK AS UNRESOLVED' : 'MARK AS RESOLVED'}
              </button>

              <button
                type="button"
                onClick={() => handleCopyPatch(selectedVuln.remediationSteps.join('\n'))}
                className="flex-1 flex items-center justify-center gap-2 bg-gradient-to-r from-emerald-400 via-green-400 to-emerald-500 hover:from-emerald-300 hover:to-green-300 text-black font-extrabold py-3 rounded-xl transition-all shadow-[0_0_15px_rgba(34,197,94,0.4)]"
              >
                <Copy className="w-4 h-4" />
                {copiedPatch ? 'COPIED!' : 'COPY REMEDIATION'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
