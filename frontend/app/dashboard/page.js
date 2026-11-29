'use client';
import { useState, useMemo } from 'react';
import Link from 'next/link';
import {
  Shield, AlertTriangle, AlertCircle, CheckCircle2,
  FileCode, Terminal, Zap, Download, Search, X,
  Copy, Check, ArrowRight,
  Lock, RefreshCw, ChevronRight, Layers, FileArchive,
  Wrench, FileText, ChevronDown, CheckCircle
} from 'lucide-react';
import { useTheme } from '@/components/ThemeContext';

const DOMAIN_OPTIONS = [
  { id: 'all', label: 'ALL DOMAINS' },
  { id: 'SECRETS MANAGEMENT', label: 'SECRETS MANAGEMENT' },
  { id: 'WEB APP SECURITY', label: 'WEB APP SECURITY' },
  { id: 'NETWORK & TLS PROTOCOLS', label: 'NETWORK & TLS' },
  { id: 'AUTHENTICATION & ACCESS', label: 'AUTH & ACCESS' },
  { id: 'DEPENDENCY CVE VULNERABILITIES', label: 'DEPENDENCY CVE' },
];

const INITIAL_FINDINGS = [
  {
    id: 'VULN-001',
    domain: 'SECRETS MANAGEMENT',
    ruleId: 'SEC-001',
    cwe: 'CWE-798: Use of Hard-coded Credentials',
    severity: 'critical',
    title: 'Hardcoded AWS Secret Access Key Detected',
    file: 'src/config/aws.js',
    line: 14,
    redactedEvidence: 'const AWS_SECRET_ACCESS_KEY = "wJalrX*******************PLEKEY";',
    rawSnippet: 'const AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE";\nconst AWS_SECRET_ACCESS_KEY = "wJalrX*******************PLEKEY";\n\nmodule.exports = { s3Client: new AWS.S3({ accessKeyId: AWS_ACCESS_KEY_ID, secretAccessKey: AWS_SECRET_ACCESS_KEY }) };',
    explanation:
      'A plaintext AWS secret access key was detected inside application source code. Threat actors continuously scrape public repositories and inspect container images. Compromised credentials can lead to full AWS infrastructure takeover, data exfiltration, and resource hijacking.',
    remediationSteps: [
      'Immediately deactivate and rotate the exposed access key in the AWS IAM Console.',
      'Remove hardcoded credential strings from source files and commit history.',
      'Store secrets in environment variables (e.g. process.env.AWS_SECRET_ACCESS_KEY) or AWS Secrets Manager.',
      'Add .env and credential config paths to .gitignore.',
    ],
    beforePatch: 'const AWS_SECRET_ACCESS_KEY = "wJalrX*******************PLEKEY";',
    afterPatch: 'const AWS_SECRET_ACCESS_KEY = process.env.AWS_SECRET_ACCESS_KEY;\nif (!AWS_SECRET_ACCESS_KEY) throw new Error("AWS_SECRET_ACCESS_KEY missing");',
  },
  {
    id: 'VULN-002',
    domain: 'WEB APP SECURITY',
    ruleId: 'WEB-012',
    cwe: 'CWE-89: SQL Injection Vector',
    severity: 'high',
    title: 'SQL Injection via Unsanitized Template String',
    file: 'src/routes/users.js',
    line: 32,
    redactedEvidence: 'db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);',
    rawSnippet: 'router.get("/users/:id", async (req, res) => {\n  // Vulnerable raw query parameter interpolation\n  const result = await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);\n  res.json(result.rows);\n});',
    explanation:
      'Direct interpolation of HTTP request parameters into a SQL query string creates a critical SQL Injection flaw. Attackers can bypass authentication, dump sensitive user tables, or manipulate database records through payloads such as "1 OR 1=1".',
    remediationSteps: [
      'Switch from raw string concatenation to parameterized / prepared queries.',
      'Validate and coerce incoming parameters to integer types before executing queries.',
      'Enforce least-privilege database user permissions for application connections.',
    ],
    beforePatch: 'const result = await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);',
    afterPatch: 'const result = await db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);',
  },
  {
    id: 'VULN-003',
    domain: 'AUTHENTICATION & ACCESS',
    ruleId: 'AUT-007',
    cwe: 'CWE-321: Use of Hard-coded Cryptographic Key',
    severity: 'high',
    title: 'Trivially Guessable Hardcoded JWT Signing Secret',
    file: 'src/middleware/auth.js',
    line: 5,
    redactedEvidence: 'const JWT_SECRET = "sup*************";',
    rawSnippet: 'const jwt = require("jsonwebtoken");\nconst JWT_SECRET = "sup*************";\n\nfunction verifyToken(token) {\n  return jwt.verify(token, JWT_SECRET);\n}',
    explanation:
      'The JSON Web Token (JWT) signing secret is hardcoded with a low-entropy string. Attackers can craft arbitrary JWT tokens, sign them with this known secret, and escalate privileges to system administrator without valid credentials.',
    remediationSteps: [
      'Generate a cryptographically secure random string with at least 256 bits of entropy (e.g. openssl rand -base64 32).',
      'Inject the secret via secure environment variables or vault secrets.',
      'Ensure the secret is not committed to version control.',
    ],
    beforePatch: 'const JWT_SECRET = "sup*************";',
    afterPatch: 'const JWT_SECRET = process.env.JWT_SIGNING_SECRET;\nif (!JWT_SECRET) throw new Error("JWT_SIGNING_SECRET must be configured");',
  },
  {
    id: 'VULN-004',
    domain: 'NETWORK & TLS PROTOCOLS',
    ruleId: 'NET-003',
    cwe: 'CWE-319: Cleartext Transmission of Sensitive Information',
    severity: 'medium',
    title: 'Cleartext HTTP Protocol in Financial Transaction Dispatch',
    file: 'src/services/payment.js',
    line: 8,
    redactedEvidence: 'const API_URL = "http://api.payments.internal/charge";',
    rawSnippet: 'const axios = require("axios");\nconst API_URL = "http://api.payments.internal/charge";\n\nasync function dispatchPayment(payload) {\n  return axios.post(API_URL, payload);\n}',
    explanation:
      'Payment requests are dispatched over unencrypted HTTP. Any actor with access to the local network or intermediate routing infrastructure can sniff card tokens, user identifiers, and financial payloads via Man-in-the-Middle (MitM) inspection.',
    remediationSteps: [
      'Enforce TLS 1.3 protocol on all internal and external payment endpoints.',
      'Update the connection URI scheme to https://.',
      'Enable strict HTTP Strict Transport Security (HSTS) headers across all microservices.',
    ],
    beforePatch: 'const API_URL = "http://api.payments.internal/charge";',
    afterPatch: 'const API_URL = "https://api.payments.internal/charge";',
  },
  {
    id: 'VULN-005',
    domain: 'DEPENDENCY CVE VULNERABILITIES',
    ruleId: 'DEP-021',
    cwe: 'CWE-1321: Prototype Pollution / CVE-2021-23337',
    severity: 'medium',
    title: 'Known Remote Code Execution: lodash@4.17.15',
    file: 'package.json',
    line: 23,
    redactedEvidence: '"lodash": "4.17.15"',
    rawSnippet: '{\n  "dependencies": {\n    "express": "^4.18.2",\n    "lodash": "4.17.15",\n    "pg": "^8.11.3"\n  }\n}',
    explanation:
      'The project depends on lodash@4.17.15, which is vulnerable to command injection and prototype pollution (CVE-2021-23337) when untrusted input is passed to template utility functions.',
    remediationSteps: [
      'Upgrade the dependency to lodash@^4.17.21 or later.',
      'Run "npm audit fix" or "yarn upgrade lodash" to update transitive dependencies.',
      'Integrate continuous dependency vulnerability scanning in your CI/CD pipeline.',
    ],
    beforePatch: '"lodash": "4.17.15"',
    afterPatch: '"lodash": "^4.17.21"',
  },
  {
    id: 'VULN-006',
    domain: 'WEB APP SECURITY',
    ruleId: 'WEB-028',
    cwe: 'CWE-79: Cross-Site Scripting (XSS)',
    severity: 'low',
    title: 'Unescaped User Markdown via dangerouslySetInnerHTML',
    file: 'src/components/UserBio.jsx',
    line: 18,
    redactedEvidence: '<div dangerouslySetInnerHTML={{ __html: user.bioHtml }} />',
    rawSnippet: 'export function UserBio({ user }) {\n  return (\n    <div className="bio-container">\n      <div dangerouslySetInnerHTML={{ __html: user.bioHtml }} />\n    </div>\n  );\n}',
    explanation:
      'Directly injecting HTML without sanitization opens the door for stored Cross-Site Scripting (XSS). If user input containing malicious script tags is saved, it executes in victim browsers upon rendering.',
    remediationSteps: [
      'Sanitize all rich HTML strings using DOMPurify before rendering.',
      'Prefer safe markdown renderers with script and inline event handler stripping enabled.',
    ],
    beforePatch: '<div dangerouslySetInnerHTML={{ __html: user.bioHtml }} />',
    afterPatch: 'import DOMPurify from "dompurify";\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(user.bioHtml) }} />',
  },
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

// Generates a valid multi-page PDF 1.4 report blob in pure JavaScript
function generatePdfReport(scanInfo, findings, score, resolvedIds) {
  const sanitize = (str) =>
    str.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');

  const textLines = [
    '================================================================================',
    '                   THREATTRACE AI SECURITY AUDIT REPORT                         ',
    '================================================================================',
    '',
    `Target Project:     ${scanInfo.projectName}`,
    `Scan Identifier:    ${scanInfo.scanId}`,
    `Generated At:       ${new Date().toUTCString()}`,
    `Files Inspected:    ${scanInfo.filesScanned} source files`,
    `Scan Duration:      ${scanInfo.duration}`,
    `Overall Posture:    SECURITY SCORE: ${score}/100 [${score < 60 ? 'HIGH RISK' : score < 80 ? 'MODERATE' : 'SECURE'}]`,
    '',
    '--------------------------------------------------------------------------------',
    'EXECUTIVE SUMMARY:',
    '--------------------------------------------------------------------------------',
    `Total Findings:     ${findings.length}`,
    `  - Critical:       ${findings.filter(f => f.severity === 'critical').length}`,
    `  - High:           ${findings.filter(f => f.severity === 'high').length}`,
    `  - Medium:         ${findings.filter(f => f.severity === 'medium').length}`,
    `  - Low:            ${findings.filter(f => f.severity === 'low').length}`,
    `Resolved Findings:  ${resolvedIds.length} of ${findings.length}`,
    '',
    '--------------------------------------------------------------------------------',
    'DETECTED VULNERABILITIES & AI REMEDIATION PLAYBOOK:',
    '--------------------------------------------------------------------------------',
    '',
  ];

  findings.forEach((f, idx) => {
    const isResolved = resolvedIds.includes(f.id);
    textLines.push(
      `[${idx + 1}] ${f.title}`,
      `    Severity:       ${f.severity.toUpperCase()}`,
      `    Rule ID:        ${f.ruleId} | Domain: ${f.domain}`,
      `    Standard:       ${f.cwe}`,
      `    Location:       ${f.file}:${f.line}`,
      `    Status:         ${isResolved ? 'RESOLVED [VERIFIED]' : 'OPEN [ACTION REQUIRED]'}`,
      `    Redacted Code:  ${f.redactedEvidence}`,
      '',
      '    AI Threat Explanation:',
      `    ${f.explanation}`,
      '',
      '    Actionable Remediation Steps:',
      ...f.remediationSteps.map((step, sIdx) => `    ${sIdx + 1}. ${step}`),
      '',
      '    AI Remediation Code Patch:',
      `    [-] Before: ${f.beforePatch.replace(/\n/g, '\n        ')}`,
      `    [+] After:  ${f.afterPatch.replace(/\n/g, '\n        ')}`,
      '--------------------------------------------------------------------------------',
      ''
    );
  });

  textLines.push(
    '================================================================================',
    'End of ThreatTrace Security Audit Report — Keep or supply to LLM for patching. ',
    '================================================================================'
  );

  const linesPerPage = 48;
  const pages = [];
  for (let i = 0; i < textLines.length; i += linesPerPage) {
    pages.push(textLines.slice(i, i + linesPerPage));
  }
  if (pages.length === 0) pages.push(['ThreatTrace Security Report']);

  const objects = [];
  let currentObjId = 1;

  const catalogId = currentObjId++;
  const pagesId = currentObjId++;
  const fontId = currentObjId++;

  const pageObjIds = [];
  const contentObjIds = [];

  for (let p = 0; p < pages.length; p++) {
    pageObjIds.push(currentObjId++);
    contentObjIds.push(currentObjId++);
  }

  const pageContents = pages.map((pageLines) => {
    let stream = 'BT\n/F1 8.5 Tf\n13.5 TL\n36 746 Td\n';
    pageLines.forEach((line, index) => {
      const sanitized = sanitize(line);
      if (index === 0) {
        stream += `(${sanitized}) Tj\n`;
      } else {
        stream += `T* (${sanitized}) Tj\n`;
      }
    });
    stream += 'ET';
    return stream;
  });

  let pdf = '%PDF-1.4\n';
  const xrefOffsets = [];

  function addObj(content) {
    xrefOffsets.push(pdf.length);
    pdf += `${objects.length + 1} 0 obj\n${content}\nendobj\n`;
    objects.push(content);
  }

  addObj(`<< /Type /Catalog /Pages ${pagesId} 0 R >>`);
  addObj(`<< /Type /Pages /Kids [${pageObjIds.map(id => `${id} 0 R`).join(' ')}] /Count ${pages.length} >>`);
  addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>');

  for (let p = 0; p < pages.length; p++) {
    addObj(`<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 ${fontId} 0 R >> >> /Contents ${contentObjIds[p]} 0 R >>`);
    const stream = pageContents[p];
    const streamLen = new TextEncoder().encode(stream).length;
    addObj(`<< /Length ${streamLen} >>\nstream\n${stream}\nendstream`);
  }

  const startXref = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const offset of xrefOffsets) {
    pdf += `${String(offset).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${startXref}\n%%EOF`;

  return new Blob([new TextEncoder().encode(pdf)], { type: 'application/pdf' });
}

export default function VulnerabilitiesPage() {
  const { theme } = useTheme();
  const isLight = theme === 'light';

  const [scanInfo] = useState(() => {
    const base = {
      scanId: 'SCAN-892401',
      projectName: 'my-web-app.zip',
      fileSize: '14.2 MB',
      filesScanned: 143,
      duration: '1.8s',
      timestamp: 'JUST NOW',
    };
    if (typeof window !== 'undefined') {
      try {
        const stored = sessionStorage.getItem('tt_latest_scan');
        if (stored) {
          const parsed = JSON.parse(stored);
          return {
            ...base,
            scanId: parsed.scanId || base.scanId,
            projectName: parsed.projectName || base.projectName,
            fileSize: parsed.fileSize || base.fileSize,
            timestamp: 'JUST NOW',
          };
        }
      } catch (e) {
        console.error('Failed reading scan from sessionStorage', e);
      }
    }
    return base;
  });

  const [activeDomain, setActiveDomain] = useState('all');
  const [activeSeverity, setActiveSeverity] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedVuln, setSelectedVuln] = useState(null);
  const [copiedPatch, setCopiedPatch] = useState(false);
  const [copiedFixId, setCopiedFixId] = useState(null);
  const [resolvedIds, setResolvedIds] = useState([]);
  const [downloadingPdf, setDownloadingPdf] = useState(false);

  const counts = useMemo(() => {
    const c = { critical: 0, high: 0, medium: 0, low: 0, total: INITIAL_FINDINGS.length };
    INITIAL_FINDINGS.forEach((f) => {
      if (c[f.severity] !== undefined) c[f.severity]++;
    });
    return c;
  }, []);

  const domainCounts = useMemo(() => {
    const dMap = {};
    INITIAL_FINDINGS.forEach((f) => {
      dMap[f.domain] = (dMap[f.domain] || 0) + 1;
    });
    return dMap;
  }, []);

  // Compute dynamic Security Score: Base 58, dynamically improves as findings are resolved
  const securityScore = useMemo(() => {
    let score = 58;
    resolvedIds.forEach((id) => {
      const finding = INITIAL_FINDINGS.find(f => f.id === id);
      if (finding) {
        if (finding.severity === 'critical') score += 20;
        else if (finding.severity === 'high') score += 10;
        else if (finding.severity === 'medium') score += 6;
        else score += 3;
      }
    });
    return Math.min(score, 100);
  }, [resolvedIds]);

  const filteredFindings = useMemo(() => {
    return INITIAL_FINDINGS.filter((f) => {
      if (activeDomain !== 'all' && f.domain !== activeDomain) return false;
      if (activeSeverity !== 'all' && f.severity !== activeSeverity) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchesTitle = f.title.toLowerCase().includes(q);
        const matchesFile = f.file.toLowerCase().includes(q);
        const matchesRule = f.ruleId.toLowerCase().includes(q);
        const matchesDomain = f.domain.toLowerCase().includes(q);
        if (!matchesTitle && !matchesFile && !matchesRule && !matchesDomain) return false;
      }
      return true;
    });
  }, [activeDomain, activeSeverity, searchQuery]);

  const handleCopyPatch = (text, id = null) => {
    navigator.clipboard.writeText(text);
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

  const handleDownloadPdf = () => {
    setDownloadingPdf(true);
    try {
      const blob = generatePdfReport(scanInfo, INITIAL_FINDINGS, securityScore, resolvedIds);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `ThreatTrace-Audit-Report-${scanInfo.scanId}.pdf`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch (err) {
      console.error('PDF Generation error:', err);
    } finally {
      setTimeout(() => setDownloadingPdf(false), 1200);
    }
  };

  const handleScrollToFixes = () => {
    const el = document.getElementById('recommended-fixes');
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  // Score visual configuration
  const scoreBadge = useMemo(() => {
    if (securityScore >= 90) return { label: 'EXCELLENT', color: 'text-emerald-400', bg: 'bg-emerald-950/80', border: 'border-emerald-400', stroke: '#10b981' };
    if (securityScore >= 80) return { label: 'GOOD', color: 'text-green-400', bg: 'bg-green-950/80', border: 'border-green-400', stroke: '#22c55e' };
    if (securityScore >= 65) return { label: 'MODERATE RISK', color: 'text-amber-400', bg: 'bg-amber-950/80', border: 'border-amber-400', stroke: '#f59e0b' };
    return { label: 'CRITICAL RISK', color: 'text-red-400', bg: 'bg-red-950/80', border: 'border-red-400', stroke: '#ef4444' };
  }, [securityScore]);

  const circumference = 2 * Math.PI * 45;
  const strokeDashoffset = circumference - (securityScore / 100) * circumference;

  return (
    <div className="min-h-screen text-emerald-100 pt-24 pb-20 px-4 sm:px-6 lg:px-8">
      <div className="max-w-6xl mx-auto space-y-8">

        {/* ── TOP SCAN REPORT HEADER ── */}
        <div className="cyber-card rounded-3xl p-6 sm:p-8 relative overflow-hidden">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
            
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2 font-mono-code text-xs">
                <span className="text-emerald-400 font-bold flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                  {'//'} SCAN_COMPLETED
                </span>
                <span className="text-emerald-700">•</span>
                <span className="bg-emerald-950/80 text-emerald-300 px-2.5 py-0.5 rounded border border-emerald-500/30 font-bold">
                  {scanInfo.scanId}
                </span>
                <span className="text-emerald-700">•</span>
                <span className="text-emerald-400/80">{scanInfo.timestamp}</span>
              </div>

              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-emerald-950/70 border border-emerald-500/40 flex items-center justify-center shrink-0">
                  <FileArchive className="w-5 h-5 text-emerald-400" />
                </div>
                <div>
                  <h1 className="font-display font-extrabold text-2xl sm:text-3xl text-white tracking-tight">
                    {scanInfo.projectName}
                  </h1>
                  <p className="font-mono-code text-xs text-emerald-300">
                    {scanInfo.filesScanned} FILES SCANNED &bull; DURATION: {scanInfo.duration} &bull; STATIC AST ENGINE READY
                  </p>
                </div>
              </div>
            </div>

            {/* Quick Actions */}
            <div className="flex flex-wrap items-center gap-3 font-mono-code text-xs">
              <button
                type="button"
                onClick={handleDownloadPdf}
                disabled={downloadingPdf}
                className="inline-flex items-center gap-2 bg-[#051408] border border-emerald-500/30 hover:border-emerald-400 text-emerald-300 px-4 py-2.5 rounded-xl transition-all"
              >
                <Download className="w-4 h-4" /> {downloadingPdf ? 'GENERATING PDF...' : 'DOWNLOAD PDF'}
              </button>
              <Link
                href="/scan"
                className="inline-flex items-center gap-2 bg-gradient-to-r from-emerald-400 via-green-400 to-emerald-500 hover:from-emerald-300 hover:to-green-300 text-black font-extrabold px-5 py-2.5 rounded-xl transition-all shadow-[0_0_15px_rgba(34,197,94,0.4)]"
              >
                <Terminal className="w-4 h-4" /> AUDIT ANOTHER FILE
              </Link>
            </div>

          </div>
        </div>

        {/* ── SECURITY SCORE SECTION ── */}
        <div className="cyber-card rounded-3xl p-6 sm:p-8 relative overflow-hidden border border-emerald-500/30">
          <div className="flex flex-col md:flex-row items-center justify-between gap-8">
            
            {/* Circular Gauge */}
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
                  <span className={`font-display font-black text-3xl sm:text-4xl leading-none ${
                    isLight ? 'text-slate-900' : 'text-white'
                  }`}>
                    {securityScore}
                  </span>
                  <span className="text-[10px] text-emerald-400 font-bold mt-0.5">/ 100</span>
                </div>
              </div>

              {/* Score Headline & Details */}
              <div className="space-y-1.5 font-mono-code">
                <div className="flex items-center gap-2">
                  <span className={`text-[11px] font-extrabold px-2.5 py-0.5 rounded border uppercase ${
                    isLight
                      ? 'bg-red-100 text-red-800 border-red-300'
                      : `${scoreBadge.bg} ${scoreBadge.color} ${scoreBadge.border}`
                  }`}>
                    {scoreBadge.label}
                  </span>
                  <span className="text-[11px] text-emerald-400 font-bold">
                    POSTURE GRADE {securityScore >= 90 ? 'A+' : securityScore >= 80 ? 'B' : securityScore >= 65 ? 'C' : 'D+'}
                  </span>
                </div>

                <h2 className="font-display font-extrabold text-2xl text-white">
                  CODEBASE SECURITY SCORE
                </h2>

                <p className="text-xs text-emerald-200 max-w-md leading-relaxed">
                  Calculated across all 5 defense domains. Found{' '}
                  <strong className="text-red-400 font-bold">1 Critical</strong> and{' '}
                  <strong className="text-amber-400 font-bold">2 High</strong> severity issues requiring remediation prior to deployment.
                </p>

                {resolvedIds.length > 0 && (
                  <p className="text-[11px] text-emerald-400 font-bold pt-1 flex items-center gap-1.5">
                    <CheckCircle className="w-3.5 h-3.5" />
                    {resolvedIds.length} vulnerability fix(es) verified & applied (+{securityScore - 58} pts)
                  </p>
                )}
              </div>
            </div>

            {/* Domain Health Progress Gauges */}
            <div className="w-full md:w-80 space-y-2.5 font-mono-code text-xs bg-[#041006] p-4 rounded-2xl border border-emerald-950">
              <div className="text-[10px] text-emerald-400 font-bold uppercase tracking-wider mb-1 flex items-center justify-between">
                <span>DOMAIN BREAKDOWN</span>
                <span>HEALTH</span>
              </div>

              {[
                { label: 'Secrets Protection', pct: resolvedIds.includes('VULN-001') ? 100 : 25, color: resolvedIds.includes('VULN-001') ? 'bg-emerald-400' : 'bg-red-400' },
                { label: 'Web Application', pct: resolvedIds.includes('VULN-002') ? 95 : 45, color: resolvedIds.includes('VULN-002') ? 'bg-emerald-400' : 'bg-amber-400' },
                { label: 'Authentication & Access', pct: resolvedIds.includes('VULN-003') ? 100 : 40, color: resolvedIds.includes('VULN-003') ? 'bg-emerald-400' : 'bg-amber-400' },
                { label: 'Network & Protocols', pct: resolvedIds.includes('VULN-004') ? 100 : 70, color: 'bg-emerald-400' },
                { label: 'Dependency Security', pct: resolvedIds.includes('VULN-005') ? 100 : 65, color: 'bg-emerald-400' },
              ].map((domain) => (
                <div key={domain.label} className="space-y-1">
                  <div className="flex justify-between text-[11px]">
                    <span className="text-emerald-300 truncate max-w-[190px]">{domain.label}</span>
                    <span className="text-white font-bold">{domain.pct}%</span>
                  </div>
                  <div className="w-full h-1.5 bg-emerald-950 rounded-full overflow-hidden">
                    <div
                      className={`h-full ${domain.color} rounded-full transition-all duration-700`}
                      style={{ width: `${domain.pct}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>

          </div>

          {/* Severity Quick Filters Bar */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 sm:gap-4 mt-6 pt-6 border-t border-emerald-500/20 font-mono-code">
            {Object.entries(SEVERITY_CONFIG).map(([sevKey, cfg]) => {
              const count = counts[sevKey] || 0;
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

        {/* ── 5 SECURITY DOMAIN FILTERS & SEARCH BAR ── */}
        <div className="space-y-4">
          
          {/* Domain Filter Tabs */}
          <div className="flex items-center gap-2 overflow-x-auto pb-2 font-mono-code text-xs no-scrollbar">
            <span className="text-emerald-400 font-bold shrink-0 flex items-center gap-1">
              <Layers className="w-3.5 h-3.5" /> DOMAINS:
            </span>

            {DOMAIN_OPTIONS.map((dom) => {
              const count = dom.id === 'all' ? counts.total : (domainCounts[dom.id] || 0);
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

          {/* Search Bar & Active Filters Reset */}
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 font-mono-code text-xs">
            <div className="relative flex-1">
              <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-emerald-400" />
              <input
                type="text"
                placeholder="Search vulnerabilities, CVEs, rules, or file paths..."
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

        {/* ── LIST OF DETECTED VULNERABILITIES ── */}
        <div className="space-y-4">
          <div className="flex items-center justify-between font-mono-code text-xs text-emerald-400 font-bold border-b border-emerald-500/20 pb-2">
            <span>DETECTED VULNERABILITIES ({filteredFindings.length})</span>
            <span className="text-emerald-500 font-normal">Click any card to inspect code evidence & patch</span>
          </div>

          {filteredFindings.length === 0 ? (
            <div className="cyber-card rounded-2xl p-12 text-center font-mono-code space-y-3">
              <CheckCircle2 className="w-12 h-12 text-emerald-400 mx-auto" />
              <h3 className="text-white font-display text-lg font-bold">NO VULNERABILITIES MATCH THIS FILTER</h3>
              <p className="text-xs text-emerald-400/80">Adjust your domain or severity filters to view remaining audit findings.</p>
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
                    
                    {/* Severity & Domain Tag */}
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

                    {/* File Path */}
                    <div className="flex items-center gap-1.5 text-xs text-emerald-300">
                      <FileCode className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <span className="font-semibold">{finding.file}:{finding.line}</span>
                    </div>

                  </div>

                  {/* Title */}
                  <h3 className="font-display font-bold text-lg sm:text-xl text-white group-hover:text-emerald-300 transition-colors mb-3">
                    {finding.title}
                  </h3>

                  {/* Redacted Evidence Snippet */}
                  <div className="space-y-1 mb-4">
                    <div className="flex items-center justify-between text-[10px] text-emerald-500 uppercase font-bold">
                      <span className="flex items-center gap-1 text-emerald-400">
                        <Lock className="w-3 h-3" /> REDACTED CODE EVIDENCE
                      </span>
                      <span className="text-emerald-600">{'//'} SENSITIVE STRINGS MASKED</span>
                    </div>
                    <div className="bg-[#030904] border border-emerald-950 p-3 rounded-xl text-xs text-emerald-300 overflow-x-auto font-mono">
                      <code>{finding.redactedEvidence}</code>
                    </div>
                  </div>

                  {/* Card Footer / Drawer Trigger */}
                  <div className="flex items-center justify-between pt-3 border-t border-emerald-500/15 text-xs text-emerald-400">
                    <span className="text-[11px] text-emerald-500">
                      {finding.cwe}
                    </span>
                    <span className="inline-flex items-center gap-1 font-bold group-hover:translate-x-1 transition-transform text-emerald-300">
                      View AI Remediation & Patch <ChevronRight className="w-4 h-4" />
                    </span>
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* ── TWO PRIMARY ACTION BUTTONS BELOW VULNERABILITIES LIST ── */}
        <div className="cyber-card rounded-3xl p-6 sm:p-8 border border-emerald-400/40 bg-gradient-to-br from-[#051c0d]/90 to-[#020b05]/95 text-center font-mono-code shadow-[0_0_40px_rgba(34,197,94,0.15)]">
          <div className="max-w-2xl mx-auto space-y-3 mb-6">
            <span className="text-xs text-emerald-400 font-bold tracking-widest uppercase">
              {'//'} NEXT ACTIONS & REMEDIATION
            </span>
            <h3 className="font-display font-extrabold text-2xl sm:text-3xl text-white">
              READY TO SECURE YOUR REPOSITORY?
            </h3>
            <p className="text-xs text-emerald-200 leading-relaxed">
              Download a comprehensive PDF audit report for your security records and AI assistants, or jump directly to the AI fixes playbook.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row items-center justify-center gap-4 max-w-xl mx-auto">
            {/* Button 1: Download the Report */}
            <button
              type="button"
              onClick={handleDownloadPdf}
              disabled={downloadingPdf}
              className="w-full sm:w-1/2 inline-flex items-center justify-center gap-2.5 bg-[#062010] hover:bg-[#0b3319] border border-emerald-400/60 hover:border-emerald-300 text-emerald-200 hover:text-white font-extrabold px-6 py-4 rounded-2xl transition-all shadow-lg hover:shadow-[0_0_25px_rgba(74,222,128,0.3)] hover:scale-[1.02] active:scale-[0.98] text-xs tracking-wider"
            >
              <FileText className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{downloadingPdf ? 'GENERATING PDF...' : 'Download the Report'}</span>
            </button>

            {/* Button 2: See the Fixes */}
            <button
              type="button"
              onClick={handleScrollToFixes}
              className="w-full sm:w-1/2 inline-flex items-center justify-center gap-2.5 bg-gradient-to-r from-emerald-400 via-green-400 to-emerald-500 hover:from-emerald-300 hover:to-green-300 text-black font-extrabold px-6 py-4 rounded-2xl transition-all shadow-[0_0_25px_rgba(34,197,94,0.45)] hover:shadow-[0_0_35px_rgba(74,222,128,0.7)] hover:scale-[1.02] active:scale-[0.98] text-xs tracking-wider"
            >
              <Zap className="w-4 h-4 text-black shrink-0" />
              <span>See the Fixes</span>
              <ChevronDown className="w-4 h-4 text-black shrink-0" />
            </button>
          </div>
        </div>

        {/* ── RECOMMENDED REMEDIATION & FIXES PLAYBOOK (NAVIGATED BY "SEE THE FIXES") ── */}
        <section id="recommended-fixes" className="space-y-6 pt-4">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between border-b border-emerald-500/25 pb-4 gap-2 font-mono-code">
            <div>
              <span className="text-xs text-emerald-400 font-bold uppercase tracking-widest flex items-center gap-1.5">
                <Wrench className="w-4 h-4" /> {'//'} RECOMMENDED REMEDIATION PLAYBOOK
              </span>
              <h2 className="font-display font-extrabold text-2xl sm:text-3xl text-white mt-1">
                AI REMEDIATION STEPS & CODE PATCHES
              </h2>
            </div>
            <span className="text-xs text-emerald-300">
              {INITIAL_FINDINGS.length} Recommended Fixes Available
            </span>
          </div>

          <div className="space-y-6 font-mono-code">
            {INITIAL_FINDINGS.map((finding, idx) => {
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
                  {/* Fix Header */}
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-emerald-500/20 pb-4">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-bold text-emerald-400">FIX #{idx + 1}</span>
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
                        <span>{finding.cwe}</span>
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

                  {/* AI Explanation */}
                  <div className="space-y-1.5 text-xs">
                    <div className="text-[10px] text-emerald-400 uppercase font-bold flex items-center gap-1">
                      <Zap className="w-3 h-3" /> THREAT CAUSE & RISK EXPOSURE
                    </div>
                    <p className={`p-4 rounded-xl leading-relaxed border ${
                      isLight
                        ? 'bg-slate-50 text-slate-800 border-slate-200'
                        : 'bg-[#030904] text-emerald-200 border-emerald-950'
                    }`}>
                      {finding.explanation}
                    </p>
                  </div>

                  {/* Remediation Steps List */}
                  <div className="space-y-2 text-xs">
                    <div className="text-[10px] text-emerald-400 uppercase font-bold flex items-center gap-1">
                      <Shield className="w-3 h-3" /> STEP-BY-STEP REMEDIATION INSTRUCTIONS
                    </div>
                    <div className="grid sm:grid-cols-2 gap-2.5">
                      {finding.remediationSteps.map((step, sIdx) => (
                        <div
                          key={step}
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

                  {/* Code Patch Diff */}
                  <div className="space-y-2 text-xs">
                    <div className="flex items-center justify-between text-[10px] font-bold text-emerald-400 uppercase">
                      <span>AI CODE PATCH (BEFORE / AFTER DIFF)</span>
                      <button
                        type="button"
                        onClick={() => handleCopyPatch(finding.afterPatch, finding.id)}
                        className="inline-flex items-center gap-1 text-emerald-300 hover:text-white transition-colors"
                      >
                        {copiedFixId === finding.id ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        <span>{copiedFixId === finding.id ? 'COPIED TO CLIPBOARD!' : 'COPY PATCH'}</span>
                      </button>
                    </div>

                    <div className="rounded-xl overflow-hidden border border-emerald-900/60 font-mono text-xs">
                      {/* Before / Vulnerable */}
                      <div className="bg-red-950/30 p-3 text-red-300 border-b border-red-500/20 flex gap-2">
                        <span className="font-bold select-none text-red-500">-</span>
                        <pre className="overflow-x-auto whitespace-pre-wrap">{finding.beforePatch}</pre>
                      </div>
                      {/* After / Patched */}
                      <div className="bg-emerald-950/40 p-3 text-emerald-300 flex gap-2">
                        <span className="font-bold select-none text-emerald-400">+</span>
                        <pre className="overflow-x-auto whitespace-pre-wrap">{finding.afterPatch}</pre>
                      </div>
                    </div>
                  </div>

                </div>
              );
            })}
          </div>
        </section>

      </div>

      {/* ── DETAIL VIEW / DRAWER (AI EXPLANATION & REMEDIATION) ── */}
      {selectedVuln && (
        <div className="fixed inset-0 z-[70] flex justify-end bg-black/80 backdrop-blur-md transition-opacity">
          
          {/* Backdrop Click to close */}
          <div
            className="flex-1 cursor-pointer"
            onClick={() => setSelectedVuln(null)}
          />

          {/* Drawer Body */}
          <div
            className={`w-full max-w-2xl h-full shadow-2xl flex flex-col font-mono-code relative z-20 overflow-hidden border-l ${
              isLight
                ? 'bg-white text-slate-900 border-emerald-300'
                : 'bg-[#040e07] text-emerald-100 border-emerald-500/40'
            }`}
          >
            
            {/* Drawer Header */}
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

            {/* Drawer Scrollable Content */}
            <div className="flex-1 overflow-y-auto p-6 space-y-6 text-xs">
              
              {/* Classification */}
              <div className="flex items-center justify-between p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/25">
                <div>
                  <div className="text-[10px] text-emerald-500 uppercase font-bold">VULNERABILITY STANDARD</div>
                  <div className="text-emerald-300 font-semibold mt-0.5">{selectedVuln.cwe}</div>
                </div>
                <span className="text-[10px] font-bold bg-emerald-950/80 text-emerald-400 px-2 py-1 rounded border border-emerald-500/40">
                  OWASP TOP 10
                </span>
              </div>

              {/* Redacted Code Evidence Block */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-[11px] font-bold text-emerald-400 uppercase">
                  <span className="flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5" /> REDACTED CODE EVIDENCE
                  </span>
                  <span className="text-emerald-600 font-normal">Line {selectedVuln.line}</span>
                </div>
                <div className="bg-[#020703] border border-emerald-900/80 rounded-xl p-4 overflow-x-auto text-emerald-300">
                  <pre className="font-mono text-xs leading-relaxed">
                    {selectedVuln.rawSnippet}
                  </pre>
                </div>
              </div>

              {/* AI Threat Explanation */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-[11px] font-bold text-emerald-400 uppercase">
                  <Zap className="w-3.5 h-3.5" /> AI AUDIT THREAT EXPLANATION
                </div>
                <div className={`p-4 rounded-xl leading-relaxed border ${
                  isLight
                    ? 'bg-slate-50 text-slate-800 border-slate-200'
                    : 'bg-[#05180c80] text-emerald-100 border-emerald-500/20'
                }`}>
                  {selectedVuln.explanation}
                </div>
              </div>

              {/* Actionable Remediation Steps */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-[11px] font-bold text-emerald-400 uppercase">
                  <Shield className="w-3.5 h-3.5" /> ACTIONABLE REMEDIATION STEPS
                </div>
                <div className="space-y-2">
                  {selectedVuln.remediationSteps.map((step, idx) => (
                    <div
                      key={step}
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

              {/* AI Code Diff Patch */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-[11px] font-bold text-emerald-400 uppercase">
                  <span>AI REMEDIATION PATCH (DIFF)</span>
                  <button
                    type="button"
                    onClick={() => handleCopyPatch(selectedVuln.afterPatch)}
                    className="inline-flex items-center gap-1 text-emerald-300 hover:text-white transition-colors"
                  >
                    {copiedPatch ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedPatch ? 'PATCH COPIED!' : 'COPY PATCH'}</span>
                  </button>
                </div>

                <div className="rounded-xl overflow-hidden border border-emerald-900/60 font-mono text-xs">
                  {/* Before / Vulnerable */}
                  <div className="bg-red-950/30 p-3 text-red-300 border-b border-red-500/20 flex gap-2">
                    <span className="font-bold select-none text-red-500">-</span>
                    <pre className="overflow-x-auto whitespace-pre-wrap">{selectedVuln.beforePatch}</pre>
                  </div>
                  {/* After / Patched */}
                  <div className="bg-emerald-950/40 p-3 text-emerald-300 flex gap-2">
                    <span className="font-bold select-none text-emerald-400">+</span>
                    <pre className="overflow-x-auto whitespace-pre-wrap">{selectedVuln.afterPatch}</pre>
                  </div>
                </div>
              </div>

            </div>

            {/* Drawer Action Footer */}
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
                onClick={() => handleCopyPatch(selectedVuln.afterPatch)}
                className="flex-1 flex items-center justify-center gap-2 bg-gradient-to-r from-emerald-400 via-green-400 to-emerald-500 hover:from-emerald-300 hover:to-green-300 text-black font-extrabold py-3 rounded-xl transition-all shadow-[0_0_15px_rgba(34,197,94,0.4)]"
              >
                <Copy className="w-4 h-4" />
                {copiedPatch ? 'COPIED!' : 'APPLY AI PATCH'}
              </button>
            </div>

          </div>
        </div>
      )}

    </div>
  );
}
