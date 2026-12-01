'use client';
import { useState, useRef, useCallback, useEffect } from 'react';
import { useRouter } from 'next/navigation';
import {
  Upload, FileArchive, X, Shield, CheckCircle,
  AlertCircle, ArrowRight, Terminal, Check
} from 'lucide-react';
import { useTheme } from '@/components/ThemeContext';
import { createScan, getScan } from '@/lib/api';

const MAX_SIZE_MB = 50;
const MAX_SIZE_BYTES = MAX_SIZE_MB * 1024 * 1024;

const SCAN_STEPS = [
  'Uploading ZIP archive to ThreatTrace engine...',
  'Extracting AST syntax nodes & symbol graph...',
  'Executing parallel static rules across 5 defense domains...',
  'Synthesizing scan report & AI remediation guidance...',
];

function FileSizeBar({ size }) {
  const pct = Math.min((size / MAX_SIZE_BYTES) * 100, 100);
  const color = pct > 90 ? 'bg-red-500' : pct > 70 ? 'bg-amber-400' : 'bg-emerald-400';
  return (
    <div className="w-full space-y-1.5 mt-3 text-left">
      <div className="flex justify-between items-center text-[10px] font-mono-code text-emerald-400">
        <span className="font-bold tracking-wider">PAYLOAD SIZE QUOTA</span>
        <span className="text-emerald-300 font-medium">
          {pct.toFixed(1)}% OF {MAX_SIZE_MB}MB LIMIT
        </span>
      </div>
      <div className="w-full h-1.5 bg-emerald-950 rounded-full overflow-hidden border border-emerald-900/60">
        <div
          className={`h-full ${color} rounded-full transition-all duration-500 shadow-[0_0_8px_currentColor]`}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function ScanPage() {
  const router = useRouter();
  const inputRef = useRef(null);
  const activeRef = useRef(true);
  const [file, setFile] = useState(null);
  const [isDragging, setIsDragging] = useState(false);
  const [error, setError] = useState('');
  const [uploading, setUploading] = useState(false);
  const [scanStepIndex, setScanStepIndex] = useState(0);
  const [scanProgress, setScanProgress] = useState(0);
  const [currentPhase, setCurrentPhase] = useState('INGESTION');
  const { theme } = useTheme();
  const isLight = theme === 'light';

  // Ensure fresh, reset state whenever the page mounts or is revisited
  useEffect(() => {
    activeRef.current = true;
    setFile(null);
    setUploading(false);
    setScanProgress(0);
    setScanStepIndex(0);
    setCurrentPhase('INGESTION');
    setError('');
    if (inputRef.current) inputRef.current.value = '';

    return () => {
      activeRef.current = false;
    };
  }, []);

  const validate = (f) => {
    if (!f.name.toLowerCase().endsWith('.zip')) return 'INVALID_FILE_TYPE: Only .zip archives supported.';
    if (f.size > MAX_SIZE_BYTES) return `OVERSIZE_PAYLOAD: Max threshold is ${MAX_SIZE_MB} MB.`;
    return null;
  };

  const handleFile = useCallback((f) => {
    const err = validate(f);
    if (err) { setError(err); setFile(null); return; }
    setError('');
    setFile(f);
  }, []);

  const onDrop = useCallback((e) => {
    e.preventDefault();
    setIsDragging(false);
    const f = e.dataTransfer.files?.[0];
    if (f) handleFile(f);
  }, [handleFile]);

  const onDragOver = (e) => { e.preventDefault(); setIsDragging(true); };
  const onDragLeave = () => setIsDragging(false);

  const handleSubmit = async () => {
    if (!file || uploading) return;
    setError('');
    setUploading(true);
    setScanProgress(15);
    setScanStepIndex(0);
    setCurrentPhase('UPLOAD & INGESTION');

    try {
      let scan = await createScan(file);
      if (!activeRef.current) return;

      const scanId = scan?.scan_id;
      if (!scanId) {
        throw new Error('Backend did not return a valid scan_id.');
      }

      if (typeof window !== 'undefined') {
        try {
          sessionStorage.setItem('tt_latest_scan_id', scanId);
          sessionStorage.setItem('tt_latest_scan', JSON.stringify({
            scanId,
            projectName: scan.filename ?? file.name,
            fileSize: formatBytes(file.size),
            timestamp: scan.created_at ?? new Date().toISOString(),
          }));
        } catch (e) {
          console.error('Session storage error:', e);
        }
      }

      if (scan.status === 'pending') {
        setScanProgress(35);
        setScanStepIndex(1);
        setCurrentPhase('QUEUED (PENDING)');
      } else if (scan.status === 'processing') {
        setScanProgress(65);
        setScanStepIndex(2);
        setCurrentPhase('STATIC ANALYSIS (PROCESSING)');
      }

      while (activeRef.current && (scan.status === 'pending' || scan.status === 'processing')) {
        await new Promise((r) => setTimeout(r, 1200));
        if (!activeRef.current) return;
        scan = await getScan(scanId);
        if (!activeRef.current) return;

        if (scan.status === 'processing') {
          setScanProgress((prev) => Math.min(85, Math.max(prev + 10, 65)));
          setScanStepIndex(2);
          setCurrentPhase('STATIC ANALYSIS (PROCESSING)');
        } else if (scan.status === 'completed') {
          setScanStepIndex(3);
          setScanProgress(98);
          setCurrentPhase('SYNTHESIZING RESULTS');
        }
      }

      if (!activeRef.current) return;

      if (scan.status === 'failed') {
        setUploading(false);
        setError(scan.error || 'Scan failed on backend.');
        return;
      }

      // Scan completed: set progress to 100% and immediately trigger redirect
      setScanStepIndex(3);
      setScanProgress(100);
      setCurrentPhase('COMPLETED');

      const targetUrl = `/dashboard?scanId=${encodeURIComponent(scanId)}`;
      router.push(targetUrl);

      // Safe fallback redirect in case client router push is delayed or stalled
      setTimeout(() => {
        if (typeof window !== 'undefined' && window.location.pathname !== '/dashboard') {
          window.location.assign(targetUrl);
        }
      }, 400);

    } catch (err) {
      if (!activeRef.current) return;
      setUploading(false);
      setError(err?.message || 'Failed to communicate with backend scan service.');
    }
  };

  return (
    <div className="min-h-screen text-emerald-100 pt-24 pb-16 px-4">
      <div className="max-w-2xl mx-auto">
        <div className="text-center mb-10">
          <div className="inline-flex items-center justify-center w-14 h-14 bg-emerald-950/60 border border-emerald-500/40 rounded-2xl mb-4 shadow-[0_0_20px_rgba(34,197,94,0.2)]">
            <Terminal className="w-7 h-7 text-emerald-400" />
          </div>
          <span className="font-mono-code text-[11px] text-emerald-400 block uppercase tracking-widest mb-1 font-bold">
            {'//'} STATIC_ANALYSIS_DISPATCH
          </span>
          <h1 className="font-display text-3xl sm:text-4xl font-extrabold text-white mb-2">
            AUDIT SOURCE CODE
          </h1>
          <p className="font-mono-code text-xs text-emerald-300 max-w-md mx-auto leading-relaxed">
            Drop your project ZIP package. ThreatTrace inspects the archive against 5 cybersecurity domains using static analysis without executing uploaded application code.
          </p>
        </div>

        <div className="cyber-card rounded-2xl p-6 sm:p-8 relative">
          <div className="flex items-center justify-between font-mono-code text-[10px] text-emerald-400 border-b border-emerald-900/40 pb-3 mb-5">
            <span>[ARCHIVE_INGESTION_MODULE]</span>
            <span className="text-emerald-400 font-bold flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              SYSTEM READY
            </span>
          </div>

          {uploading ? (
            <div className="py-8 px-4 text-center font-mono-code space-y-6">
              <div className="relative w-20 h-20 mx-auto">
                <div className="w-20 h-20 rounded-full border-2 border-emerald-900/60 border-t-emerald-400 animate-spin" />
                <Terminal className="w-7 h-7 text-emerald-400 absolute inset-0 m-auto" />
              </div>

              <div>
                <div className="text-white font-display text-xl font-bold tracking-wide">
                  SCANNING REPOSITORY
                </div>
                <div className="text-emerald-300 text-xs mt-1">
                  Target: <strong className="text-white">{file?.name}</strong>
                </div>
              </div>

              <div className="space-y-2 max-w-md mx-auto">
                <div className="flex justify-between items-center text-xs text-emerald-400">
                  <span className="font-bold tracking-wider">APPROXIMATE SCAN PROGRESS (ESTIMATED)</span>
                  <span className="font-bold text-white text-sm">{scanProgress}%</span>
                </div>
                <div className="w-full h-2.5 bg-emerald-950/80 rounded-full overflow-hidden border border-emerald-500/30">
                  <div
                    className="h-full bg-gradient-to-r from-emerald-500 via-green-400 to-emerald-300 rounded-full transition-all duration-300 shadow-[0_0_15px_rgba(34,197,94,0.7)]"
                    style={{ width: `${scanProgress}%` }}
                  />
                </div>
                <div className="flex justify-between text-[10px] text-emerald-400/80 pt-1">
                  <span>PHASE: <strong className="text-emerald-300">{currentPhase}</strong></span>
                  <span>ESTIMATED DURATION: ~3-10s</span>
                </div>
              </div>

              <div className="bg-[#041006] p-4 rounded-xl border border-emerald-950 text-left text-xs space-y-2 max-w-md mx-auto">
                {SCAN_STEPS.map((step, idx) => {
                  const isDone = idx < scanStepIndex;
                  const isCurrent = idx === scanStepIndex;
                  return (
                    <div
                      key={step}
                      className={`flex items-center gap-2.5 transition-colors ${
                        isDone
                          ? 'text-emerald-400 font-medium'
                          : isCurrent
                          ? 'text-white font-bold'
                          : 'text-emerald-800'
                      }`}
                    >
                      {isDone ? (
                        <Check className="w-4 h-4 text-emerald-400 shrink-0" />
                      ) : isCurrent ? (
                        <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping shrink-0 ml-1 mr-1" />
                      ) : (
                        <span className="w-2 h-2 rounded-full bg-emerald-900 shrink-0 ml-1 mr-1" />
                      )}
                      <span className="truncate">{step}</span>
                    </div>
                  );
                })}
              </div>

              <p className="text-[11px] text-emerald-400/80 animate-pulse">
                {scanProgress >= 100 ? 'Redirecting to vulnerability dashboard...' : 'Executing static code security rules...'}
              </p>
            </div>
          ) : (
            <>
              <div
                onDrop={onDrop}
                onDragOver={onDragOver}
                onDragLeave={onDragLeave}
                onClick={() => !file && inputRef.current?.click()}
                className={`relative border-2 border-dashed rounded-xl p-10 text-center transition-all cursor-pointer font-mono-code
                  ${isDragging
                    ? 'border-emerald-400 bg-emerald-950/40 shadow-[0_0_25px_rgba(74,222,128,0.3)]'
                    : file
                    ? 'border-emerald-500/60 bg-emerald-950/20 cursor-default'
                    : isLight
                    ? 'border-emerald-300 hover:border-emerald-500 hover:bg-emerald-50/50'
                    : 'border-emerald-900/70 hover:border-emerald-500/60 hover:bg-emerald-950/20'
                  }`}
              >
                <input
                  ref={inputRef}
                  type="file"
                  accept=".zip"
                  className="hidden"
                  onChange={(e) => e.target.files?.[0] && handleFile(e.target.files[0])}
                />

                {file ? (
                  <div>
                    <div className="flex items-center justify-center w-14 h-14 bg-emerald-500/20 rounded-2xl mx-auto mb-3 border border-emerald-500/40 shadow-[0_0_15px_rgba(34,197,94,0.3)]">
                      <FileArchive className="w-7 h-7 text-emerald-400" />
                    </div>
                    <p className="text-white font-bold text-base mb-1 truncate max-w-xs mx-auto">
                      {file.name}
                    </p>
                    <p className="text-emerald-400 text-xs mb-1">
                      Payload size: <strong className="text-white">{formatBytes(file.size)}</strong>
                    </p>
                    <FileSizeBar size={file.size} />
                    <button
                      type="button"
                      onClick={(e) => { e.stopPropagation(); setFile(null); setError(''); }}
                      className="mt-4 inline-flex items-center gap-1.5 text-emerald-500 hover:text-red-400 text-xs transition-colors font-medium"
                    >
                      <X className="w-4 h-4" /> REMOVE ARCHIVE
                    </button>
                  </div>
                ) : (
                  <div>
                    <div className="flex items-center justify-center w-14 h-14 bg-emerald-950/60 border border-emerald-900/60 rounded-2xl mx-auto mb-4">
                      <Upload className="w-7 h-7 text-emerald-400" />
                    </div>
                    <p className="text-white font-semibold text-sm mb-1">
                      DROP REPOSITORY ZIP ARCHIVE OR <span className="text-emerald-400 underline decoration-emerald-500 underline-offset-4 font-bold">BROWSE</span>
                    </p>
                    <p className="text-emerald-500 text-xs mt-1">MAX LIMIT: {MAX_SIZE_MB} MB • .ZIP EXTENSION ONLY</p>
                  </div>
                )}
              </div>

              {error && (
                <div className="mt-4 flex items-center gap-2 text-red-400 font-mono-code text-xs bg-red-950/40 border border-red-500/30 rounded-xl px-4 py-3">
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  {error}
                </div>
              )}

              <div className="mt-5 grid sm:grid-cols-3 gap-3 font-mono-code text-[11px]">
                {[
                  { icon: Shield, text: 'NO CODE EXECUTION' },
                  { icon: CheckCircle, text: '5 DOMAIN EVALUATION' },
                  { icon: Terminal, text: 'AI REMEDIATION GUIDANCE' },
                ].map(({ icon: Icon, text }) => (
                  <div key={text} className="flex items-center gap-2 bg-[#041006] border border-emerald-950 rounded-xl px-3 py-2.5">
                    <Icon className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span className="text-emerald-300 font-medium">{text}</span>
                  </div>
                ))}
              </div>

              <button
                type="button"
                onClick={handleSubmit}
                disabled={!file || uploading}
                className="mt-6 w-full flex items-center justify-center gap-2 bg-gradient-to-r from-emerald-400 via-green-400 to-emerald-500 hover:from-emerald-300 hover:to-green-300
                  disabled:opacity-50 disabled:cursor-not-allowed
                  text-black font-extrabold py-4 rounded-xl transition-all shadow-[0_0_20px_rgba(34,197,94,0.4)]
                  font-mono-code text-xs tracking-wider"
              >
                DISPATCH SECURITY SCAN
                <ArrowRight className="w-4 h-4" />
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
