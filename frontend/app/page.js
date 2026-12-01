'use client';
import Link from 'next/link';
import ThreatTraceLogo from '@/components/Logo';
import {
  Shield, Zap, Terminal, AlertOctagon,
  ChevronRight, Globe, Key, Package, Sparkles, CheckCircle2,
  FileArchive, ArrowRight, Activity, Cpu, Lock
} from 'lucide-react';

const domains = [
  {
    icon: Key,
    code: 'DOMAIN_01',
    title: 'SECRETS MANAGEMENT',
    desc: 'Deep AST pattern matching detects API tokens, AWS keys, private credentials, database passwords, and exposed .env files.',
  },
  {
    icon: Globe,
    code: 'DOMAIN_02',
    title: 'WEB APP SECURITY',
    desc: 'Audits for SQL injection vectors, Cross-Site Scripting (XSS), command execution, and insecure deserialization hazards.',
  },
  {
    icon: Shield,
    code: 'DOMAIN_03',
    title: 'NETWORK & TLS PROTOCOLS',
    desc: 'Verifies encrypted communications, uncovers plain HTTP endpoints, and flags weak or outdated TLS/SSL protocols.',
  },
  {
    icon: Lock,
    code: 'DOMAIN_04',
    title: 'AUTHENTICATION & ACCESS',
    desc: 'Identifies fragile session logic, hardcoded JWT secrets, broken role-based access control (RBAC), and authorization flaws.',
  },
  {
    icon: Package,
    code: 'DOMAIN_05',
    title: 'DEPENDENCY CVE VULNERABILITIES',
    desc: 'Cross-checks manifest files and package lockfiles against live National Vulnerability Databases (NVD) for known CVEs.',
  },
  {
    icon: Zap,
    code: 'REMEDIATION',
    title: 'AI REMEDIATION GUIDANCE',
    desc: 'Translates dense scanner outputs into plain-English explanations with actionable remediation steps and guidance.',
  },
];

const threats = [
  {
    code: 'ATTACK_VECT_01',
    title: 'Data Breaches & Credential Leaks',
    desc: 'Accidentally pushed secrets give attackers instant keys to production databases, cloud buckets, and API infrastructure.',
  },
  {
    code: 'ATTACK_VECT_02',
    title: 'Privilege Escalation Takeovers',
    desc: 'Missing authorization checks permit normal authenticated accounts to trigger root administrative workflows.',
  },
  {
    code: 'ATTACK_VECT_03',
    title: 'Remote Code Execution (RCE)',
    desc: 'Unsanitized input interpolation creates exploitable terminal execution paths in server logic and database queries.',
  },
  {
    code: 'ATTACK_VECT_04',
    title: 'Supply-Chain Dependency Exploits',
    desc: 'Known vulnerable libraries in package lockfiles act as backdoors directly into your production runtime systems.',
  },
];

const pipelineSteps = [
  { label: 'ZIP Ingestion', detail: 'Zero code execution unpack' },
  { label: 'AST Syntax Tree', detail: 'Symbolic pattern tracing' },
  { label: '5-Domain Scan', detail: 'Secrets, OWASP, TLS, Auth, CVE' },
  { label: 'AI Remediation', detail: 'Actionable guidance synthesis' },
];

export default function Home() {
  return (
    <div className="min-h-screen text-emerald-50 overflow-x-hidden pt-24 pb-16">

      {/* Marquee Ticker */}
      <div className="w-full border-y border-emerald-500/25 bg-[#05180cb3] backdrop-blur-md py-2.5 overflow-hidden font-mono-code text-xs text-emerald-300 tracking-wider">
        <div className="animate-ticker flex whitespace-nowrap gap-12 font-medium">
          <span className="text-emerald-400 font-bold">{'//'} STATUS: OPERATIONAL</span>
          <span>• 24-HOUR STATIC VULNERABILITY AUDIT</span>
          <span>• SECRETS SCANNING // ZERO LEAKS TOLERANCE</span>
          <span>• OWASP TOP 10 WEB THREAT DETECTION</span>
          <span>• DEPENDENCY CVE ANALYSIS ACTIVE</span>
          <span>• AI REMEDIATION ASSISTANT ONLINE</span>
          <span className="text-emerald-400 font-bold">{'//'} STATUS: OPERATIONAL</span>
          <span>• 24-HOUR STATIC VULNERABILITY AUDIT</span>
        </div>
      </div>

      {/* ── HERO SECTION (CENTERED & BALANCED LAYOUT) ── */}
      <section className="relative px-4 sm:px-6 lg:px-8 pt-16 pb-20 max-w-5xl mx-auto text-center">
        
        {/* Cyber Pill Tag */}
        <div className="inline-flex items-center gap-2 px-4 py-1.5 rounded-full border border-emerald-400/40 bg-emerald-950/70 text-emerald-300 text-xs font-mono-code font-bold mb-8 shadow-[0_0_20px_rgba(34,197,94,0.15)]">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
          <span>{'//'} NEXT-GEN AI SECURITY ENGINE</span>
        </div>

        {/* Main Title */}
        <div className="space-y-2 mb-6">
          <h1 className="font-display text-4xl sm:text-6xl lg:text-7xl font-black text-white leading-tight tracking-tight">
            NEVER SHIP
          </h1>
          <div className="font-display text-3xl sm:text-5xl lg:text-6xl font-black text-emerald-400 tracking-tight leading-tight">
            VULNERABILITIES.
          </div>
        </div>

        {/* Description */}
        <p className="text-emerald-100 text-base sm:text-lg max-w-2xl mx-auto font-mono-code leading-relaxed bg-[#05180c80] p-5 rounded-2xl border border-emerald-500/20 backdrop-blur-sm mb-8">
          Upload your raw source code as a ZIP archive. ThreatTrace intercepts vulnerabilities across{' '}
          <strong className="text-emerald-300 font-bold">5 cybersecurity domains</strong> using{' '}
          <span className="text-emerald-300 font-semibold">static analysis without executing uploaded application code</span> and provides instant actionable AI remediation guidance.
        </p>

        {/* Primary Call To Action Button (Audit Code) */}
        <div className="flex flex-col sm:flex-row items-center justify-center gap-4 mb-14 font-mono-code">
          <Link
            href="/scan"
            className="w-full sm:w-auto inline-flex items-center justify-center gap-3 bg-gradient-to-r from-emerald-400 via-green-400 to-emerald-500 hover:from-emerald-300 hover:to-green-300 text-black font-extrabold px-8 py-4 rounded-xl transition-all shadow-[0_0_30px_rgba(34,197,94,0.5)] hover:shadow-[0_0_40px_rgba(74,222,128,0.7)] hover:scale-[1.03] active:scale-[0.98] text-sm tracking-wider"
          >
            <Terminal className="w-5 h-5 text-black" />
            <span>Audit Code</span>
            <ArrowRight className="w-4 h-4 text-black" />
          </Link>
          <a
            href="#domains"
            className="w-full sm:w-auto inline-flex items-center justify-center gap-2 bg-[#061e0e] hover:bg-[#0c3319] border border-emerald-400/40 text-emerald-200 px-6 py-4 rounded-xl transition-colors font-semibold text-xs"
          >
            Explore 5 Defense Domains
          </a>
        </div>

        {/* Quick Metrics Bar */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 max-w-4xl mx-auto font-mono-code mb-12">
          <div className="cyber-card p-4 rounded-2xl text-center">
            <div className="text-3xl font-extrabold text-white font-display">05</div>
            <div className="text-xs text-emerald-300 font-semibold uppercase mt-1">Defense Domains</div>
          </div>
          <div className="cyber-card p-4 rounded-2xl text-center">
            <div className="text-3xl font-extrabold text-emerald-400 font-display">100%</div>
            <div className="text-xs text-emerald-300 font-semibold uppercase mt-1">Static Analysis</div>
          </div>
          <div className="cyber-card p-4 rounded-2xl text-center">
            <div className="text-3xl font-extrabold text-white font-display">&lt;60s</div>
            <div className="text-xs text-emerald-300 font-semibold uppercase mt-1">Scan Turnaround</div>
          </div>
          <div className="cyber-card p-4 rounded-2xl text-center">
            <div className="text-3xl font-extrabold text-emerald-400 font-display">100%</div>
            <div className="text-xs text-emerald-300 font-semibold uppercase mt-1">No Code Execution</div>
          </div>
        </div>

        {/* Live Architecture Terminal Preview */}
        <div className="cyber-card rounded-2xl p-5 sm:p-6 text-left max-w-3xl mx-auto font-mono-code text-xs relative overflow-hidden border border-emerald-500/30">
          <div className="flex items-center justify-between border-b border-emerald-500/20 pb-3 mb-4">
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-red-500/80" />
              <span className="w-2.5 h-2.5 rounded-full bg-yellow-500/80" />
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-500/80" />
              <span className="text-emerald-400/80 ml-2 text-[11px]">threattrace-core-engine://live-auditor</span>
            </div>
            <span className="text-[10px] text-emerald-300 bg-emerald-950/80 px-2 py-0.5 rounded border border-emerald-500/30 font-bold">
              AST READY
            </span>
          </div>

          <div className="grid sm:grid-cols-2 gap-3 text-emerald-200">
            {pipelineSteps.map((step, idx) => (
              <div key={step.label} className="flex items-center gap-2.5 bg-[#041006] p-2.5 rounded-xl border border-emerald-950">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <div>
                  <div className="font-bold text-white text-xs">{idx + 1}. {step.label}</div>
                  <div className="text-[11px] text-emerald-400/80">{step.detail}</div>
                </div>
              </div>
            ))}
          </div>
        </div>

      </section>

      {/* ── 5 SECURITY DOMAINS GRID ── */}
      <section id="domains" className="py-24 border-t border-emerald-500/25 px-4 sm:px-6 lg:px-8 max-w-7xl mx-auto">
        <div className="flex flex-col md:flex-row md:items-end justify-between mb-16">
          <div>
            <span className="font-mono-code text-xs text-emerald-400 font-bold tracking-widest uppercase">{'//'} SPECTRUM</span>
            <h2 className="font-display text-3xl sm:text-5xl font-extrabold text-white mt-2">
              5 DEFENSE DOMAINS
            </h2>
          </div>
          <p className="text-emerald-200 text-xs font-mono-code max-w-md mt-4 md:mt-0 leading-relaxed bg-[#05180c80] p-3 rounded-lg border border-emerald-500/20">
            Every ZIP scan simultaneously checks each domain using specialized static rules, AST matching, and LLM context synthesis.
          </p>
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-6">
          {domains.map((d) => (
            <div key={d.code} className="cyber-card rounded-2xl p-6 relative group">
              <div className="flex items-center justify-between mb-4">
                <span className="font-mono-code text-xs text-emerald-300 font-bold px-2.5 py-1 bg-emerald-950/80 rounded border border-emerald-500/30">
                  {d.code}
                </span>
                <d.icon className="w-5 h-5 text-emerald-400 group-hover:scale-110 transition-transform" />
              </div>
              <h3 className="font-display font-bold text-lg text-white mb-2">{d.title}</h3>
              <p className="text-emerald-100/90 text-xs font-mono-code leading-relaxed">{d.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* ── THREATS PREVENTED ── */}
      <section className="py-24 border-t border-emerald-500/25 px-4 sm:px-6 lg:px-8 max-w-7xl mx-auto">
        <div className="text-center max-w-3xl mx-auto mb-16">
          <span className="font-mono-code text-xs text-emerald-400 font-bold tracking-widest uppercase">{'//'} ZERO DAY DEFENSE</span>
          <h2 className="font-display text-3xl sm:text-5xl font-extrabold text-white mt-2 mb-4">
            WHAT ATTACKS WILL YOU STOP?
          </h2>
          <p className="text-emerald-200 text-xs font-mono-code">
            Static bugs in production lead to real exploits. Here is how ThreatTrace keeps your project resilient.
          </p>
        </div>

        <div className="grid md:grid-cols-2 gap-6">
          {threats.map((t) => (
            <div key={t.code} className="cyber-card rounded-2xl p-6 flex gap-5 items-start">
              <div className="p-3 rounded-xl bg-emerald-950/80 border border-emerald-500/40 shrink-0">
                <AlertOctagon className="w-6 h-6 text-emerald-400" />
              </div>
              <div>
                <div className="font-mono-code text-xs text-emerald-400 font-bold mb-1">{t.code}</div>
                <h3 className="font-display font-bold text-white text-lg mb-1">{t.title}</h3>
                <p className="font-mono-code text-xs text-emerald-100/90 leading-relaxed">{t.desc}</p>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* ── BOTTOM CTA ── */}
      <section className="py-20 border-t border-emerald-500/25 px-4 text-center">
        <div className="max-w-3xl mx-auto cyber-card rounded-3xl p-10 relative overflow-hidden">
          <div className="inline-flex p-3 rounded-2xl bg-emerald-950/80 border border-emerald-400/50 mb-6">
            <ThreatTraceLogo size={44} />
          </div>
          <h2 className="font-display text-3xl sm:text-5xl font-black text-white mb-4">
            BEGIN SOURCE AUDIT NOW
          </h2>
          <p className="text-emerald-100 font-mono-code text-xs mb-8 max-w-md mx-auto leading-relaxed">
            Drag and drop your application ZIP to trace vulnerabilities across all 5 cybersecurity disciplines in seconds.
          </p>
          <Link
            href="/scan"
            className="inline-flex items-center gap-2 bg-gradient-to-r from-emerald-400 via-green-400 to-emerald-500 hover:from-emerald-300 hover:to-green-300 text-black font-extrabold px-8 py-4 rounded-xl transition-all shadow-[0_0_25px_rgba(74,222,128,0.6)] font-mono-code text-xs tracking-wider hover:scale-105"
          >
            Audit Code <ChevronRight className="w-4 h-4 text-black" />
          </Link>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-emerald-500/25 py-8 px-4 text-center font-mono-code text-xs text-emerald-400/80">
        <div className="flex items-center justify-center gap-2 mb-2 text-emerald-400">
          <ThreatTraceLogo size={24} showText={true} textSize="text-sm" />
        </div>
        <p>{'//'} AI-POWERED SOURCE CODE VULNERABILITY DETECTION PLATFORM</p>
      </footer>
    </div>
  );
}
