'use client';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Menu, X, Terminal } from 'lucide-react';
import { useState, useEffect } from 'react';
import ThreatTraceLogo from './Logo';
import ThemeToggle from './ThemeToggle';
import { useTheme } from './ThemeContext';

export default function Navbar() {
  const pathname = usePathname();
  const [menuOpen, setMenuOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const { theme } = useTheme();
  const isLight = theme === 'light';

  useEffect(() => {
    const handleScroll = () => {
      if (window.scrollY > 15) {
        setScrolled(true);
      } else {
        setScrolled(false);
      }
    };
    window.addEventListener('scroll', handleScroll, { passive: true });
    return () => window.removeEventListener('scroll', handleScroll);
  }, []);

  const navItems = [
    { href: '/', label: 'Overview' },
    { href: '/scan', label: 'Audit Code' },
    { href: '/dashboard', label: 'Vulnerabilities' },
  ];

  return (
    <header className="fixed top-0 left-0 right-0 z-50 flex justify-center px-4 pt-3.5 sm:pt-5 transition-all duration-300 pointer-events-none">
      {/* High-Transparency Glassmorphic Pill */}
      <div
        className={`pointer-events-auto w-full max-w-5xl rounded-full transition-all duration-300 flex items-center justify-between px-4 sm:px-6 py-2 sm:py-2.5 ${
          isLight
            ? scrolled
              ? 'bg-[#ffffffd9] shadow-[0_12px_40px_rgba(0,0,0,0.1),0_0_20px_rgba(16,185,129,0.15)] border border-emerald-300/80 backdrop-blur-xl'
              : 'bg-[#f0fdf4aa] shadow-[0_8px_32px_rgba(0,0,0,0.06)] border border-emerald-300/50 backdrop-blur-md'
            : scrolled
            ? 'bg-[#05170c80] shadow-[0_12px_40px_rgba(0,0,0,0.5),0_0_20px_rgba(34,197,94,0.18)] border border-emerald-400/40 backdrop-blur-xl'
            : 'bg-[#071d0f22] shadow-[0_8px_32px_rgba(0,0,0,0.25),0_0_15px_rgba(34,197,94,0.1)] border border-emerald-400/35 backdrop-blur-md'
        }`}
        style={{
          boxShadow: isLight
            ? '0 8px 32px rgba(16, 185, 129, 0.08), inset 0 1px 1px 0 rgba(255, 255, 255, 0.9)'
            : '0 8px 32px rgba(0,0,0,0.25), inset 0 1px 1px 0 rgba(74, 222, 128, 0.35)',
        }}
      >
        {/* Brand Logo with Live badge & Capital T's */}
        <Link href="/" className="flex items-center gap-2 group hover:opacity-90 transition-opacity">
          <ThreatTraceLogo size={32} showText={true} textSize="text-base" showLive={true} />
        </Link>

        {/* Center Nav Links: Overview, Audit Code, Vulnerabilities */}
        <nav className="hidden md:flex items-center gap-1.5 lg:gap-2">
          {navItems.map((item) => {
            const isActive = pathname === item.href || (item.href === '/dashboard' && (pathname === '/findings' || pathname.startsWith('/results')));
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`relative px-3.5 py-1.5 rounded-full text-xs font-mono-code tracking-wider transition-all duration-200 ${
                  isActive
                    ? isLight
                      ? 'text-emerald-950 font-bold bg-emerald-200/80 border border-emerald-400/80 shadow-sm'
                      : 'text-white font-bold bg-emerald-500/25 border border-emerald-400/50 shadow-[0_0_15px_rgba(34,197,94,0.35)]'
                    : isLight
                    ? 'text-slate-800 hover:text-emerald-950 hover:bg-emerald-100/80 font-medium'
                    : 'text-emerald-200/90 hover:text-white hover:bg-emerald-950/60 hover:border hover:border-emerald-500/30'
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>

        {/* Right Actions: Theme Toggle + Audit Code CTA Button */}
        <div className="hidden sm:flex items-center gap-3">
          <ThemeToggle />
          <Link
            href="/scan"
            className="group relative inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-bold font-mono-code text-black bg-gradient-to-r from-emerald-400 via-green-400 to-emerald-500 hover:from-emerald-300 hover:to-green-300 transition-all duration-200 shadow-[0_0_15px_rgba(34,197,94,0.4)] hover:shadow-[0_0_25px_rgba(74,222,128,0.7)] hover:scale-[1.02] active:scale-[0.98]"
          >
            <Terminal className="w-3.5 h-3.5 text-black" />
            <span>Audit Code</span>
          </Link>
        </div>

        {/* Mobile Trigger & Toggle */}
        <div className="flex sm:hidden items-center gap-2">
          <ThemeToggle />
          <button
            onClick={() => setMenuOpen(!menuOpen)}
            aria-label="Toggle menu"
            className={`p-2 rounded-full transition-colors ${
              isLight
                ? 'text-slate-700 hover:text-slate-900'
                : 'text-emerald-300 hover:text-white hover:bg-emerald-950/60'
            }`}
          >
            {menuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>
      </div>

      {/* Mobile Drawer */}
      {menuOpen && (
        <div
          className={`pointer-events-auto md:hidden fixed top-20 left-4 right-4 rounded-2xl p-4 shadow-2xl backdrop-blur-2xl flex flex-col gap-2 font-mono-code text-xs ${
            isLight
              ? 'bg-white/95 border border-emerald-300 text-slate-900'
              : 'bg-[#05170cf5] border border-emerald-500/40 text-emerald-100'
          }`}
        >
          {navItems.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              onClick={() => setMenuOpen(false)}
              className={`px-3 py-2.5 rounded-xl transition-colors ${
                pathname === item.href
                  ? isLight
                    ? 'bg-emerald-100 text-emerald-950 font-bold border border-emerald-300'
                    : 'bg-emerald-500/25 text-emerald-400 font-bold border border-emerald-500/40'
                  : isLight
                  ? 'text-slate-800 hover:bg-emerald-50'
                  : 'text-emerald-200 hover:bg-emerald-500/10'
              }`}
            >
              {item.label}
            </Link>
          ))}
          <Link
            href="/scan"
            onClick={() => setMenuOpen(false)}
            className="mt-2 text-center bg-emerald-500 hover:bg-emerald-400 text-black font-bold py-2.5 rounded-xl shadow-[0_0_15px_rgba(34,197,94,0.4)]"
          >
            AUDIT CODE NOW
          </Link>
        </div>
      )}
    </header>
  );
}
