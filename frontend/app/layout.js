import './globals.css';
import { Suspense } from 'react';
import Navbar from '@/components/Navbar';
import CustomCursor from '@/components/CustomCursor';
import InteractiveCyberBackground from '@/components/InteractiveCyberBackground';
import { ThemeProvider } from '@/components/ThemeContext';

export const metadata = {
  title: 'ThreatTrace — AI Source Code Vulnerability Scanner',
  description: 'Military-grade AI static code vulnerability auditor. Detect leaks, exploits, and security flaws before deployment.',
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Space+Grotesk:wght@300;400;500;600;700&family=Syne:wght@700;800;900&display=swap"
          rel="stylesheet"
        />
      </head>
      <body className="min-h-screen selection:bg-emerald-400 selection:text-black relative transition-colors duration-300">
        <ThemeProvider>
          <InteractiveCyberBackground />
          <CustomCursor />
          <div className="noise-overlay" />
          <Suspense fallback={null}>
            <Navbar />
          </Suspense>
          <main className="relative">{children}</main>
        </ThemeProvider>
      </body>
    </html>
  );
}
