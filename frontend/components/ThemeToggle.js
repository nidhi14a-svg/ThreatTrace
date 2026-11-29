'use client';
import { useTheme } from './ThemeContext';
import { Sun, Moon } from 'lucide-react';

export default function ThemeToggle() {
  const { theme, toggleTheme } = useTheme();
  const isLight = theme === 'light';

  return (
    <button
      onClick={toggleTheme}
      type="button"
      aria-label="Toggle Dark / Light Mode"
      className={`p-2 rounded-full transition-all duration-300 flex items-center justify-center border ${
        isLight
          ? 'bg-emerald-50 border-emerald-300 text-emerald-800 hover:bg-emerald-100 shadow-[0_0_10px_rgba(16,185,129,0.2)]'
          : 'bg-[#06180d] border-emerald-500/30 text-emerald-300 hover:text-white hover:border-emerald-400 shadow-[0_0_10px_rgba(34,197,94,0.2)]'
      }`}
    >
      {isLight ? (
        <Moon className="w-4 h-4 text-emerald-700 transition-transform duration-300 rotate-0 hover:-rotate-12" />
      ) : (
        <Sun className="w-4 h-4 text-amber-300 transition-transform duration-300 rotate-0 hover:rotate-45" />
      )}
    </button>
  );
}
