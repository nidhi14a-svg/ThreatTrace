'use client';
import { useTheme } from './ThemeContext';

export default function ThreatTraceLogo({
  size = 36,
  showText = false,
  textSize = 'text-lg',
  showLive = true,
}) {
  const { theme } = useTheme();
  const isLight = theme === 'light';

  return (
    <div className="flex items-center gap-2.5 select-none group">
      {/* Dynamic Animated Radar Shield Logo */}
      <div className="relative flex items-center justify-center shrink-0">
        {/* Pulsing Live Beacon Ring */}
        {showLive && (
          <span className="absolute -top-1 -right-1 flex h-2.5 w-2.5 z-10">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
            <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-emerald-500 shadow-[0_0_8px_#10b981]" />
          </span>
        )}

        <svg
          width={size}
          height={size}
          viewBox="0 0 48 48"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          className="transition-transform duration-300 group-hover:scale-105"
        >
          {/* Hexagonal Outer Hull */}
          <path
            d="M24 3L42 13.5V34.5L24 45L6 34.5V13.5L24 3Z"
            fill={isLight ? 'url(#lightHexGrad)' : 'url(#greenHexGrad)'}
            opacity={isLight ? '0.2' : '0.15'}
          />
          <path
            d="M24 3L42 13.5V34.5L24 45L6 34.5V13.5L24 3Z"
            stroke={isLight ? '#059669' : 'url(#greenHexStroke)'}
            strokeWidth="1.75"
            strokeLinejoin="round"
          />

          {/* Radar Circles */}
          <circle
            cx="24"
            cy="24"
            r="13"
            stroke={isLight ? '#10b981' : '#22c55e'}
            strokeWidth="1"
            strokeDasharray="3 3"
            opacity={isLight ? '0.5' : '0.4'}
          />
          <circle
            cx="24"
            cy="24"
            r="7"
            stroke={isLight ? '#059669' : '#4ade80'}
            strokeWidth="1"
            opacity="0.6"
          />
          <circle cx="24" cy="24" r="2.5" fill={isLight ? '#047857' : '#86efac'} />

          {/* Crosshairs */}
          <line x1="24" y1="8" x2="24" y2="16" stroke={isLight ? '#059669' : '#4ade80'} strokeWidth="1.5" strokeLinecap="round" />
          <line x1="24" y1="32" x2="24" y2="40" stroke={isLight ? '#059669' : '#4ade80'} strokeWidth="1.5" strokeLinecap="round" />
          <line x1="8" y1="24" x2="16" y2="24" stroke={isLight ? '#059669' : '#4ade80'} strokeWidth="1.5" strokeLinecap="round" />
          <line x1="32" y1="24" x2="40" y2="24" stroke={isLight ? '#059669' : '#4ade80'} strokeWidth="1.5" strokeLinecap="round" />

          {/* Sweeping Radar Beam */}
          <g className="radar-sweep origin-[24px_24px]">
            <path
              d="M24 24 L36 14 A 15 15 0 0 1 37 24 Z"
              fill={isLight ? 'url(#lightBeamGrad)' : 'url(#radarBeamGrad)'}
              opacity={isLight ? '0.35' : '0.4'}
            />
          </g>

          {/* Live Threat Blip */}
          <circle cx="31" cy="18" r="2" fill="#ef4444" />
          <circle cx="31" cy="18" r="4.5" stroke="#ef4444" strokeWidth="0.8" opacity="0.6" className="animate-ping origin-[31px_18px]" />

          <defs>
            <linearGradient id="greenHexGrad" x1="6" y1="3" x2="42" y2="45" gradientUnits="userSpaceOnUse">
              <stop stopColor="#22c55e" />
              <stop offset="1" stopColor="#052e16" />
            </linearGradient>
            <linearGradient id="lightHexGrad" x1="6" y1="3" x2="42" y2="45" gradientUnits="userSpaceOnUse">
              <stop stopColor="#34d399" />
              <stop offset="1" stopColor="#d1fae5" />
            </linearGradient>
            <linearGradient id="greenHexStroke" x1="6" y1="3" x2="42" y2="45" gradientUnits="userSpaceOnUse">
              <stop stopColor="#4ade80" />
              <stop offset="1" stopColor="#15803d" />
            </linearGradient>
            <radialGradient id="radarBeamGrad" cx="24" cy="24" r="14" gradientUnits="userSpaceOnUse">
              <stop stopColor="#4ade80" stopOpacity="0.8" />
              <stop offset="1" stopColor="#22c55e" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="lightBeamGrad" cx="24" cy="24" r="14" gradientUnits="userSpaceOnUse">
              <stop stopColor="#10b981" stopOpacity="0.8" />
              <stop offset="1" stopColor="#059669" stopOpacity="0" />
            </radialGradient>
          </defs>
        </svg>
      </div>

      {/* Brand Text with Capital T's */}
      {showText && (
        <div className="flex flex-col leading-none">
          <div className="flex items-center gap-1.5">
            <span
              className={`font-display font-extrabold tracking-wider ${
                isLight ? 'text-slate-900' : 'text-white'
              } ${textSize}`}
            >
              Threat<span className="text-emerald-500">Trace</span>
            </span>
            {showLive && (
              <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[9px] font-mono-code font-bold tracking-widest bg-emerald-500/15 text-emerald-500 border border-emerald-500/30">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                LIVE
              </span>
            )}
          </div>
          <span
            className={`text-[9px] font-mono-code uppercase tracking-widest mt-0.5 ${
              isLight ? 'text-emerald-700/80 font-bold' : 'text-emerald-400/70'
            }`}
          >
            {'// CYBER_AUDIT_SYS'}
          </span>
        </div>
      )}
    </div>
  );
}
