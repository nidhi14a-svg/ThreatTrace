'use client';
import { useEffect, useState } from 'react';

export default function CustomCursor() {
  const [pos, setPos] = useState({ x: -100, y: -100 });
  const [trail, setTrail] = useState({ x: -100, y: -100 });
  const [isHovered, setIsHovered] = useState(false);
  const [clicked, setClicked] = useState(false);
  const [isVisible, setIsVisible] = useState(false);

  useEffect(() => {
    let animId;
    let targetX = -100;
    let targetY = -100;
    let currentTrailX = -100;
    let currentTrailY = -100;

    const handleMouseMove = (e) => {
      targetX = e.clientX;
      targetY = e.clientY;
      setPos({ x: e.clientX, y: e.clientY });
      if (!isVisible) setIsVisible(true);

      // Check if hovering clickable elements
      const target = e.target;
      const isClickable = !!(
        target.closest('button') ||
        target.closest('a') ||
        target.closest('input') ||
        target.closest('select') ||
        target.closest('[role="button"]') ||
        window.getComputedStyle(target).cursor === 'pointer'
      );
      setIsHovered(isClickable);
    };

    const handleMouseDown = () => setClicked(true);
    const handleMouseUp = () => setClicked(false);
    const handleMouseLeave = () => setIsVisible(false);

    // Smooth spring physics for trail
    const loop = () => {
      currentTrailX += (targetX - currentTrailX) * 0.15;
      currentTrailY += (targetY - currentTrailY) * 0.15;
      setTrail({ x: currentTrailX, y: currentTrailY });
      animId = requestAnimationFrame(loop);
    };
    animId = requestAnimationFrame(loop);

    window.addEventListener('mousemove', handleMouseMove);
    window.addEventListener('mousedown', handleMouseDown);
    window.addEventListener('mouseup', handleMouseUp);
    document.addEventListener('mouseleave', handleMouseLeave);

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mousedown', handleMouseDown);
      window.removeEventListener('mouseup', handleMouseUp);
      document.removeEventListener('mouseleave', handleMouseLeave);
    };
  }, [isVisible]);

  if (!isVisible) return null;

  return (
    <div className="pointer-events-none fixed inset-0 z-[9999] overflow-hidden transition-opacity duration-300">
      {/* Outer Neon Green Expanding Aura / Reticle */}
      <div
        className="fixed top-0 left-0 rounded-full border border-emerald-400/60 transition-all duration-75 ease-out"
        style={{
          transform: `translate3d(${trail.x}px, ${trail.y}px, 0) translate(-50%, -50%) scale(${
            clicked ? 0.75 : isHovered ? 1.7 : 1
          })`,
          width: '36px',
          height: '36px',
          boxShadow: isHovered
            ? '0 0 20px rgba(74, 222, 128, 0.6), inset 0 0 10px rgba(74, 222, 128, 0.3)'
            : '0 0 10px rgba(34, 197, 94, 0.3)',
          backgroundColor: isHovered ? 'rgba(34, 197, 94, 0.15)' : 'transparent',
        }}
      >
        {/* Four crosshair tick marks on outer ring */}
        <span className="absolute top-[-3px] left-1/2 -translate-x-1/2 w-[2px] h-[6px] bg-emerald-400" />
        <span className="absolute bottom-[-3px] left-1/2 -translate-x-1/2 w-[2px] h-[6px] bg-emerald-400" />
        <span className="absolute left-[-3px] top-1/2 -translate-y-1/2 h-[2px] w-[6px] bg-emerald-400" />
        <span className="absolute right-[-3px] top-1/2 -translate-y-1/2 h-[2px] w-[6px] bg-emerald-400" />
      </div>

      {/* Central Sharp Dot */}
      <div
        className="fixed top-0 left-0 rounded-full bg-emerald-400 shadow-[0_0_8px_#4ade80]"
        style={{
          transform: `translate3d(${pos.x}px, ${pos.y}px, 0) translate(-50%, -50%) scale(${
            clicked ? 1.5 : 1
          })`,
          width: '6px',
          height: '6px',
          transition: 'transform 0.05s ease-out',
        }}
      />
    </div>
  );
}
