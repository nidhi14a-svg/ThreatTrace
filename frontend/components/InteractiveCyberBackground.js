'use client';
import { useEffect, useRef } from 'react';
import { useTheme } from './ThemeContext';

export default function InteractiveCyberBackground() {
  const canvasRef = useRef(null);
  const { theme } = useTheme();
  const isLight = theme === 'light';

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    let animationFrameId;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const handleResize = () => {
      if (!canvas) return;
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };
    window.addEventListener('resize', handleResize);

    const particleCount = Math.floor((width * height) / 22000);
    const particles = [];
    for (let i = 0; i < particleCount; i++) {
      particles.push({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.4,
        vy: (Math.random() - 0.5) * 0.4,
        radius: Math.random() * 1.8 + 0.8,
        alpha: Math.random() * 0.5 + 0.2,
      });
    }

    let scrollY = window.scrollY;
    const handleScroll = () => {
      scrollY = window.scrollY;
    };
    window.addEventListener('scroll', handleScroll, { passive: true });

    let mouseX = width / 2;
    let mouseY = height / 2;
    const handleMouseMove = (e) => {
      mouseX = e.clientX;
      mouseY = e.clientY;
    };
    window.addEventListener('mousemove', handleMouseMove, { passive: true });

    const render = () => {
      ctx.clearRect(0, 0, width, height);

      // Background Gradient depending on Theme
      const grad = ctx.createLinearGradient(0, 0, width, height);
      if (isLight) {
        grad.addColorStop(0, '#f0fdf4');
        grad.addColorStop(0.5, '#ecfdf5');
        grad.addColorStop(1, '#e6f7ed');
      } else {
        grad.addColorStop(0, '#040d07');
        grad.addColorStop(0.5, '#07160c');
        grad.addColorStop(1, '#020904');
      }
      ctx.fillStyle = grad;
      ctx.fillRect(0, 0, width, height);

      // Parallax Grid
      const gridSize = 64;
      const offsetY = (scrollY * 0.25) % gridSize;

      ctx.strokeStyle = isLight
        ? 'rgba(16, 185, 129, 0.08)'
        : 'rgba(34, 197, 94, 0.045)';
      ctx.lineWidth = 1;

      ctx.beginPath();
      for (let x = 0; x <= width; x += gridSize) {
        ctx.moveTo(x, 0);
        ctx.lineTo(x, height);
      }
      for (let y = -gridSize + offsetY; y <= height; y += gridSize) {
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
      }
      ctx.stroke();

      // Ambient Interactive Spotlight
      const radialGlow = ctx.createRadialGradient(
        mouseX,
        mouseY,
        10,
        mouseX,
        mouseY,
        450
      );
      if (isLight) {
        radialGlow.addColorStop(0, 'rgba(16, 185, 129, 0.12)');
        radialGlow.addColorStop(0.5, 'rgba(5, 150, 105, 0.04)');
      } else {
        radialGlow.addColorStop(0, 'rgba(34, 197, 94, 0.08)');
        radialGlow.addColorStop(0.5, 'rgba(16, 185, 129, 0.03)');
      }
      radialGlow.addColorStop(1, 'transparent');
      ctx.fillStyle = radialGlow;
      ctx.fillRect(0, 0, width, height);

      // Constellation Nodes
      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        p.x += p.vx;
        p.y += p.vy;

        if (p.x < 0) p.x = width;
        if (p.x > width) p.x = 0;
        if (p.y < 0) p.y = height;
        if (p.y > height) p.y = 0;

        ctx.fillStyle = isLight
          ? `rgba(5, 150, 105, ${p.alpha * 0.9})`
          : `rgba(74, 222, 128, ${p.alpha})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
        ctx.fill();

        for (let j = i + 1; j < particles.length; j++) {
          const p2 = particles[j];
          const dx = p.x - p2.x;
          const dy = p.y - p2.y;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < 110) {
            ctx.strokeStyle = isLight
              ? `rgba(5, 150, 105, ${0.15 * (1 - dist / 110)})`
              : `rgba(34, 197, 94, ${0.12 * (1 - dist / 110)})`;
            ctx.lineWidth = 0.8;
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(p2.x, p2.y);
            ctx.stroke();
          }
        }
      }

      animationFrameId = requestAnimationFrame(render);
    };

    render();

    return () => {
      cancelAnimationFrame(animationFrameId);
      window.removeEventListener('resize', handleResize);
      window.removeEventListener('scroll', handleScroll);
      window.removeEventListener('mousemove', handleMouseMove);
    };
  }, [isLight]);

  return (
    <canvas
      ref={canvasRef}
      className="fixed inset-0 pointer-events-none z-[-1]"
      style={{ width: '100vw', height: '100vh' }}
    />
  );
}
