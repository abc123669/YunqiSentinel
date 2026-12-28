import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from 'react';
import { ChevronDown } from 'lucide-react';
import { glassEngine, updateGlassPointer, type GlassTheme } from '../glass/engine';

/**
 * Shared fixed #sky generative aurora canvas from YunqiGlass.html.
 */
export function AuroraSkyCanvas({ theme }: { theme: GlassTheme }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    return glassEngine.attachSky(canvas, theme);
  }, []);

  useEffect(() => {
    glassEngine.setTheme(theme);
  }, [theme]);

  return <canvas id="sky" ref={canvasRef} aria-hidden="true" />;
}

type GlassTag = 'div' | 'section' | 'article' | 'header' | 'nav' | 'aside';

interface GlassSurfaceProps {
  as?: GlassTag;
  className?: string;
  style?: CSSProperties;
  refract?: boolean;
  radius?: number;
  ariaLabel?: string;
  children: ReactNode;
}

/**
 * Authentic Apple Liquid Glass surface with:
 * - Translucent multi-stop glass fill + backdrop-filter: blur(16px) saturate(135%)
 * - Real SDF rounded-rectangle optical refraction <canvas class="glass-lens">
 * - Pointer-tracking radial specular highlight (--x, --y)
 */
export function GlassSurface({
  as = 'div',
  className = '',
  style,
  refract = true,
  radius,
  ariaLabel,
  children,
}: GlassSurfaceProps) {
  const hostRef = useRef<HTMLElement | null>(null);
  const lensRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    if (!refract) return;
    const host = hostRef.current;
    const lens = lensRef.current;
    if (!host || !lens) return;
    return glassEngine.registerLens(host, lens, radius);
  }, [refract, radius]);

  const handlePointerMove = useCallback((e: ReactPointerEvent<HTMLElement>) => {
    if (hostRef.current) {
      updateGlassPointer(hostRef.current, e.clientX, e.clientY);
    }
  }, []);

  const Tag = as;
  return (
    <Tag
      ref={hostRef as never}
      className={className ? `glass ${className}` : 'glass'}
      style={style}
      aria-label={ariaLabel}
      onPointerMove={handlePointerMove}
    >
      {refract ? <canvas ref={lensRef} className="glass-lens" aria-hidden="true" /> : null}
      {children}
    </Tag>
  );
}

export interface SpringSegmentOption<T extends string> {
  value: T;
  label: ReactNode;
  icon?: ReactNode;
  badge?: number;
  title?: string;
  ariaLabel?: string;
}

interface SpringSegmentedControlProps<T extends string> {
  options: SpringSegmentOption<T>[];
  value: T;
  onChange: (value: T) => void;
  ariaLabel: string;
  className?: string;
  size?: 'nav' | 'md' | 'sm';
  refract?: boolean;
}

/**
 * Interruptible Physics Spring Segmented Control ported directly from YunqiGlass.html:
 *   v += ((target - pos) * 360 - v * 30) * dt
 *   pos += v * dt
 *   scaleX(1 + Math.min(0.16, Math.abs(v) * 0.022))
 */
export function SpringSegmentedControl<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  className = '',
  size = 'md',
  refract = false,
}: SpringSegmentedControlProps<T>) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const lensRef = useRef<HTMLCanvasElement | null>(null);
  const pillRef = useRef<HTMLSpanElement | null>(null);
  const btnRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const activeIndex = Math.max(
    0,
    options.findIndex((o) => o.value === value),
  );

  // Spring state in normalized index space (for exact YunqiGlass velocity stretch) + pixel geometry
  const springRef = useRef({
    pos: activeIndex,
    v: 0,
    target: activeIndex,
    frame: 0,
    last: 0,
    initialized: false,
  });

  const applyPillTransform = useCallback((pos: number, velocity: number) => {
    const pill = pillRef.current;
    const container = containerRef.current;
    if (!pill || !container) return;

    const count = options.length;
    if (count === 0) return;

    const clamped = Math.max(0, Math.min(count - 1, pos));
    const idxLow = Math.floor(clamped);
    const idxHigh = Math.min(count - 1, Math.ceil(clamped));
    const frac = clamped - idxLow;

    const btnLow = btnRefs.current[idxLow];
    const btnHigh = btnRefs.current[idxHigh];

    if (btnLow && btnHigh) {
      const left = btnLow.offsetLeft + (btnHigh.offsetLeft - btnLow.offsetLeft) * frac;
      const width = btnLow.offsetWidth + (btnHigh.offsetWidth - btnLow.offsetWidth) * frac;
      const stretch = 1 + Math.min(0.16, Math.abs(velocity) * 0.022);
      pill.style.width = `${width}px`;
      pill.style.transform = `translate3d(${left}px, 0, 0) scaleX(${stretch})`;
      pill.style.opacity = '1';
    }
  }, [options.length]);

  useEffect(() => {
    if (!refract) return;
    const host = containerRef.current;
    const lens = lensRef.current;
    if (!host || !lens) return;
    return glassEngine.registerLens(host, lens, 50);
  }, [refract]);

  useLayoutEffect(() => {
    const s = springRef.current;
    s.target = activeIndex;

    const reduceMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (!s.initialized || reduceMotion) {
      s.initialized = true;
      s.pos = activeIndex;
      s.v = 0;
      applyPillTransform(activeIndex, 0);
      return;
    }

    const step = (now: number) => {
      const dt = Math.min(0.032, (now - s.last) / 1000 || 0.016);
      s.last = now;
      // Exact YunqiGlass.html spring equation
      s.v += ((s.target - s.pos) * 360 - s.v * 30) * dt;
      s.pos += s.v * dt;

      const done = Math.abs(s.target - s.pos) + Math.abs(s.v) < 0.003;
      if (done) {
        s.pos = s.target;
        s.v = 0;
      }
      applyPillTransform(s.pos, s.v);
      s.frame = done ? 0 : requestAnimationFrame(step);
    };

    if (!s.frame) {
      s.last = performance.now();
      s.frame = requestAnimationFrame(step);
    }
  }, [activeIndex, applyPillTransform]);

  // Reposition pill on resize or label/locale changes
  useEffect(() => {
    const container = containerRef.current;
    if (!container || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => {
      applyPillTransform(springRef.current.pos, 0);
    });
    ro.observe(container);
    return () => ro.disconnect();
  }, [applyPillTransform]);

  useEffect(() => {
    const s = springRef.current;
    return () => {
      if (s.frame) cancelAnimationFrame(s.frame);
    };
  }, []);

  const handlePointerMove = useCallback((e: ReactPointerEvent<HTMLDivElement>) => {
    if (containerRef.current) {
      updateGlassPointer(containerRef.current, e.clientX, e.clientY);
    }
  }, []);

  return (
    <div
      ref={containerRef}
      role="group"
      aria-label={ariaLabel}
      className={`spring-seg spring-seg--${size} ${refract ? 'glass' : ''} ${className}`.trim()}
      onPointerMove={refract ? handlePointerMove : undefined}
    >
      {refract ? <canvas ref={lensRef} className="glass-lens" aria-hidden="true" /> : null}
      <span ref={pillRef} className="spring-pill" aria-hidden="true" />
      {options.map((opt, idx) => {
        const isActive = opt.value === value;
        return (
          <button
            key={opt.value}
            ref={(el) => {
              btnRefs.current[idx] = el;
            }}
            type="button"
            className={`spring-seg-btn ${isActive ? 'is-active' : ''}`}
            aria-pressed={isActive}
            title={opt.title}
            aria-label={opt.ariaLabel}
            onClick={() => onChange(opt.value)}
          >
            {opt.icon}
            <span className="spring-seg-label">{opt.label}</span>
            {typeof opt.badge === 'number' && opt.badge > 0 ? (
              <span className="spring-seg-badge">{opt.badge}</span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

interface GlassExpandableProps {
  label: ReactNode;
  defaultOpen?: boolean;
  children: ReactNode;
}

/**
 * Smooth grid-template-rows expandable drawer from YunqiGlass.html (#more + #details).
 */
export function GlassExpandable({
  label,
  defaultOpen = false,
  children,
}: GlassExpandableProps) {
  const [open, setOpen] = useState(defaultOpen);

  return (
    <div className="glass-expandable">
      <button
        type="button"
        className="glass-expand-trigger"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
      >
        <span>{label}</span>
        <ChevronDown size={18} className="glass-expand-chevron" aria-hidden="true" />
      </button>
      <div className={`glass-expand-body ${open ? 'is-open' : ''}`}>
        <div className="glass-expand-inner">{children}</div>
      </div>
    </div>
  );
}

interface GlassGlowChartProps {
  values: number[];
  color?: string;
  height?: number;
  ariaLabel: string;
  axisLabels?: [string, string, string];
}

/**
 * Luminous glowing bezier canvas chart ported directly from YunqiGlass.html (#plot).
 */
export function GlassGlowChart({
  values,
  color = '#a8daff',
  height = 132,
  ariaLabel,
  axisLabels,
}: GlassGlowChartProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const draw = useCallback(() => {
    const el = canvasRef.current;
    if (!el) return;
    const w = Math.max(120, Math.round(el.clientWidth));
    const h = height;
    const ctx = el.getContext('2d');
    if (!ctx) return;

    const dpr = Math.min(2, window.devicePixelRatio || 1);
    el.width = Math.round(w * dpr);
    el.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    // Dashed horizontal guide lines
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.14)';
    ctx.lineWidth = 1;
    ctx.setLineDash([3, 5]);
    const stepY = Math.max(32, Math.floor((h - 24) / 3));
    for (let y = 14; y < h - 8; y += stepY) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }
    ctx.setLineDash([]);

    const pts = values.length >= 2 ? values : [0, 0];
    const maxVal = Math.max(1, ...pts) * 1.18;
    const minVal = 0;

    const g = ctx.createLinearGradient(0, 0, 0, h);
    g.addColorStop(0, `${color}80`);
    g.addColorStop(1, `${color}00`);

    ctx.beginPath();
    let prevX = 0;
    let prevY = h - 12;
    const usableW = w - 10;
    const usableH = h - 22;

    pts.forEach((n, i) => {
      const X = 4 + (i * usableW) / Math.max(1, pts.length - 1);
      const norm = (n - minVal) / Math.max(0.001, maxVal - minVal);
      const Y = h - 10 - norm * usableH;
      if (i > 0) {
        ctx.bezierCurveTo((prevX + X) / 2, prevY, (prevX + X) / 2, Y, X, Y);
      } else {
        ctx.moveTo(X, Y);
      }
      prevX = X;
      prevY = Y;
    });

    ctx.strokeStyle = color;
    ctx.lineWidth = 2.5;
    ctx.shadowColor = color;
    ctx.shadowBlur = 9;
    ctx.stroke();
    ctx.shadowBlur = 0;

    ctx.lineTo(prevX, h);
    ctx.lineTo(4, h);
    ctx.closePath();
    ctx.fillStyle = g;
    ctx.fill();

    // Glowing terminal dot
    ctx.beginPath();
    ctx.arc(prevX, prevY, 4, 0, Math.PI * 2);
    ctx.fillStyle = '#ffffff';
    ctx.fill();
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.stroke();
  }, [values, color, height]);

  useEffect(() => {
    draw();
    const el = canvasRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(draw);
    ro.observe(el);
    return () => ro.disconnect();
  }, [draw]);

  return (
    <div className="glass-chart-wrap">
      <canvas
        ref={canvasRef}
        className="glass-chart-canvas"
        style={{ height }}
        role="img"
        aria-label={ariaLabel}
      />
      {axisLabels ? (
        <div className="glass-chart-axis">
          <span>{axisLabels[0]}</span>
          <span>{axisLabels[1]}</span>
          <span>{axisLabels[2]}</span>
        </div>
      ) : null}
    </div>
  );
}
