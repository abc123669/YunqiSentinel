// Authentic Apple Liquid Glass Optical Engine ported from YunqiGlass.html
// Manages the shared generative aurora #sky canvas and per-surface SDF optical refraction lenses.

export type GlassTheme = 'dark' | 'light';

interface LensEntry {
  host: HTMLElement;
  canvas: HTMLCanvasElement;
  radiusOverride?: number;
  dirty: boolean;
}

class LiquidGlassEngine {
  private skyCanvas: HTMLCanvasElement | null = null;
  private skyCtx: CanvasRenderingContext2D | null = null;
  private theme: GlassTheme = 'dark';
  private entries = new Set<LensEntry>();
  private rafId = 0;
  private scrollRafId = 0;
  private resizeObserver: ResizeObserver | null = null;
  private hostToEntry = new WeakMap<Element, LensEntry>();
  private listenersBound = false;

  attachSky(canvas: HTMLCanvasElement, theme: GlassTheme): () => void {
    this.skyCanvas = canvas;
    this.skyCtx = canvas.getContext('2d', { willReadFrequently: true });
    this.theme = theme;
    this.bindGlobalListeners();
    this.renderWallpaper();

    return () => {
      if (this.skyCanvas === canvas) {
        this.skyCanvas = null;
        this.skyCtx = null;
      }
      this.unbindGlobalListeners();
    };
  }

  setTheme(theme: GlassTheme): void {
    if (this.theme === theme) return;
    this.theme = theme;
    this.renderWallpaper();
  }

  registerLens(
    host: HTMLElement,
    canvas: HTMLCanvasElement,
    radiusOverride?: number,
  ): () => void {
    const entry: LensEntry = { host, canvas, radiusOverride, dirty: true };
    this.entries.add(entry);
    this.hostToEntry.set(host, entry);

    if (typeof ResizeObserver !== 'undefined') {
      if (!this.resizeObserver) {
        this.resizeObserver = new ResizeObserver((records) => {
          let changed = false;
          for (const rec of records) {
            const targetEntry = this.hostToEntry.get(rec.target);
            if (targetEntry) {
              targetEntry.dirty = true;
              changed = true;
            }
          }
          if (changed) this.scheduleFlush();
        });
      }
      this.resizeObserver.observe(host);
    }

    this.scheduleFlush();

    return () => {
      this.entries.delete(entry);
      this.hostToEntry.delete(host);
      this.resizeObserver?.unobserve(host);
    };
  }

  requestRefractAll(): void {
    for (const entry of this.entries) {
      entry.dirty = true;
    }
    this.scheduleFlush();
  }

  private bindGlobalListeners(): void {
    if (this.listenersBound || typeof window === 'undefined') return;
    this.listenersBound = true;
    window.addEventListener('resize', this.handleResize, { passive: true });
    window.addEventListener('scroll', this.handleScroll, { passive: true, capture: true });
  }

  private unbindGlobalListeners(): void {
    if (!this.listenersBound || typeof window === 'undefined') return;
    if (this.skyCanvas) return;
    this.listenersBound = false;
    window.removeEventListener('resize', this.handleResize);
    window.removeEventListener('scroll', this.handleScroll, true);
    if (this.rafId) {
      cancelAnimationFrame(this.rafId);
      this.rafId = 0;
    }
    if (this.scrollRafId) {
      cancelAnimationFrame(this.scrollRafId);
      this.scrollRafId = 0;
    }
  }

  private handleResize = (): void => {
    this.renderWallpaper();
  };

  private handleScroll = (): void => {
    if (this.scrollRafId) return;
    this.scrollRafId = requestAnimationFrame(() => {
      this.scrollRafId = 0;
      this.requestRefractAll();
    });
  };

  // Deterministic PRNG so the 360-star field stays visually stable across resizes
  private nextSeed(seed: { v: number }): number {
    seed.v = (seed.v * 1664525 + 1013904223) >>> 0;
    return seed.v / 4294967296;
  }

  renderWallpaper(): void {
    const sky = this.skyCanvas;
    const c = this.skyCtx;
    if (!sky || !c || typeof window === 'undefined') return;

    const w = (sky.width = Math.max(1, Math.round(window.innerWidth)));
    const h = (sky.height = Math.max(1, Math.round(window.innerHeight)));

    c.save();
    c.globalCompositeOperation = 'source-over';
    c.globalAlpha = 1;

    if (this.theme === 'dark') {
      // Exact YunqiGlass.html generative aurora sky
      c.fillStyle = '#070d23';
      c.fillRect(0, 0, w, h);

      const grads: [number, number, string][] = [
        [0.15, 0.4, '#234293'],
        [0.86, 0.58, '#603589'],
        [0.45, 0.98, '#16285c'],
      ];
      for (const [x, y, color] of grads) {
        const g = c.createRadialGradient(w * x, h * y, 0, w * x, h * y, w * 0.55 + h * 0.21);
        g.addColorStop(0, color);
        g.addColorStop(1, 'transparent');
        c.fillStyle = g;
        c.fillRect(0, 0, w, h);
      }

      c.globalCompositeOperation = 'lighter';
      const ribbonColors = ['#438eff', '#6756ed', '#ed92cb'] as const;
      for (let n = 0; n < 3; n++) {
        const strokeColor = ribbonColors[n]!;
        for (let j = 0; j < 240; j++) {
          const t = j / 240;
          c.beginPath();
          for (let i = 0; i <= 180; i++) {
            const x = i / 180;
            const y =
              0.49 +
              0.2 * Math.sin(5 * x + 1.3 + n * 0.57) +
              0.13 * n +
              0.33 * (t - 0.5) * Math.cos(4 * x + n) +
              0.19 * t * t;
            if (i === 0) c.moveTo(w * x, h * y);
            else c.lineTo(w * x, h * y);
          }
          c.strokeStyle = strokeColor;
          c.globalAlpha = 0.009 + 0.09 * Math.exp(-j / 16) + (j % 19 === 0 ? 0.035 : 0);
          c.stroke();
        }
      }

      c.globalCompositeOperation = 'source-over';
      c.globalAlpha = 0.48;
      c.fillStyle = 'white';
      const seed = { v: 20261228 };
      for (let i = 0; i < 360; i++) {
        c.fillRect(this.nextSeed(seed) * w, this.nextSeed(seed) * h, 1, 1);
      }
    } else {
      // Frosted Daylight Aurora variant for Light theme (preserves refraction & depth)
      c.fillStyle = '#e8effd';
      c.fillRect(0, 0, w, h);

      const grads: [number, number, string][] = [
        [0.15, 0.35, '#bdd6ff'],
        [0.85, 0.52, '#dcc8fb'],
        [0.48, 0.96, '#c7e3ff'],
      ];
      for (const [x, y, color] of grads) {
        const g = c.createRadialGradient(w * x, h * y, 0, w * x, h * y, w * 0.58 + h * 0.22);
        g.addColorStop(0, color);
        g.addColorStop(1, 'transparent');
        c.fillStyle = g;
        c.fillRect(0, 0, w, h);
      }

      c.globalCompositeOperation = 'multiply';
      const ribbonColors = ['#5b9cff', '#8b76f9', '#f094cc'] as const;
      for (let n = 0; n < 3; n++) {
        const strokeColor = ribbonColors[n]!;
        for (let j = 0; j < 200; j++) {
          const t = j / 200;
          c.beginPath();
          for (let i = 0; i <= 180; i++) {
            const x = i / 180;
            const y =
              0.46 +
              0.19 * Math.sin(5 * x + 1.3 + n * 0.57) +
              0.12 * n +
              0.31 * (t - 0.5) * Math.cos(4 * x + n) +
              0.18 * t * t;
            if (i === 0) c.moveTo(w * x, h * y);
            else c.lineTo(w * x, h * y);
          }
          c.strokeStyle = strokeColor;
          c.globalAlpha = 0.006 + 0.045 * Math.exp(-j / 18) + (j % 23 === 0 ? 0.018 : 0);
          c.stroke();
        }
      }
    }

    c.restore();
    this.requestRefractAll();
  }

  private scheduleFlush(): void {
    if (this.rafId || typeof requestAnimationFrame === 'undefined') return;
    this.rafId = requestAnimationFrame(() => {
      this.rafId = 0;
      this.flushDirtyLenses();
    });
  }

  private flushDirtyLenses(): void {
    const sky = this.skyCanvas;
    const skyCtx = this.skyCtx;
    if (!sky || !skyCtx || sky.width === 0 || sky.height === 0) return;

    const vw = sky.width;
    const vh = sky.height;

    for (const entry of this.entries) {
      if (!entry.dirty) continue;
      entry.dirty = false;
      this.refractEntry(entry, skyCtx, vw, vh);
    }
  }

  // Exact SDF rounded-rectangle optical refraction from YunqiGlass.html
  // Border band d in [0, 15], radial normal displacement k = 13 * sin(PI * d / 15) / m,
  // Fresnel rim highlight + 35 * exp(-d / 4), alpha 175 * (1 - d / 15), transparent interior.
  private refractEntry(
    entry: LensEntry,
    skyCtx: CanvasRenderingContext2D,
    vw: number,
    vh: number,
  ): void {
    const r = entry.host.getBoundingClientRect();
    const w = Math.round(r.width);
    const h = Math.round(r.height);
    if (w < 8 || h < 8) return;

    // Skip surfaces completely outside the viewport
    if (r.bottom < -16 || r.top > vh + 16 || r.right < -16 || r.left > vw + 16) {
      return;
    }

    const lens = entry.canvas;
    if (lens.width !== w) lens.width = w;
    if (lens.height !== h) lens.height = h;
    const ctx = lens.getContext('2d');
    if (!ctx) return;

    // Determine effective border radius (clamped to half shortest side, default 34px)
    let radius = entry.radiusOverride;
    if (radius === undefined) {
      const parsed = Number.parseFloat(getComputedStyle(entry.host).borderTopLeftRadius);
      radius = Number.isFinite(parsed) && parsed > 0 ? parsed : 34;
    }
    const R = Math.min(radius, w / 2, h / 2);
    const band = Math.min(15, R);
    if (band < 2) {
      ctx.clearRect(0, 0, w, h);
      return;
    }

    // Clamp source sampling rect within sky canvas bounds
    const pad = 16;
    const idealLeft = Math.floor(r.left) - pad;
    const idealTop = Math.floor(r.top) - pad;
    const idealRight = idealLeft + w + pad * 2;
    const idealBottom = idealTop + h + pad * 2;

    const sx0 = Math.max(0, Math.min(vw - 1, idealLeft));
    const sy0 = Math.max(0, Math.min(vh - 1, idealTop));
    const sx1 = Math.max(sx0 + 1, Math.min(vw, idealRight));
    const sy1 = Math.max(sy0 + 1, Math.min(vh, idealBottom));
    const sw = sx1 - sx0;
    const sh = sy1 - sy0;

    let src: Uint8ClampedArray;
    try {
      src = skyCtx.getImageData(sx0, sy0, sw, sh).data;
    } catch {
      return;
    }

    const out = ctx.createImageData(w, h);
    const outData = out.data;
    const hw = w / 2;
    const hh = h / 2;
    const ox = idealLeft - sx0;
    const oy = idealTop - sy0;
    const skipThreshold = Math.max(0, R - band - 1);
    const fresnelGain = this.theme === 'dark' ? 35 : 46;
    const maxAlpha = this.theme === 'dark' ? 175 : 155;

    for (let y = 0; y < h; y++) {
      const dy = y - hh;
      const b = Math.max(0, Math.abs(dy) - hh + R);
      const signY = dy < 0 ? -1 : dy > 0 ? 1 : 0;

      for (let x = 0; x < w; x++) {
        const dx = x - hw;
        const a = Math.max(0, Math.abs(dx) - hw + R);
        if (a + b < skipThreshold) continue;

        const m = Math.hypot(a, b);
        if (m === 0) continue;
        const d = R - m;
        if (d < 0 || d > band) continue;

        const k = (13 * Math.sin((Math.PI * d) / band)) / m;
        const signX = dx < 0 ? -1 : dx > 0 ? 1 : 0;

        let sampleX = Math.round(x + pad + signX * a * k) + ox;
        let sampleY = Math.round(y + pad + signY * b * k) + oy;
        if (sampleX < 0) sampleX = 0;
        else if (sampleX >= sw) sampleX = sw - 1;
        if (sampleY < 0) sampleY = 0;
        else if (sampleY >= sh) sampleY = sh - 1;

        const i = 4 * (sampleY * sw + sampleX);
        const p = 4 * (y * w + x);
        const rim = fresnelGain * Math.exp(-d / 4);

        outData[p] = Math.min(255, (src[i] ?? 0) + rim);
        outData[p + 1] = Math.min(255, (src[i + 1] ?? 0) + rim);
        outData[p + 2] = Math.min(255, (src[i + 2] ?? 0) + rim);
        outData[p + 3] = Math.round(maxAlpha * (1 - d / band));
      }
    }

    ctx.putImageData(out, 0, 0);
  }
}

export const glassEngine = new LiquidGlassEngine();

export function updateGlassPointer(el: HTMLElement, clientX: number, clientY: number): void {
  const r = el.getBoundingClientRect();
  el.style.setProperty('--x', `${clientX - r.left}px`);
  el.style.setProperty('--y', `${clientY - r.top}px`);
}
