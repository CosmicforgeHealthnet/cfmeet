"use client";

import * as React from "react";

import { formatNumber } from "@/lib/partner/presentation";

import { cn } from "./primitives";

export type ChartPoint = { bucket: string; requests: number; errors: number };

/**
 * Requests + errors over time: two thin lines on ONE count axis, crosshair tooltip,
 * legend (identity never colour-alone: the legend names each series and the tooltip
 * labels values), a visually hidden table for screen readers. Hand-built SVG, no deps.
 * Series colours are the validated --series-* tokens (light and dark each validated).
 */
export function RequestsChart({
  points,
  height = 180,
  onSelect,
  labelFor,
  className,
}: {
  points: ChartPoint[];
  height?: number;
  onSelect?: (point: ChartPoint) => void;
  labelFor: (bucket: string) => string;
  className?: string;
}) {
  const ref = React.useRef<HTMLDivElement>(null);
  const [width, setWidth] = React.useState(640);
  const [hover, setHover] = React.useState<number | null>(null);

  React.useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => setWidth(Math.max(240, Math.floor(entry.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const pad = { top: 12, right: 12, bottom: 22, left: 44 };
  const w = width - pad.left - pad.right;
  const h = height - pad.top - pad.bottom;
  const max = Math.max(1, ...points.map((p) => p.requests), ...points.map((p) => p.errors));
  const niceMax = niceCeil(max);
  const x = (i: number) => (points.length <= 1 ? w / 2 : (i / (points.length - 1)) * w);
  const y = (v: number) => h - (v / niceMax) * h;
  const line = (key: "requests" | "errors") => points.map((p, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(p[key]).toFixed(1)}`).join(" ");
  const area = points.length ? `${line("requests")} L${x(points.length - 1).toFixed(1)},${h} L${x(0).toFixed(1)},${h} Z` : "";
  const ticks = [0, niceMax / 2, niceMax];
  const labelEvery = Math.max(1, Math.ceil(points.length / Math.max(2, Math.floor(w / 70))));

  function indexAt(clientX: number): number | null {
    const el = ref.current;
    if (!el || points.length === 0) return null;
    const rect = el.getBoundingClientRect();
    const rel = clientX - rect.left - pad.left;
    const i = points.length <= 1 ? 0 : Math.round((rel / w) * (points.length - 1));
    return Math.min(points.length - 1, Math.max(0, i));
  }

  const hp = hover != null ? points[hover] : null;

  return (
    <div className={cn("relative", className)}>
      <div className="mb-2 flex items-center gap-4 text-xs text-muted-foreground" aria-hidden>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-3 rounded bg-series-requests" /> Requests
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-3 rounded bg-series-errors" /> Errors
        </span>
      </div>
      <div
        ref={ref}
        className={cn("relative select-none", onSelect && "cursor-pointer")}
        onMouseMove={(e) => setHover(indexAt(e.clientX))}
        onMouseLeave={() => setHover(null)}
        onClick={(e) => {
          const i = indexAt(e.clientX);
          if (i != null && onSelect) onSelect(points[i]);
        }}
      >
        <svg width={width} height={height} role="img" aria-label={`Requests and errors, ${points.length} buckets`} className="block overflow-visible">
          <g transform={`translate(${pad.left},${pad.top})`}>
            {ticks.map((t) => (
              <g key={t}>
                <line x1={0} x2={w} y1={y(t)} y2={y(t)} className="stroke-border" strokeDasharray={t === 0 ? undefined : "2 4"} />
                <text x={-8} y={y(t)} dy="0.32em" textAnchor="end" className="fill-muted-foreground text-[10px] tabular">
                  {compact(t)}
                </text>
              </g>
            ))}
            {points.map((p, i) =>
              i % labelEvery === 0 ? (
                <text key={p.bucket} x={x(i)} y={h + 15} textAnchor="middle" className="fill-muted-foreground text-[10px]">
                  {labelFor(p.bucket)}
                </text>
              ) : null,
            )}
            <path d={area} className="fill-series-requests" opacity={0.08} />
            <path d={line("requests")} fill="none" strokeWidth={2} strokeLinejoin="round" className="stroke-series-requests" />
            <path d={line("errors")} fill="none" strokeWidth={2} strokeLinejoin="round" className="stroke-series-errors" />
            {hp && hover != null ? (
              <g>
                <line x1={x(hover)} x2={x(hover)} y1={0} y2={h} className="stroke-muted-foreground" strokeWidth={1} opacity={0.5} />
                <circle cx={x(hover)} cy={y(hp.requests)} r={4} className="fill-series-requests stroke-card" strokeWidth={2} />
                <circle cx={x(hover)} cy={y(hp.errors)} r={4} className="fill-series-errors stroke-card" strokeWidth={2} />
              </g>
            ) : null}
          </g>
        </svg>
        {hp && hover != null ? (
          <div
            className="pointer-events-none absolute top-0 z-10 min-w-36 rounded-md border border-border bg-popover px-2.5 py-2 text-xs shadow-md"
            style={{ left: Math.min(width - 160, Math.max(0, pad.left + x(hover) + 10)) }}
          >
            <p className="mb-1 font-medium">{labelFor(hp.bucket)}</p>
            <p className="flex items-center justify-between gap-4">
              <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                <span className="size-2 rounded-full bg-series-requests" /> Requests
              </span>
              <span className="tabular">{formatNumber(hp.requests)}</span>
            </p>
            <p className="flex items-center justify-between gap-4">
              <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                <span className="size-2 rounded-full bg-series-errors" /> Errors
              </span>
              <span className="tabular">{formatNumber(hp.errors)}</span>
            </p>
            {onSelect ? <p className="mt-1 text-[10px] text-muted-foreground">Click to open logs</p> : null}
          </div>
        ) : null}
      </div>
      <table className="sr-only">
        <caption>Requests and errors per bucket</caption>
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Requests</th>
            <th scope="col">Errors</th>
          </tr>
        </thead>
        <tbody>
          {points.map((p) => (
            <tr key={p.bucket}>
              <td>{labelFor(p.bucket)}</td>
              <td>{p.requests}</td>
              <td>{p.errors}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function niceCeil(v: number): number {
  const p = 10 ** Math.floor(Math.log10(v));
  const n = v / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
}

function compact(v: number): string {
  if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(v % 1_000_000 ? 1 : 0)}M`;
  if (v >= 1000) return `${(v / 1000).toFixed(v % 1000 ? 1 : 0)}k`;
  return String(Math.round(v));
}

/** A thin meter for limits (colour = status: ok / warn >= 80% / bad >= 100%). */
export function Meter({ ratio, label }: { ratio: number | null; label: string }) {
  const pct = ratio == null ? 0 : Math.round(ratio * 100);
  const tone = ratio == null ? "bg-muted-foreground/40" : ratio >= 1 ? "bg-destructive" : ratio >= 0.8 ? "bg-warning" : "bg-primary";
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct}>
      <div className={cn("h-full rounded-full", tone)} style={{ width: `${pct}%` }} />
    </div>
  );
}
