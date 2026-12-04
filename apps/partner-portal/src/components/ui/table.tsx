"use client";

import { ArrowDown, ArrowUp, ChevronsUpDown } from "lucide-react";
import * as React from "react";

import { cn } from "./primitives";

export type Column<T> = {
  key: string;
  header: React.ReactNode;
  cell: (row: T) => React.ReactNode;
  /** Sort value; omit to make the column unsortable. */
  sort?: (row: T) => string | number | null | undefined;
  className?: string;
  align?: "left" | "right";
  /** Hidden below the md breakpoint. */
  hideOnMobile?: boolean;
};

/**
 * Dense sortable table. Sorting is client-side over the loaded page; the sort key can
 * live in the URL through `sort` / `onSortChange` (`"col"` or `"-col"`).
 */
export function DataTable<T>({
  columns,
  rows,
  rowKey,
  onRowClick,
  sort,
  onSortChange,
  empty,
  className,
  selectedKey,
  caption,
}: {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  sort?: string | null;
  onSortChange?: (sort: string | null) => void;
  empty?: React.ReactNode;
  className?: string;
  selectedKey?: string | null;
  caption?: string;
}) {
  const [localSort, setLocalSort] = React.useState<string | null>(null);
  const activeSort = sort !== undefined ? sort : localSort;
  const setSort = onSortChange ?? setLocalSort;
  const desc = activeSort?.startsWith("-") ?? false;
  const sortKey = activeSort?.replace(/^-/, "") ?? null;

  const sorted = React.useMemo(() => {
    const col = columns.find((c) => c.key === sortKey);
    if (!col?.sort) return rows;
    const get = col.sort;
    return [...rows].sort((a, b) => {
      const x = get(a);
      const y = get(b);
      if (x == null && y == null) return 0;
      if (x == null) return 1;
      if (y == null) return -1;
      const r = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y));
      return desc ? -r : r;
    });
  }, [rows, columns, sortKey, desc]);

  if (rows.length === 0 && empty) return <>{empty}</>;

  return (
    <div className={cn("overflow-x-auto", className)}>
      <table className="w-full border-collapse text-[13px]">
        {caption ? <caption className="sr-only">{caption}</caption> : null}
        <thead>
          <tr className="border-b border-border">
            {columns.map((c) => {
              const active = sortKey === c.key;
              const ariaSort = active ? (desc ? "descending" : "ascending") : c.sort ? "none" : undefined;
              return (
                <th
                  key={c.key}
                  scope="col"
                  aria-sort={ariaSort}
                  className={cn("h-8 whitespace-nowrap px-3 text-left text-[11px] font-medium uppercase tracking-wide text-muted-foreground first:pl-4 last:pr-4", c.align === "right" && "text-right", c.hideOnMobile && "hidden md:table-cell", c.className)}
                >
                  {c.sort ? (
                    <button
                      type="button"
                      className={cn("inline-flex items-center gap-1 rounded hover:text-foreground", active && "text-foreground")}
                      onClick={() => setSort(!active ? c.key : desc ? null : `-${c.key}`)}
                    >
                      {c.header}
                      {active ? desc ? <ArrowDown className="size-3" /> : <ArrowUp className="size-3" /> : <ChevronsUpDown className="size-3 opacity-50" />}
                    </button>
                  ) : (
                    c.header
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.map((row) => {
            const key = rowKey(row);
            return (
              <tr
                key={key}
                className={cn("border-b border-border last:border-0", onRowClick && "cursor-pointer hover:bg-hover focus-within:bg-hover", selectedKey === key && "bg-primary/5")}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                onKeyDown={
                  onRowClick
                    ? (e) => {
                        if ((e.key === "Enter" || e.key === " ") && e.target === e.currentTarget) {
                          e.preventDefault();
                          onRowClick(row);
                        }
                      }
                    : undefined
                }
                tabIndex={onRowClick ? 0 : undefined}
              >
                {columns.map((c) => (
                  <td key={c.key} className={cn("h-10 px-3 align-middle first:pl-4 last:pr-4", c.align === "right" && "text-right tabular", c.hideOnMobile && "hidden md:table-cell", c.className)}>
                    {c.cell(row)}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
