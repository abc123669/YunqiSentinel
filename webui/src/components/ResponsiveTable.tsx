import type { CSSProperties, ReactNode } from 'react';
import { GlassSurface } from './LiquidGlass';

export interface TableColumn<T> {
  key: string;
  label: string;
  alignEnd?: boolean;
  nowrap?: boolean;
  width?: string;
  render: (row: T) => ReactNode;
}

interface ResponsiveTableProps<T> {
  ariaLabel: string;
  caption?: string;
  columns: TableColumn<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  emptyState?: ReactNode;
  fixedLayout?: boolean;
  minTableWidth?: number;
}

export function ResponsiveTable<T>({
  ariaLabel,
  caption,
  columns,
  rows,
  rowKey,
  onRowClick,
  emptyState,
  fixedLayout = false,
  minTableWidth,
}: ResponsiveTableProps<T>) {
  if (rows.length === 0 && emptyState) {
    return (
      <GlassSurface className="panel" radius={28}>
        {emptyState}
      </GlassSurface>
    );
  }

  const hasExplicitWidths = columns.some((c) => Boolean(c.width));
  const useFixed = fixedLayout || hasExplicitWidths;

  const tableVars: Record<string, string> = {};
  columns.forEach((col, idx) => {
    tableVars[`--label-${idx + 1}`] = `"${col.label.replace(/"/g, '\\"')}"`;
  });
  if (minTableWidth) {
    tableVars['--table-min-width'] = `${minTableWidth}px`;
  }

  const cellClass = (col: TableColumn<T>): string | undefined => {
    const parts: string[] = [];
    if (col.alignEnd) parts.push('col-align-end');
    if (col.nowrap) parts.push('col-nowrap');
    return parts.length > 0 ? parts.join(' ') : undefined;
  };

  return (
    <GlassSurface className="table-wrapper" radius={28} ariaLabel={ariaLabel}>
      <div tabIndex={0} role="region" aria-label={ariaLabel} style={{ overflowX: 'auto' }}>
        <table
          className={useFixed ? 'ys-table ys-table--fixed' : 'ys-table'}
          style={tableVars as CSSProperties}
        >
          {caption ? <caption>{caption}</caption> : null}
          {hasExplicitWidths ? (
            <colgroup>
              {columns.map((col) => (
                <col key={col.key} style={col.width ? { width: col.width } : undefined} />
              ))}
            </colgroup>
          ) : null}
          <thead>
            <tr>
              {columns.map((col) => (
                <th
                  key={col.key}
                  scope="col"
                  className={col.alignEnd ? 'col-align-end' : undefined}
                >
                  {col.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr
                key={rowKey(row)}
                className={onRowClick ? 'is-clickable' : undefined}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
              >
                {columns.map((col, idx) =>
                  idx === 0 ? (
                    <th key={col.key} scope="row" className={cellClass(col)}>
                      {col.render(row)}
                    </th>
                  ) : (
                    <td
                      key={col.key}
                      data-label={col.label}
                      className={cellClass(col)}
                    >
                      {col.render(row)}
                    </td>
                  ),
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </GlassSurface>
  );
}
