import type { ReactNode } from 'react'
import { badgeClass, type BadgeTone } from '@/lib/labels'

export function StatusBadge({ tone, children }: { tone: BadgeTone; children: ReactNode }) {
  return (
    <span className={badgeClass(tone)}>
      <span className="dot" />
      {children}
    </span>
  )
}

export function TableSkeleton({ rows = 4 }: { rows?: number }) {
  const widths = [
    ['18%', '10%', '26%', '14%', '12%'],
    ['22%', '8%', '18%', '16%', '10%'],
    ['16%', '12%', '22%', '12%', '14%'],
    ['20%', '10%', '20%', '14%', '12%'],
  ]
  return (
    <div>
      {Array.from({ length: rows }).map((_, rowIndex) => (
        <div className="skeleton-row" key={rowIndex}>
          {widths[rowIndex % widths.length].map((width, cellIndex) => (
            <span className="skeleton" key={cellIndex} style={{ width }} />
          ))}
        </div>
      ))}
    </div>
  )
}
