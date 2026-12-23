import { useEffect, useRef, useState, type ReactNode } from 'react'
import clsx from 'clsx'

/** 数字平滑过渡：数据刷新时避免统计值生硬跳变 */
export function AnimatedNumber({ value, duration = 480 }: { value: number; duration?: number }) {
  const [display, setDisplay] = useState(value)
  const currentRef = useRef(value)

  useEffect(() => {
    const target = Number.isFinite(value) ? value : 0
    if (currentRef.current === target) return
    if (typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      currentRef.current = target
      setDisplay(target)
      return
    }
    const from = currentRef.current
    const start = performance.now()
    let frame = 0
    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration)
      const eased = 1 - Math.pow(1 - progress, 3)
      const next = Math.round(from + (target - from) * eased)
      currentRef.current = next
      setDisplay(next)
      if (progress < 1) {
        frame = requestAnimationFrame(tick)
      } else {
        currentRef.current = target
        setDisplay(target)
      }
    }
    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [value, duration])

  return <>{display}</>
}

export function Panel({ children, className }: { children: ReactNode; className?: string }) {
  return <section className={clsx('panel', className)}>{children}</section>
}

export function PanelHead({
  title,
  subtitle,
  actions,
}: {
  title: string
  subtitle?: ReactNode
  actions?: ReactNode
}) {
  return (
    <div className="panel-head">
      <div className="panel-title">
        <h2>{title}</h2>
        {subtitle ? <span className="panel-sub">{subtitle}</span> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  )
}

export function Kpi({
  label,
  value,
  foot,
  tone,
  loading = false,
}: {
  label: string
  value: ReactNode
  foot?: ReactNode
  tone?: 'good' | 'bad' | 'info'
  loading?: boolean
}) {
  return (
    <div className="kpi">
      <span className="kpi-label">{label}</span>
      {loading ? (
        <span className="skeleton h-8 w-24" />
      ) : (
        <span className={clsx('kpi-value', tone && `is-${tone}`)}>{value}</span>
      )}
      {foot ? <span className="kpi-foot">{foot}</span> : null}
    </div>
  )
}

export function EmptyState({
  icon,
  title,
  hint,
  action,
}: {
  icon?: ReactNode
  title: string
  hint?: string
  action?: ReactNode
}) {
  return (
    <div className="empty-state">
      <div className="empty-icon">{icon ?? '∅'}</div>
      <p className="empty-title">{title}</p>
      {hint ? <span className="empty-hint">{hint}</span> : null}
      {action}
    </div>
  )
}

/** 汇总条：可点击筛选的统计格，支持选中态与筛选 */
export interface SummaryStripItem {
  key: string
  label: ReactNode
  value: ReactNode
  sub?: ReactNode
  tone?: 'default' | 'warning' | 'danger' | 'success'
  onClick?: () => void
  active?: boolean
}

const SUMMARY_TONE: Record<NonNullable<SummaryStripItem['tone']>, string> = {
  default: 'text-foreground',
  warning: 'text-warning',
  danger: 'text-danger',
  success: 'text-success',
}

export function SummaryStrip({
  items,
  loading = false,
  className,
}: {
  items: SummaryStripItem[]
  loading?: boolean
  className?: string
}) {
  return (
    <div
      className={clsx(
        'grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-border bg-border',
        items.length >= 5
          ? 'md:grid-cols-3 xl:grid-cols-5'
          : items.length === 4
            ? 'xl:grid-cols-4'
            : 'md:grid-cols-3',
        className,
      )}
    >
      {items.map(item => {
        const body = (
          <>
            <span className="flex max-w-full items-center text-xs text-muted-fg">{item.label}</span>
            {loading ? (
              <span className="skeleton h-7 w-20" />
            ) : (
              <span
                className={clsx(
                  'max-w-full truncate text-lg font-semibold tabular-nums',
                  SUMMARY_TONE[item.tone ?? 'default'],
                )}
              >
                {typeof item.value === 'number' ? <AnimatedNumber value={item.value} /> : item.value}
              </span>
            )}
            {item.sub ? (
              <span className="line-clamp-2 max-w-full text-xs tabular-nums text-muted-fg">{item.sub}</span>
            ) : null}
          </>
        )
        const cellClass = clsx(
          'relative isolate flex min-w-0 flex-col items-start gap-0.5 bg-card px-4 py-3 text-left',
          item.active &&
            "before:pointer-events-none before:absolute before:inset-1 before:-z-10 before:rounded-lg before:bg-primary/8 before:ring-1 before:ring-primary/35 before:content-['']",
        )
        return item.onClick ? (
          <button
            key={item.key}
            type="button"
            aria-pressed={item.active}
            className={clsx(
              cellClass,
              'cursor-pointer transition-colors hover:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset',
            )}
            onClick={item.onClick}
          >
            {body}
          </button>
        ) : (
          <div key={item.key} className={cellClass}>
            {body}
          </div>
        )
      })}
    </div>
  )
}
