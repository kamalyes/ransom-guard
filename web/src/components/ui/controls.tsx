import type { ReactNode } from 'react'
import { IconSearch, IconX } from '@tabler/icons-react'
import clsx from 'clsx'

export function SearchInput({
  value,
  onChange,
  placeholder,
  className,
}: {
  value: string
  onChange: (value: string) => void
  placeholder: string
  className?: string
}) {
  return (
    <div className={clsx('search', className)}>
      <IconSearch size={14} stroke={1.7} />
      <input
        className="input"
        value={value}
        placeholder={placeholder}
        spellCheck={false}
        onChange={event => onChange(event.target.value)}
        onKeyDown={event => {
          if (event.key === 'Escape' && value) {
            event.preventDefault()
            onChange('')
          }
        }}
      />
      {value ? (
        <button
          type="button"
          className="rg-search-clear"
          aria-label="清空搜索"
          title="清空搜索（Esc）"
          onClick={() => onChange('')}
        >
          <IconX size={12} stroke={2} />
        </button>
      ) : null}
    </div>
  )
}

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  className,
}: {
  options: Array<{ value: T; label: ReactNode }>
  value: T
  onChange: (value: T) => void
  className?: string
}) {
  return (
    <div className={clsx('segmented', className)}>
      {options.map(option => (
        <button
          type="button"
          key={option.value}
          className={clsx(option.value === value && 'is-active')}
          onClick={() => onChange(option.value)}
        >
          {option.label}
        </button>
      ))}
    </div>
  )
}

export function Meter({
  label,
  percent,
  detail,
}: {
  label: string
  percent?: number | null
  detail?: string
}) {
  const value = typeof percent === 'number' && Number.isFinite(percent) ? Math.min(100, Math.max(0, percent)) : null
  const fillClass = value === null ? 'meter-fill' : value >= 85 ? 'meter-fill is-bad' : value >= 60 ? 'meter-fill is-warn' : 'meter-fill'

  return (
    <div className="meter">
      <div className="meter-head">
        <span>{label}</span>
        <span className="meter-value">{value === null ? '—' : `${value.toFixed(1)}%`}</span>
      </div>
      <div className="meter-track">
        <div className={fillClass} style={{ width: `${value ?? 0}%` }} />
      </div>
      {detail ? <span className="hint">{detail}</span> : null}
    </div>
  )
}

export function Field({
  label,
  required,
  hint,
  children,
  className,
}: {
  label: ReactNode
  required?: boolean
  hint?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <div className={clsx('field', className)}>
      <label>
        <span>
          {label}
          {required ? <span className="req">*</span> : null}
        </span>
      </label>
      {children}
      {hint ? <span className="hint">{hint}</span> : null}
    </div>
  )
}
