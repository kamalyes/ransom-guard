import type { ReactNode } from 'react'

/** 搜索关键词命中高亮，表格与列表通用 */
export function HighlightText({
  text,
  query,
  className,
}: {
  text: string
  query?: string
  className?: string
}) {
  const value = text || ''
  const target = (query || '').trim().toLowerCase()
  if (!target) return <span className={className}>{value}</span>
  const lower = value.toLowerCase()
  const parts: ReactNode[] = []
  let from = 0
  let index = lower.indexOf(target, from)
  let key = 0
  while (index >= 0) {
    if (index > from) parts.push(value.slice(from, index))
    parts.push(
      <mark key={key++} className="rg-mark">
        {value.slice(index, index + target.length)}
      </mark>,
    )
    from = index + target.length
    index = lower.indexOf(target, from)
  }
  if (from < value.length) parts.push(value.slice(from))
  return <span className={className}>{parts}</span>
}
