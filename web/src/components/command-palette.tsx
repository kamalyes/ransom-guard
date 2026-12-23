import { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { IconCornerDownLeft, IconSearch } from '@tabler/icons-react'
import clsx from 'clsx'

export interface PaletteAction {
  id: string
  group: string
  label: string
  hint?: string
  keywords?: string
  icon: typeof IconSearch
  run: () => void
}

const RECENT_KEY = 'rg_palette_recent'

/** 读取最近使用过的命令面板动作 ID */
function readRecent(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_KEY)
    const list: unknown = raw ? JSON.parse(raw) : []
    return Array.isArray(list)
      ? list.filter((item): item is string => typeof item === 'string').slice(0, 4)
      : []
  } catch {
    return []
  }
}

/** 记录最近使用的动作，最多保留 4 条 */
function rememberRecent(id: string) {
  try {
    const next = [id, ...readRecent().filter(item => item !== id)].slice(0, 4)
    localStorage.setItem(RECENT_KEY, JSON.stringify(next))
  } catch {
    /* 本地存储不可用时忽略 */
  }
}

/** 命中片段高亮，帮助快速确认搜索目标 */
function Highlight({ text, query }: { text: string; query: string }) {
  const target = query.trim().toLowerCase()
  if (!target) return <>{text}</>
  const index = text.toLowerCase().indexOf(target)
  if (index < 0) return <>{text}</>
  return (
    <>
      {text.slice(0, index)}
      <mark className="rg-mark">{text.slice(index, index + target.length)}</mark>
      {text.slice(index + target.length)}
    </>
  )
}

export function CommandPalette({
  open,
  actions,
  onClose,
}: {
  open: boolean
  actions: PaletteAction[]
  onClose: () => void
}) {
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const [rendered, setRendered] = useState(open)
  const [recent, setRecent] = useState<string[]>(readRecent)
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)

  // 关闭时保留一帧播放退场动画
  useEffect(() => {
    if (open) {
      setRendered(true)
      return
    }
    const timer = window.setTimeout(() => setRendered(false), 160)
    return () => window.clearTimeout(timer)
  }, [open])

  useEffect(() => {
    if (!open) return
    setQuery('')
    setActive(0)
    setRecent(readRecent())
    // 关闭后把焦点还给触发前的元素
    const previousFocus = document.activeElement as HTMLElement | null
    return () => {
      if (previousFocus && typeof previousFocus.focus === 'function') {
        previousFocus.focus({ preventScroll: true })
      }
    }
  }, [open])

  // 等面板真正挂载后再聚焦输入框，避免首帧 ref 为空
  useEffect(() => {
    if (!open || !rendered) return
    const frame = requestAnimationFrame(() => inputRef.current?.focus())
    return () => cancelAnimationFrame(frame)
  }, [open, rendered])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) {
      if (recent.length === 0) return actions
      const recentItems = recent
        .map(id => actions.find(action => action.id === id))
        .filter((action): action is PaletteAction => Boolean(action))
        .map(action => ({ ...action, group: '最近使用' }))
      const seen = new Set(recentItems.map(action => action.id))
      return [...recentItems, ...actions.filter(action => !seen.has(action.id))]
    }
    return actions.filter(action =>
      `${action.label} ${action.hint || ''} ${action.keywords || ''} ${action.group}`.toLowerCase().includes(q),
    )
  }, [actions, query, recent])

  useEffect(() => {
    setActive(0)
  }, [query])

  useEffect(() => {
    if (!open) return
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault()
        onClose()
        return
      }
      if (event.key === 'ArrowDown') {
        event.preventDefault()
        if (filtered.length > 0) setActive(index => (index + 1) % filtered.length)
        return
      }
      if (event.key === 'ArrowUp') {
        event.preventDefault()
        if (filtered.length > 0) setActive(index => (index - 1 + filtered.length) % filtered.length)
        return
      }
      if (event.key === 'Enter') {
        event.preventDefault()
        const item = filtered[active]
        if (item) {
          rememberRecent(item.id)
          item.run()
          onClose()
        }
      }
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [open, filtered, active, onClose])

  useEffect(() => {
    const node = listRef.current?.querySelector<HTMLElement>('[data-active="true"]')
    node?.scrollIntoView({ block: 'nearest' })
  }, [active])

  if (!rendered) return null

  return createPortal(
    <div
      className={clsx('rg-palette-mask', !open && 'is-leaving')}
      onMouseDown={event => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div className="rg-palette" role="dialog" aria-modal="true" aria-label="命令面板">
        <div className="rg-palette-input">
          <IconSearch size={18} stroke={1.8} />
          <input
            ref={inputRef}
            value={query}
            spellCheck={false}
            placeholder="搜索页面或操作…"
            onChange={event => setQuery(event.target.value)}
          />
          <kbd>ESC</kbd>
        </div>
        <div ref={listRef} className="rg-palette-list">
          {filtered.length === 0 ? (
            <div className="rg-palette-empty">没有匹配的页面或操作</div>
          ) : (
            filtered.map((item, index) => {
              const showGroup = index === 0 || filtered[index - 1].group !== item.group
              return (
                <div key={item.id}>
                  {showGroup ? <div className="rg-palette-group">{item.group}</div> : null}
                  <button
                    type="button"
                    data-active={index === active}
                    className={`rg-palette-item ${index === active ? 'is-active' : ''}`}
                    onMouseEnter={() => setActive(index)}
                    onClick={() => {
                      rememberRecent(item.id)
                      item.run()
                      onClose()
                    }}
                  >
                    <span className="rg-palette-icon">
                      <item.icon size={16} stroke={1.7} />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium">
                        <Highlight text={item.label} query={query} />
                      </span>
                      {item.hint ? (
                        <span className="block truncate text-xs text-muted-fg">
                          <Highlight text={item.hint} query={query} />
                        </span>
                      ) : null}
                    </span>
                    {index === active ? (
                      <IconCornerDownLeft size={14} stroke={1.7} className="shrink-0 text-subtle" />
                    ) : null}
                  </button>
                </div>
              )
            })
          )}
        </div>
        <div className="rg-palette-foot">
          <span>
            <kbd>↑</kbd>
            <kbd>↓</kbd> 选择
          </span>
          <span>
            <kbd>↵</kbd> 执行
          </span>
          <span>
            <kbd>?</kbd> 快捷键
          </span>
          <span className="ml-auto">
            {query.trim() ? `匹配 ${filtered.length} 项` : 'Ransom Guard 快捷命令'}
          </span>
        </div>
      </div>
    </div>,
    document.body,
  )
}
