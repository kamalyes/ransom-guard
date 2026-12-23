import { useEffect, useRef } from 'react'
import { createPortal } from 'react-dom'

const GROUPS: Array<{ title: string; items: Array<{ keys: string[]; label: string }> }> = [
  {
    title: '全局',
    items: [
      { keys: ['⌘', 'K'], label: '打开命令面板' },
      { keys: ['/'], label: '快速搜索与跳转' },
      { keys: ['?'], label: '查看快捷键' },
      { keys: ['Esc'], label: '关闭弹层 / 清空搜索' },
    ],
  },
  {
    title: '页面跳转（先按 G 再按目标键）',
    items: [
      { keys: ['G', 'O'], label: '总览' },
      { keys: ['G', 'D'], label: '设备' },
      { keys: ['G', 'A'], label: '告警' },
      { keys: ['G', 'S'], label: '会话' },
      { keys: ['G', 'C'], label: '处置命令' },
      { keys: ['G', 'U'], label: '审计' },
    ],
  },
  {
    title: '远程查看器',
    items: [
      { keys: ['Ctrl / ⌘', '滚轮'], label: '缩放远程画面' },
      { keys: ['↑', '↓'], label: '命令面板上下选择' },
      { keys: ['↵'], label: '执行当前命令' },
    ],
  },
]

export function ShortcutHelp({ open, onClose }: { open: boolean; onClose: () => void }) {
  const panelRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.stopPropagation()
        onClose()
      }
    }
    document.addEventListener('keydown', onKeyDown)
    const frame = requestAnimationFrame(() => panelRef.current?.focus())
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      cancelAnimationFrame(frame)
    }
  }, [open, onClose])

  if (!open) return null

  return createPortal(
    <div
      className="rg-viewer-mask fixed inset-0 z-[60] flex items-center justify-center bg-black/55 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        ref={panelRef}
        tabIndex={-1}
        className="rg-shortcut-panel"
        onClick={event => event.stopPropagation()}
      >
        <div className="rg-shortcut-head">
          <div>
            <div className="text-sm font-semibold">键盘快捷键</div>
            <div className="text-[11px] text-muted-fg">先按 G 再按目标键可快速切换页面</div>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            关闭
          </button>
        </div>
        <div className="rg-shortcut-grid">
          {GROUPS.map(group => (
            <section key={group.title}>
              <h4>{group.title}</h4>
              <ul>
                {group.items.map(item => (
                  <li key={`${group.title}-${item.label}`}>
                    <span>{item.label}</span>
                    <span className="rg-shortcut-keys">
                      {item.keys.map(key => (
                        <kbd key={key}>{key}</kbd>
                      ))}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      </div>
    </div>,
    document.body,
  )
}
