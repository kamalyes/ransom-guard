/**
 * 右侧抽屉：表单类操作统一放这里
 *
 * 相比弹窗，抽屉保留左侧列表上下文，长表单滚动时头部与底部按钮固定不动，
 * 交互参考 MeterSphere 的 createAndEditPlanDrawer
 */
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { IconX } from '@tabler/icons-react'
import clsx from 'clsx'

// 多个 Drawer 叠开（如环境配置里打开函数手册）时，只让最上层响应 Esc，避免一次关掉两层
const openDrawers: symbol[] = []

export function Drawer({
  open,
  title,
  subtitle,
  width = 760,
  children,
  footer,
  onClose,
}: {
  open: boolean
  title: ReactNode
  subtitle?: ReactNode
  /** 最大宽度，宽表单可到 900 */
  width?: number
  children: ReactNode
  footer?: ReactNode
  onClose: () => void
}) {
  // 挂载后再切 translate，浏览器才会播放滑入过渡
  const [visible, setVisible] = useState(false)
  const [mounted, setMounted] = useState(open)
  const stackId = useRef(Symbol('drawer')).current
  const panelRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (open) {
      setMounted(true)
      const frame = requestAnimationFrame(() => setVisible(true))
      return () => cancelAnimationFrame(frame)
    }
    setVisible(false)
    const timer = window.setTimeout(() => setMounted(false), 300)
    return () => window.clearTimeout(timer)
  }, [open])

  useEffect(() => {
    if (!open) return
    openDrawers.push(stackId)
    const previousFocus = document.activeElement as HTMLElement | null
    const isTopmost = () => openDrawers[openDrawers.length - 1] === stackId
    const onKeyDown = (event: KeyboardEvent) => {
      if (!isTopmost()) return
      if (event.key === 'Escape') {
        event.preventDefault()
        onClose()
        return
      }
      if (event.key !== 'Tab') return
      const panel = panelRef.current
      if (!panel) return
      // 焦点圈定在抽屉内，Tab 与 Shift+Tab 循环
      // [EN] Keep focus inside the drawer; Tab and Shift+Tab wrap around
      const nodes = Array.from(
        panel.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter(node => node.offsetParent !== null)
      if (nodes.length === 0) {
        event.preventDefault()
        panel.focus({ preventScroll: true })
        return
      }
      const first = nodes[0]
      const last = nodes[nodes.length - 1]
      const active = document.activeElement
      if (event.shiftKey) {
        if (active === first || !panel.contains(active)) {
          event.preventDefault()
          last.focus()
        }
      } else if (active === last || !panel.contains(active)) {
        event.preventDefault()
        first.focus()
      }
    }
    document.addEventListener('keydown', onKeyDown)
    const previous = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    const frame = requestAnimationFrame(() => panelRef.current?.focus({ preventScroll: true }))
    return () => {
      const index = openDrawers.indexOf(stackId)
      if (index >= 0) openDrawers.splice(index, 1)
      cancelAnimationFrame(frame)
      document.removeEventListener('keydown', onKeyDown)
      document.body.style.overflow = previous
      if (previousFocus && typeof previousFocus.focus === 'function') {
        previousFocus.focus({ preventScroll: true })
      }
    }
  }, [open, onClose, stackId])

  if (!mounted) return null

  return (
    <div className={clsx('rg-drawer-mask fixed inset-0 z-50 bg-black/40', !open && 'is-leaving')} onClick={onClose}>
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        tabIndex={-1}
        className={clsx(
          'rg-drawer-panel absolute inset-y-0 right-0 flex w-full flex-col border-l border-border bg-card shadow-2xl',
          'transition-transform duration-200 ease-out',
          visible ? 'translate-x-0' : 'translate-x-full',
        )}
        style={{ maxWidth: width }}
        onClick={event => event.stopPropagation()}
      >
        <div className="flex shrink-0 items-start justify-between gap-3 border-b border-border px-5 py-3.5">
          <div className="flex min-w-0 flex-col gap-0.5">
            <h3 className="truncate text-[15px] font-semibold tracking-[-0.01em]">{title}</h3>
            {subtitle ? <span className="truncate text-xs text-muted-fg">{subtitle}</span> : null}
          </div>
          <button type="button" className="btn-remove" onClick={onClose} aria-label="关闭">
            <IconX size={16} stroke={1.8} />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer ? (
          <div className="flex shrink-0 items-center gap-2 border-t border-border px-5 py-3">
            {footer}
          </div>
        ) : null}
      </div>
    </div>
  )
}
