/**
 * 统一下拉选择：替代原生 <select>，避免各平台弹出系统菜单的割裂感
 *
 * 用法与原生 <select> 基本一致：<Select value={v} onChange={e => setX(e.target.value)}>
 *   <option value="a">A</option>
 * </Select>，内部会解析 option 子节点渲染自定义面板；面板走 portal 并按触发器定位，
 * 在 Drawer / 窄检查器 / 可滚动表格里都不会被裁切。
 */
import {
  Fragment,
  isValidElement,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type ReactNode,
} from 'react'
import { createPortal } from 'react-dom'
import { IconCheck, IconChevronDown } from '@tabler/icons-react'
import clsx from 'clsx'

export interface SelectChangeEvent {
  target: { value: string }
  currentTarget: { value: string }
}

interface SelectOption {
  value: string
  label: ReactNode
  text: string
  disabled?: boolean
}

export interface SelectProps {
  value?: string | number | readonly string[]
  onChange?: (event: SelectChangeEvent) => void
  className?: string
  style?: CSSProperties
  disabled?: boolean
  title?: string
  'aria-label'?: string
  children?: ReactNode
  [key: string]: unknown
}

function flattenText(node: ReactNode): string {
  if (node === null || node === undefined || typeof node === 'boolean') return ''
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(flattenText).join('')
  if (isValidElement(node)) {
    const props = node.props as { children?: ReactNode }
    return flattenText(props.children)
  }
  return ''
}

/** 递归收集 option / optgroup 子节点；条件表达式与 map 数组都在这里展开 */
function collectOptions(children: ReactNode): SelectOption[] {
  const out: SelectOption[] = []
  const walk = (node: ReactNode) => {
    if (node === null || node === undefined || typeof node === 'boolean') return
    if (Array.isArray(node)) {
      node.forEach(walk)
      return
    }
    if (!isValidElement(node)) return
    if (node.type === 'option') {
      const props = node.props as {
        value?: string | number
        disabled?: boolean
        children?: ReactNode
      }
      const text = flattenText(props.children)
      const value = props.value === undefined ? text : String(props.value)
      out.push({ value, label: props.children ?? text, text, disabled: Boolean(props.disabled) })
      return
    }
    if (node.type === Fragment || node.type === 'optgroup') {
      walk((node.props as { children?: ReactNode }).children)
    }
  }
  walk(children)
  return out
}

function sanitizeClass(className?: string): string {
  if (!className) return ''
  // 旧 className 里的 input / select 自带原生箭头与 padding，交给 gs-select-trigger 接管
  return className
    .split(/\s+/)
    .filter(token => token && token !== 'input' && token !== 'select')
    .join(' ')
}

interface MenuStyle {
  left: number
  top?: number
  bottom?: number
  width: number
  maxHeight: number
}

export function Select({
  value,
  onChange,
  className,
  style,
  disabled,
  title,
  children,
  ...rest
}: SelectProps) {
  const options = useMemo(() => collectOptions(children), [children])
  const triggerRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  /** 键盘输入的首字母检索缓冲：长列表里敲字符直接定位选项 */
  const typeaheadRef = useRef({ query: '', at: 0 })
  const [open, setOpen] = useState(false)
  const [menuStyle, setMenuStyle] = useState<MenuStyle | null>(null)
  const [activeIndex, setActiveIndex] = useState(-1)

  const currentValue =
    value === undefined || value === null
      ? ''
      : Array.isArray(value)
        ? String(value[0] ?? '')
        : String(value)
  const matchedOption = options.find(item => item.value === currentValue) ?? options[0]
  const selectedValue = matchedOption?.value ?? ''

  const updatePosition = () => {
    const trigger = triggerRef.current
    if (!trigger) return
    const rect = trigger.getBoundingClientRect()
    const viewportHeight = window.innerHeight
    const viewportWidth = window.innerWidth
    const gap = 4
    const spaceBelow = viewportHeight - rect.bottom - 12
    const spaceAbove = rect.top - 12
    const placement: 'down' | 'up' =
      spaceBelow >= Math.min(260, 140) || spaceBelow >= spaceAbove ? 'down' : 'up'
    // 面板宽度尽量贴合触发器：短下拉（如请求方法）不再突然变成一大块遮住旁边的输入框
    const width = Math.min(Math.max(rect.width, 108), Math.max(160, viewportWidth - 16))
    let left = rect.left
    if (left + width > viewportWidth - 8) left = Math.max(8, viewportWidth - width - 8)
    const maxHeight = Math.min(260, Math.max(120, placement === 'down' ? spaceBelow : spaceAbove))
    setMenuStyle({
      left,
      width,
      maxHeight,
      ...(placement === 'down'
        ? { top: rect.bottom + gap }
        : { bottom: viewportHeight - rect.top + gap }),
    })
  }

  const moveActive = (delta: number) => {
    if (options.length === 0) return
    let next = activeIndex
    for (let step = 0; step < options.length; step++) {
      next = (next + delta + options.length) % options.length
      if (!options[next]?.disabled) {
        setActiveIndex(next)
        return
      }
    }
  }

  const openMenu = () => {
    if (disabled) return
    const index = options.findIndex(item => item.value === selectedValue)
    setActiveIndex(index >= 0 ? index : 0)
    typeaheadRef.current = { query: '', at: 0 }
    updatePosition()
    setOpen(true)
  }

  /** 按输入前缀找下一个可见选项；同一个字母连按会轮转匹配项 */
  const jumpByPrefix = (char: string) => {
    const now = Date.now()
    const previous = typeaheadRef.current
    const repeated = now - previous.at < 700 && previous.query === char && char.length === 1
    const query = repeated ? '' : (now - previous.at < 700 ? previous.query + char : char).toLowerCase()
    typeaheadRef.current = { query: query || char.toLowerCase(), at: now }

    if (options.length === 0) return
    const start = activeIndex >= 0 ? activeIndex + 1 : 0
    for (let step = 0; step < options.length; step++) {
      const index = (start + step) % options.length
      const option = options[index]
      if (!option || option.disabled) continue
      if (option.text.trim().toLowerCase().startsWith(typeaheadRef.current.query)) {
        setActiveIndex(index)
        return
      }
    }
  }

  const closeMenu = () => setOpen(false)

  const choose = (option: SelectOption) => {
    setOpen(false)
    triggerRef.current?.focus()
    if (option.disabled) return
    if (option.value !== selectedValue) {
      onChange?.({
        target: { value: option.value },
        currentTarget: { value: option.value },
      })
    }
  }

  // 打开期间跟随滚动 / 窗口缩放重新定位，避免面板飘走
  useLayoutEffect(() => {
    if (!open) return
    updatePosition()
    const onReflow = () => updatePosition()
    window.addEventListener('resize', onReflow)
    window.addEventListener('scroll', onReflow, true)
    return () => {
      window.removeEventListener('resize', onReflow)
      window.removeEventListener('scroll', onReflow, true)
    }
  }, [open])

  // 点击外部关闭
  useEffect(() => {
    if (!open) return
    const onPointerDown = (event: MouseEvent) => {
      const target = event.target as Node
      if (triggerRef.current?.contains(target)) return
      if (menuRef.current?.contains(target)) return
      closeMenu()
    }
    document.addEventListener('mousedown', onPointerDown, true)
    return () => document.removeEventListener('mousedown', onPointerDown, true)
  }, [open])

  // 键盘移动时把当前项滚入可视区
  useEffect(() => {
    if (!open || activeIndex < 0) return
    const node = menuRef.current?.querySelector<HTMLElement>(`[data-option-index="${activeIndex}"]`)
    node?.scrollIntoView({ block: 'nearest' })
  }, [open, activeIndex])

  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return
    if (!open) {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp' || event.key === 'Enter' || event.key === ' ') {
        event.preventDefault()
        openMenu()
      }
      return
    }
    if (event.key === 'Escape') {
      // 下拉打开时 Esc 只关菜单，别把外层 Drawer / 弹窗一起关掉
      event.preventDefault()
      event.stopPropagation()
      event.nativeEvent.stopImmediatePropagation?.()
      closeMenu()
      return
    }
    if (event.key === 'ArrowDown') {
      event.preventDefault()
      moveActive(1)
      return
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault()
      moveActive(-1)
      return
    }
    if (event.key === 'Home' || event.key === 'End') {
      event.preventDefault()
      const ordered = event.key === 'Home' ? options : [...options].reverse()
      const target = ordered.findIndex(item => !item.disabled)
      if (target >= 0) setActiveIndex(event.key === 'Home' ? target : options.length - 1 - target)
      return
    }
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      const option = options[activeIndex]
      if (option) choose(option)
      return
    }
    if (event.key === 'Tab') {
      closeMenu()
      return
    }
    if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
      event.preventDefault()
      jumpByPrefix(event.key)
    }
  }

  const trigger = (
    <button
      ref={triggerRef}
      type="button"
      title={title}
      disabled={disabled}
      aria-haspopup="listbox"
      aria-expanded={open}
      className={clsx('gs-select-trigger', open && 'is-open', sanitizeClass(className))}
      style={style}
      onClick={() => (open ? closeMenu() : openMenu())}
      onKeyDown={onKeyDown}
      {...rest}
    >
      <span className={clsx('min-w-0 flex-1 truncate', !matchedOption && 'text-subtle')}>
        {matchedOption ? matchedOption.label : ''}
      </span>
      <IconChevronDown size={14} stroke={1.9} className="gs-select-chevron" />
    </button>
  )

  return (
    <>
      {trigger}
      {open && menuStyle && typeof document !== 'undefined'
        ? createPortal(
            <div
              ref={menuRef}
              role="listbox"
              className="rg-select-menu fixed z-[9999] overflow-y-auto rounded-[10px] border border-border bg-card p-1 shadow-xl"
              style={{
                left: menuStyle.left,
                top: menuStyle.top,
                bottom: menuStyle.bottom,
                width: menuStyle.width,
                maxHeight: menuStyle.maxHeight,
              }}
              onMouseDown={event => event.preventDefault()}
            >
              {options.length === 0 ? (
                <div className="px-2 py-1.5 text-xs text-subtle">暂无可选项</div>
              ) : (
                options.map((option, index) => {
                  const selected = option.value === selectedValue
                  const active = index === activeIndex
                  return (
                    <button
                      key={`${option.value}-${index}`}
                      type="button"
                      role="option"
                      aria-selected={selected}
                      aria-disabled={option.disabled}
                      data-option-index={index}
                      disabled={option.disabled}
                      onMouseEnter={() => setActiveIndex(index)}
                      onClick={() => choose(option)}
                      className={clsx(
                        'flex w-full items-center gap-1.5 rounded-[6px] px-2 py-1.5 text-left text-[12.5px] leading-5 transition-colors',
                        option.disabled
                          ? 'cursor-not-allowed opacity-40'
                          : 'cursor-pointer',
                        selected
                          ? 'bg-primary-soft font-medium text-primary'
                          : active
                            ? 'bg-muted text-foreground'
                            : 'text-foreground',
                      )}
                    >
                      <span className="min-w-0 flex-1 truncate" title={option.text}>
                        {option.label}
                      </span>
                      {selected ? (
                        <IconCheck size={13} stroke={2.2} className="shrink-0 text-primary" />
                      ) : null}
                    </button>
                  )
                })
              )}
            </div>,
            document.body,
          )
        : null}
    </>
  )
}
