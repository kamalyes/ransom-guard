import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { IconCheck, IconRefresh, IconX } from '@tabler/icons-react'
import clsx from 'clsx'
import { useTheme } from '@/lib/theme-provider'
import {
  COLOR_PRESETS,
  DEFAULT_APPEARANCE,
  FONT_SIZE_MAX_PX,
  FONT_SIZE_MIN_PX,
  normalizeHex,
  type LayoutMode,
  type SidebarVariant,
  type ThemeMode,
} from '@/lib/theme'

const MODES: Array<{ value: ThemeMode; label: string }> = [
  { value: 'light', label: '浅色' },
  { value: 'dark', label: '深色' },
  { value: 'system', label: '跟随系统' },
]

const SIDEBAR_VARIANTS: Array<{ value: SidebarVariant; label: string }> = [
  { value: 'inset', label: '内嵌' },
  { value: 'floating', label: '悬浮' },
  { value: 'attached', label: '贴边' },
]

const LAYOUT_MODES: Array<{ value: LayoutMode; label: string }> = [
  { value: 'default', label: '展开' },
  { value: 'compact', label: '紧凑' },
  { value: 'full', label: '全屏' },
]

function PanelSection({
  title,
  hint,
  side,
  children,
}: {
  title: string
  hint?: string
  side?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="panel-section">
      <div className="panel-section-head">
        <h4>{title}</h4>
        {side ? <span className="panel-section-side">{side}</span> : null}
      </div>
      {children}
      {hint ? <p className="panel-section-hint">{hint}</p> : null}
    </section>
  )
}

/** 外观设置抽屉：明暗模式、侧边栏样式、布局、主题色与全局字号 */
export function AppearancePanel({ open, onClose }: { open: boolean; onClose: () => void }) {
  const {
    mode,
    dark,
    primaryColor,
    fontSizePx,
    sidebarVariant,
    layoutMode,
    setMode,
    setPrimaryColor,
    setFontSize,
    setSidebarVariant,
    setLayoutMode,
    reset,
  } = useTheme()

  const [hexDraft, setHexDraft] = useState(primaryColor)

  useEffect(() => {
    setHexDraft(primaryColor)
  }, [primaryColor])

  const normalized = useMemo(() => normalizeHex(hexDraft), [hexDraft])

  if (!open) return null

  const unchanged =
    mode === DEFAULT_APPEARANCE.mode &&
    primaryColor === DEFAULT_APPEARANCE.primaryColor &&
    fontSizePx === DEFAULT_APPEARANCE.fontSizePx &&
    sidebarVariant === DEFAULT_APPEARANCE.sidebarVariant &&
    layoutMode === DEFAULT_APPEARANCE.layoutMode

  return (
    <div
      className="drawer-mask"
      onClick={event => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div className="drawer" role="dialog" aria-modal="true" aria-label="外观设置">
        <div className="drawer-head">
          <div>
            <h3>外观设置</h3>
            <p className="text-xs text-muted-fg">控制台与报告页共用同一套主题</p>
          </div>
          <button type="button" className="btn-remove" onClick={onClose} aria-label="关闭">
            <IconX size={14} stroke={1.8} />
          </button>
        </div>

        <div className="drawer-body">
          <PanelSection
            title="主题模式"
            hint={mode === 'system' ? `当前跟随系统：${dark ? '深色' : '浅色'}` : undefined}
          >
            <div className="option-grid grid-cols-3">
              {MODES.map(item => (
                <button
                  type="button"
                  key={item.value}
                  className={clsx('option-card', mode === item.value && 'is-active')}
                  onClick={() => setMode(item.value)}
                >
                  <span className={clsx('thumb', `thumb-mode-${item.value}`)}>
                    <i />
                    <i />
                    <i />
                  </span>
                  <span className="option-label">{item.label}</span>
                </button>
              ))}
            </div>
          </PanelSection>

          <PanelSection title="侧边栏样式">
            <div className="option-grid grid-cols-3">
              {SIDEBAR_VARIANTS.map(item => (
                <button
                  type="button"
                  key={item.value}
                  className={clsx('option-card', sidebarVariant === item.value && 'is-active')}
                  onClick={() => setSidebarVariant(item.value)}
                >
                  <span className={clsx('thumb', 'thumb-layout', `thumb-sidebar-${item.value}`)}>
                    <b />
                    <i />
                    <i />
                  </span>
                  <span className="option-label">{item.label}</span>
                </button>
              ))}
            </div>
          </PanelSection>

          <PanelSection title="布局">
            <div className="option-grid grid-cols-3">
              {LAYOUT_MODES.map(item => (
                <button
                  type="button"
                  key={item.value}
                  className={clsx('option-card', layoutMode === item.value && 'is-active')}
                  onClick={() => setLayoutMode(item.value)}
                >
                  <span className={clsx('thumb', 'thumb-layout', `thumb-mode-layout-${item.value}`)}>
                    <b />
                    <i />
                    <i />
                  </span>
                  <span className="option-label">{item.label}</span>
                </button>
              ))}
            </div>
          </PanelSection>

          <PanelSection
            title="主题色"
            side={<span className="font-mono text-xs uppercase text-muted-fg">{normalized ?? primaryColor}</span>}
            hint="主色会派生按钮、选中态与图表配色，明暗两套自动计算前景对比度"
          >
            <div className="color-grid">
              {COLOR_PRESETS.map(item => {
                const active = normalized === item.color
                return (
                  <button
                    type="button"
                    key={item.id}
                    className={clsx('color-dot', active && 'is-active')}
                    style={{ backgroundColor: item.color }}
                    title={item.label}
                    aria-label={item.label}
                    aria-pressed={active}
                    onClick={() => setPrimaryColor(item.color)}
                  >
                    {active ? <IconCheck size={14} stroke={3} /> : null}
                  </button>
                )
              })}
            </div>
            <div className="color-custom">
              <input
                type="color"
                className="color-picker"
                value={normalized ?? primaryColor}
                onChange={event => setPrimaryColor(event.target.value.toUpperCase())}
                aria-label="自定义主色"
              />
              <input
                className="input font-mono"
                value={hexDraft}
                spellCheck={false}
                placeholder="#2389FF"
                onChange={event => {
                  const next = event.target.value.toUpperCase()
                  setHexDraft(next)
                  const parsed = normalizeHex(next)
                  if (parsed) setPrimaryColor(parsed)
                }}
                onBlur={() => setHexDraft(normalized ?? primaryColor)}
              />
            </div>
          </PanelSection>

          <PanelSection
            title="全局字号"
            side={<span className="font-mono text-xs text-muted-fg">{fontSizePx}px</span>}
            hint="影响控制台与报告页的正文字号，表格与卡片高度保持不变"
          >
            <input
              type="range"
              className="range"
              min={FONT_SIZE_MIN_PX}
              max={FONT_SIZE_MAX_PX}
              step={1}
              value={fontSizePx}
              onChange={event => setFontSize(Number(event.target.value))}
            />
            <div className="flex justify-between text-xs text-subtle">
              <span>{FONT_SIZE_MIN_PX}px</span>
              <span>{FONT_SIZE_MAX_PX}px</span>
            </div>
          </PanelSection>
        </div>

        <div className="border-t border-border px-5 py-3.5">
          <button type="button" className="btn btn-sm w-full" onClick={reset} disabled={unchanged}>
            <IconRefresh size={14} stroke={1.8} />
            恢复默认外观
          </button>
        </div>
      </div>
    </div>
  )
}
