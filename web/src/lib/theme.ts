/**
 * 控制台外观：明暗模式、侧边栏样式、布局、主色与全局字号
 * 主色由十六进制色值派生语义色，明暗各算一套
 */

import { flushSync } from 'react-dom'

export type ThemeMode = 'light' | 'dark' | 'system'

export interface TransitionOrigin {
  x: number
  y: number
}

/** 明暗切换的圆形揭示动画，浏览器不支持 View Transitions 时直接执行 */
export function withThemeTransition(origin: TransitionOrigin | null, apply: () => void): void {
  if (typeof document === 'undefined' || typeof window === 'undefined') {
    apply()
    return
  }
  const doc = document as Document & {
    startViewTransition?: (callback: () => void) => { finished: Promise<void> }
  }
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  if (reduce || typeof doc.startViewTransition !== 'function') {
    apply()
    return
  }
  const root = document.documentElement
  root.style.setProperty('--rg-vt-x', `${origin?.x ?? window.innerWidth - 96}px`)
  root.style.setProperty('--rg-vt-y', `${origin?.y ?? 40}px`)
  const transition = doc.startViewTransition(() => {
    flushSync(apply)
  })
  transition.finished
    .catch(() => {})
    .finally(() => {
      root.style.removeProperty('--rg-vt-x')
      root.style.removeProperty('--rg-vt-y')
    })
}
export type SidebarVariant = 'inset' | 'floating' | 'attached'
export type LayoutMode = 'default' | 'compact' | 'full'

export interface Appearance {
  mode: ThemeMode
  primaryColor: string
  fontSizePx: number
  sidebarVariant: SidebarVariant
  layoutMode: LayoutMode
}

export interface ColorPreset {
  id: string
  label: string
  color: string
}

export const FONT_SIZE_MIN_PX = 12
export const FONT_SIZE_MAX_PX = 22

export const DEFAULT_APPEARANCE: Appearance = {
  mode: 'dark',
  primaryColor: '#2389FF',
  fontSizePx: 15,
  sidebarVariant: 'attached',
  layoutMode: 'default',
}

export const COLOR_PRESETS: ColorPreset[] = [
  { id: 'ink', label: '墨色', color: '#1E293B' },
  { id: 'blue', label: '蓝色', color: '#2389FF' },
  { id: 'cyan', label: '青色', color: '#0891B2' },
  { id: 'teal', label: '蓝绿', color: '#0D9488' },
  { id: 'green', label: '绿色', color: '#16A34A' },
  { id: 'violet', label: '紫色', color: '#7C3AED' },
  { id: 'magenta', label: '洋红', color: '#DB2777' },
  { id: 'indigo', label: '靛蓝', color: '#4F46E5' },
  { id: 'slate', label: '石板', color: '#475569' },
]

// 预设主色：明暗两套手工调过，避免自动派生把色相压灰
export const PRESET_TOKENS: Record<string, Record<'light' | 'dark', { primary: string; foreground: string }>> = {
  '#1E293B': { light: { primary: '#1E293B', foreground: '#F8FAFC' }, dark: { primary: '#E2E8F0', foreground: '#0B1220' } },
  '#2389FF': { light: { primary: '#2389FF', foreground: '#FFFFFF' }, dark: { primary: '#5AA9FF', foreground: '#06131F' } },
  '#0891B2': { light: { primary: '#0891B2', foreground: '#FFFFFF' }, dark: { primary: '#38BDF8', foreground: '#04141A' } },
  '#0D9488': { light: { primary: '#0D9488', foreground: '#FFFFFF' }, dark: { primary: '#2DD4BF', foreground: '#04140F' } },
  '#16A34A': { light: { primary: '#16A34A', foreground: '#FFFFFF' }, dark: { primary: '#4ADE80', foreground: '#04140A' } },
  '#7C3AED': { light: { primary: '#7C3AED', foreground: '#FFFFFF' }, dark: { primary: '#A78BFA', foreground: '#120A24' } },
  '#DB2777': { light: { primary: '#DB2777', foreground: '#FFFFFF' }, dark: { primary: '#F472B6', foreground: '#1F0713' } },
  '#4F46E5': { light: { primary: '#4F46E5', foreground: '#FFFFFF' }, dark: { primary: '#818CF8', foreground: '#0B0A1F' } },
  '#475569': { light: { primary: '#475569', foreground: '#FFFFFF' }, dark: { primary: '#94A3B8', foreground: '#0B1220' } },
}

const STORAGE_KEY = 'ransom-guard.appearance'

interface Rgb {
  r: number
  g: number
  b: number
}

interface Hsl {
  h: number
  s: number
  l: number
}

/** 支持三位与六位十六进制，返回大写 #RRGGBB */
export function normalizeHex(value?: string | null): string | null {
  if (!value) return null
  const matched = /^#?([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(value.trim())
  if (!matched) return null
  const hex = matched[1].toUpperCase()
  if (hex.length === 3) {
    return `#${hex[0]}${hex[0]}${hex[1]}${hex[1]}${hex[2]}${hex[2]}`
  }
  return `#${hex}`
}

function hexToRgb(hex: string): Rgb {
  const value = normalizeHex(hex) ?? DEFAULT_APPEARANCE.primaryColor
  return {
    r: parseInt(value.slice(1, 3), 16),
    g: parseInt(value.slice(3, 5), 16),
    b: parseInt(value.slice(5, 7), 16),
  }
}

function rgbToHsl({ r, g, b }: Rgb): Hsl {
  const red = r / 255
  const green = g / 255
  const blue = b / 255
  const max = Math.max(red, green, blue)
  const min = Math.min(red, green, blue)
  const delta = max - min
  const l = (max + min) / 2

  if (delta === 0) return { h: 0, s: 0, l }

  const s = delta / (1 - Math.abs(2 * l - 1))
  let h = 0
  if (max === red) h = ((green - blue) / delta) % 6
  else if (max === green) h = (blue - red) / delta + 2
  else h = (red - green) / delta + 4

  return { h: (h * 60 + 360) % 360, s, l }
}

function hslToHex({ h, s, l }: Hsl): string {
  const chroma = (1 - Math.abs(2 * l - 1)) * s
  const x = chroma * (1 - Math.abs(((h / 60) % 2) - 1))
  const m = l - chroma / 2

  let rgb: [number, number, number]
  if (h < 60) rgb = [chroma, x, 0]
  else if (h < 120) rgb = [x, chroma, 0]
  else if (h < 180) rgb = [0, chroma, x]
  else if (h < 240) rgb = [0, x, chroma]
  else if (h < 300) rgb = [x, 0, chroma]
  else rgb = [chroma, 0, x]

  return `#${rgb
    .map(channel =>
      Math.round((channel + m) * 255)
        .toString(16)
        .padStart(2, '0'),
    )
    .join('')
    .toUpperCase()}`
}

function relativeLuminance({ r, g, b }: Rgb): number {
  const linear = [r, g, b].map(value => {
    const channel = value / 255
    return channel <= 0.03928 ? channel / 12.92 : Math.pow((channel + 0.055) / 1.055, 2.4)
  })
  return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]
}

interface PrimaryTokens {
  primary: string
  primaryForeground: string
}

/** 主色派生：亮色模式压暗、暗色模式提亮，并保证前景对比度 */
export function derivePrimary(hex: string, dark: boolean): PrimaryTokens {
  const preset = PRESET_TOKENS[normalizeHex(hex) ?? '']
  if (preset) {
    const tokens = preset[dark ? 'dark' : 'light']
    return { primary: tokens.primary, primaryForeground: tokens.foreground }
  }

  const base = rgbToHsl(hexToRgb(hex))

  // 近中性色（墨色/石板）保持黑白基调，避免被算成低饱和彩色
  if (base.s <= 0.16) {
    return dark
      ? { primary: '#E2E8F0', primaryForeground: '#0B1220' }
      : { primary: '#1E293B', primaryForeground: '#F8FAFC' }
  }

  const lightness = dark
    ? Math.min(0.8, Math.max(0.6, base.l))
    : Math.min(0.62, Math.max(0.34, base.l))
  const primary = hslToHex({ h: base.h, s: base.s, l: lightness })
  const foreground =
    relativeLuminance(hexToRgb(primary)) > 0.42
      ? hslToHex({ h: base.h, s: Math.min(base.s, 0.4), l: 0.12 })
      : '#FFFFFF'

  return { primary, primaryForeground: foreground }
}

export function prefersDark(): boolean {
  return typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: dark)').matches
}

export function resolveDark(mode: ThemeMode): boolean {
  if (mode === 'system') return prefersDark()
  return mode === 'dark'
}

function isThemeMode(value: unknown): value is ThemeMode {
  return value === 'light' || value === 'dark' || value === 'system'
}

function isSidebarVariant(value: unknown): value is SidebarVariant {
  return value === 'inset' || value === 'floating' || value === 'attached'
}

function isLayoutMode(value: unknown): value is LayoutMode {
  return value === 'default' || value === 'compact' || value === 'full'
}

function normalizeFontSize(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return DEFAULT_APPEARANCE.fontSizePx
  return Math.min(FONT_SIZE_MAX_PX, Math.max(FONT_SIZE_MIN_PX, Math.round(value)))
}

export function loadAppearance(): Appearance {
  if (typeof window === 'undefined') return DEFAULT_APPEARANCE
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY)
    if (!raw) return DEFAULT_APPEARANCE
    const parsed = JSON.parse(raw) as Partial<Appearance> & { primary?: string }

    // 旧版本只存了预设 id，读取时换算成色值
    const legacy = COLOR_PRESETS.find(item => item.id === parsed.primary)?.color
    const color = normalizeHex(parsed.primaryColor) ?? normalizeHex(legacy) ?? DEFAULT_APPEARANCE.primaryColor

    return {
      mode: isThemeMode(parsed.mode) ? parsed.mode : DEFAULT_APPEARANCE.mode,
      primaryColor: color,
      fontSizePx: normalizeFontSize(parsed.fontSizePx),
      sidebarVariant: isSidebarVariant(parsed.sidebarVariant)
        ? parsed.sidebarVariant
        : DEFAULT_APPEARANCE.sidebarVariant,
      layoutMode: isLayoutMode(parsed.layoutMode) ? parsed.layoutMode : DEFAULT_APPEARANCE.layoutMode,
    }
  } catch {
    return DEFAULT_APPEARANCE
  }
}

export function saveAppearance(appearance: Appearance): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(appearance))
  } catch {
    // 隐私模式下不可写，忽略
  }
}

export function applyAppearance(appearance: Appearance): void {
  if (typeof document === 'undefined') return

  const root = document.documentElement
  const dark = resolveDark(appearance.mode)
  const tokens = derivePrimary(appearance.primaryColor, dark)

  root.classList.toggle('dark', dark)
  root.style.colorScheme = dark ? 'dark' : 'light'
  root.style.fontSize = `${appearance.fontSizePx}px`
  root.style.setProperty('--primary', tokens.primary)
  root.style.setProperty('--primary-foreground', tokens.primaryForeground)
  root.style.setProperty('--ring', `color-mix(in oklab, ${tokens.primary} 32%, transparent)`)
  root.style.setProperty('--primary-soft', `color-mix(in oklab, ${tokens.primary} 9%, var(--background))`)

  // 报告页与静态产物读取同一份 localStorage，这里把派生结果也带上，便于排查
  root.dataset.appearance = appearance.mode
  root.dataset.primary = appearance.primaryColor

  syncThemeColor(dark)
}

/**
 * 同步移动端浏览器地址栏底色
 *
 * 直接读 body 的实际背景色：主题里 --app-bg 有多处覆盖，读变量容易拿到
 * 首屏兜底值，导致深色页面顶部留一条浅色边
 */
function syncThemeColor(dark: boolean): void {
  let meta = document.querySelector('meta[name="theme-color"]')
  if (!meta) {
    meta = document.createElement('meta')
    meta.setAttribute('name', 'theme-color')
    document.head.appendChild(meta)
  }
  const bodyBg = getComputedStyle(document.body).backgroundColor
  const rootBg = getComputedStyle(document.documentElement).getPropertyValue('--app-bg').trim()
  const color = bodyBg && bodyBg !== 'rgba(0, 0, 0, 0)' ? bodyBg : rootBg || (dark ? '#0b1220' : '#ffffff')
  meta.setAttribute('content', color)
}
