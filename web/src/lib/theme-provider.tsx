import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import {
  DEFAULT_APPEARANCE,
  applyAppearance,
  loadAppearance,
  resolveDark,
  saveAppearance,
  withThemeTransition,
  type Appearance,
  type LayoutMode,
  type SidebarVariant,
  type ThemeMode,
  type TransitionOrigin,
} from './theme'

/** 外观上下文：设置面板修改后立即生效并持久化 */

interface ThemeContextValue extends Appearance {
  dark: boolean
  setMode: (mode: ThemeMode, origin?: TransitionOrigin) => void
  setPrimaryColor: (color: string) => void
  setFontSize: (size: number) => void
  setSidebarVariant: (variant: SidebarVariant) => void
  setLayoutMode: (mode: LayoutMode) => void
  reset: () => void
}

const ThemeContext = createContext<ThemeContextValue>({
  ...DEFAULT_APPEARANCE,
  dark: false,
  setMode: () => undefined,
  setPrimaryColor: () => undefined,
  setFontSize: () => undefined,
  setSidebarVariant: () => undefined,
  setLayoutMode: () => undefined,
  reset: () => undefined,
})

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [appearance, setAppearance] = useState<Appearance>(() => loadAppearance())
  const dark = resolveDark(appearance.mode)

  const update = useCallback((patch: Partial<Appearance>) => {
    setAppearance(prev => {
      const next = { ...prev, ...patch }
      applyAppearance(next)
      saveAppearance(next)
      return next
    })
  }, [])

  // 跟随系统时响应系统主题切换
  useEffect(() => {
    if (appearance.mode !== 'system' || typeof window === 'undefined') return
    const media = window.matchMedia('(prefers-color-scheme: dark)')
    const onChange = () => applyAppearance(loadAppearance())
    media.addEventListener('change', onChange)
    return () => media.removeEventListener('change', onChange)
  }, [appearance.mode])

  useEffect(() => {
    applyAppearance(appearance)
    // 只在首次挂载时兜底应用，后续由 update 负责
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const value = useMemo<ThemeContextValue>(
    () => ({
      ...appearance,
      dark,
      setMode: (mode, origin) => {
        if (resolveDark(mode) === dark) {
          update({ mode })
          return
        }
        withThemeTransition(origin ?? null, () => update({ mode }))
      },
      setPrimaryColor: color => update({ primaryColor: color }),
      setFontSize: fontSizePx => update({ fontSizePx }),
      setSidebarVariant: sidebarVariant => update({ sidebarVariant }),
      setLayoutMode: layoutMode => update({ layoutMode }),
      reset: () => update(DEFAULT_APPEARANCE),
    }),
    [appearance, dark, update],
  )

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
}

export function useTheme(): ThemeContextValue {
  return useContext(ThemeContext)
}
