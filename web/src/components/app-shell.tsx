import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useIsFetching, useIsMutating, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  IconActivity,
  IconAlertTriangle,
  IconArrowUp,
  IconBell,
  IconCommand,
  IconHistory,
  IconKeyboard,
  IconLayoutDashboard,
  IconLayoutGrid,
  IconLogout,
  IconMenu2,
  IconMoon,
  IconPalette,
  IconRefresh,
  IconSearch,
  IconServer2,
  IconSun,
  IconTerminal2,
  IconX,
} from '@tabler/icons-react'
import { NavLink, useLocation, useNavigate } from 'react-router'
import clsx from 'clsx'
import { toast } from 'sonner'
import { AppearancePanel } from '@/components/appearance-panel'
import { CommandPalette, type PaletteAction } from '@/components/command-palette'
import { ShortcutHelp } from '@/components/shortcut-help'
import { useViewer } from '@/components/remote-viewer'
import { api, tokenStore } from '@/lib/api'
import { useTheme } from '@/lib/theme-provider'

interface NavItem {
  to: string
  label: string
  icon: typeof IconLayoutDashboard
  end?: boolean
}

interface NavGroup {
  label: string
  items: NavItem[]
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: '监控',
    items: [{ to: '/', label: '总览', icon: IconLayoutDashboard, end: true }],
  },
  {
    label: '远程',
    items: [
      { to: '/devices', label: '设备与远程', icon: IconServer2 },
      { to: '/wall', label: '屏幕墙', icon: IconLayoutGrid },
      { to: '/sessions', label: '远程会话', icon: IconActivity },
    ],
  },
  {
    label: '运营',
    items: [
      { to: '/alerts', label: '告警', icon: IconBell },
      { to: '/commands', label: '处置命令', icon: IconCommand },
      { to: '/audit', label: '审计', icon: IconHistory },
    ],
  },
]

const MOBILE_TABS: NavItem[] = [
  { to: '/', label: '总览', icon: IconLayoutDashboard, end: true },
  { to: '/devices', label: '设备', icon: IconServer2 },
  { to: '/alerts', label: '告警', icon: IconBell },
  { to: '/commands', label: '命令', icon: IconCommand },
]

const PAGE_META: Array<{ test: RegExp; title: string; subtitle: string }> = [
  { test: /^\/$/, title: '总览', subtitle: '实时掌握设备在线状态、远程连接与安全告警' },
  {
    test: /^\/devices$/,
    title: '设备与远程',
    subtitle: '访问密钥 · 远程桌面 · 文件管理 · 终端 · 摄像头与麦克风',
  },
  {
    test: /^\/wall$/,
    title: '屏幕墙',
    subtitle: '实时查看在线设备屏幕缩略图，一键发起远程控制',
  },
  { test: /^\/sessions$/, title: '远程会话', subtitle: '审批、查看与关闭活跃会话，全流程写入审计' },
  { test: /^\/alerts$/, title: '告警', subtitle: '按严重级别查看并确认终端上报的安全告警' },
  { test: /^\/commands$/, title: '处置命令', subtitle: '下发并审批远程处置动作，执行前经过本地护栏' },
  { test: /^\/audit$/, title: '审计', subtitle: '远程操作与系统变更哈希链留痕' },
]

function resolveMeta(pathname: string) {
  return PAGE_META.find(item => item.test.test(pathname)) ?? PAGE_META[0]
}

function SidebarContent({
  compact,
  online,
  onClose,
  onNavigate,
}: {
  compact: boolean
  online: boolean
  onClose?: () => void
  onNavigate?: () => void
}) {
  const location = useLocation()
  const navRef = useRef<HTMLElement>(null)
  const [indicator, setIndicator] = useState({ left: 0, top: 0, width: 0, height: 0, visible: false })
  const [indicatorReady, setIndicatorReady] = useState(false)

  // 测量当前激活项位置，让高亮胶囊在切换页面时平滑滑动
  // [EN] Measure the active item so the highlight pill glides between pages
  useLayoutEffect(() => {
    const nav = navRef.current
    if (!nav) return
    const update = () => {
      const active = nav.querySelector<HTMLElement>('.nav-item.is-active')
      if (!active) {
        setIndicator(prev => (prev.visible ? { ...prev, visible: false } : prev))
        return
      }
      const navRect = nav.getBoundingClientRect()
      const rect = active.getBoundingClientRect()
      setIndicator({
        left: rect.left - navRect.left + nav.scrollLeft,
        top: rect.top - navRect.top + nav.scrollTop,
        width: rect.width,
        height: rect.height,
        visible: true,
      })
    }
    update()
    const observer = new ResizeObserver(update)
    observer.observe(nav)
    window.addEventListener('resize', update)
    const frame = requestAnimationFrame(() => setIndicatorReady(true))
    return () => {
      cancelAnimationFrame(frame)
      observer.disconnect()
      window.removeEventListener('resize', update)
    }
  }, [location.pathname, compact])

  return (
    <>
      <div
        className={clsx(
          'flex h-16 shrink-0 items-center gap-2.5 border-b border-border px-4',
          compact && 'justify-center px-0',
        )}
      >
        <div className="grid h-8 w-8 shrink-0 place-items-center rounded-[10px] bg-primary text-[12px] font-bold text-primary-fg">
          RG
        </div>
        {compact ? null : (
          <div className="flex min-w-0 flex-col leading-tight">
            <span className="text-[15px] font-semibold tracking-[-0.01em]">Ransom Guard</span>
            <span className="text-xs text-muted-fg">Remote Ops Console</span>
          </div>
        )}
        {onClose ? (
          <button type="button" className="btn-remove ml-auto" onClick={onClose} aria-label="关闭导航">
            <IconX size={14} stroke={1.8} />
          </button>
        ) : null}
      </div>

      <nav
        ref={navRef}
        className={clsx('relative flex flex-1 flex-col overflow-y-auto p-3', compact && 'items-center px-2')}
      >
        <span
          aria-hidden="true"
          className={clsx('rg-nav-indicator', indicatorReady && 'is-ready')}
          style={{
            width: indicator.width,
            height: indicator.height,
            opacity: indicator.visible ? 1 : 0,
            transform: `translate3d(${indicator.left}px, ${indicator.top}px, 0)`,
          }}
        />
        {NAV_GROUPS.map((group, index) => (
          <div
            key={group.label}
            className={clsx(
              'flex flex-col',
              compact && 'items-center',
              index > 0 && compact && 'mt-2 border-t border-border pt-2',
            )}
          >
            {compact ? null : <span className="nav-group-label">{group.label}</span>}
            {group.items.map(item => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                title={compact ? item.label : undefined}
                onClick={onNavigate}
                className={({ isActive }) =>
                  clsx(
                    'nav-item',
                    compact && 'is-compact w-11 justify-center px-0',
                    isActive && 'is-active',
                  )
                }
              >
                <item.icon size={18} stroke={1.7} className="shrink-0" />
                {compact ? null : <span>{item.label}</span>}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>

      {compact ? null : (
        <div className="sidebar-status">
          <span className={clsx('status-dot', online ? 'is-online' : 'is-offline')} />
          <span className="truncate">
            {online ? 'Master 控制面已连接' : 'Master 控制面不可达'}
          </span>
        </div>
      )}
    </>
  )
}

export function AppShell({ children }: { children: ReactNode }) {
  const location = useLocation()
  const navigate = useNavigate()
  const meta = resolveMeta(location.pathname)
  const queryClient = useQueryClient()
  const viewer = useViewer()
  // 只在首次加载、手动刷新与写操作期间显示顶部进度条，避免后台轮询反复闪烁
  const initialLoading = useIsFetching({ predicate: query => query.state.status === 'pending' })
  const anyFetching = useIsFetching() > 0
  const mutating = useIsMutating() > 0
  const fetching = anyFetching
  const { sidebarVariant, layoutMode, dark, setMode, setLayoutMode } = useTheme()
  const [appearanceOpen, setAppearanceOpen] = useState(false)
  const [navOpen, setNavOpen] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [shortcutsOpen, setShortcutsOpen] = useState(false)
  const pendingGRef = useRef(false)
  const [refreshing, setRefreshing] = useState(false)
  const [scrolled, setScrolled] = useState(false)
  const [showTop, setShowTop] = useState(false)
  const showProgress = initialLoading > 0 || refreshing || mutating
  const scrollRef = useRef<HTMLDivElement>(null)
  const progressRef = useRef<HTMLDivElement>(null)
  const sawActivityRef = useRef(false)
  const refreshStartedAtRef = useRef(0)
  const compact = layoutMode === 'compact'
  const hiddenSidebar = layoutMode === 'full'
  const framed = sidebarVariant !== 'attached'

  const health = useQuery({
    queryKey: ['healthz'],
    queryFn: api.overview,
    refetchInterval: 12000,
    retry: false,
  })
  const online = health.isSuccess

  // 活跃远程会话全局提示：右下角常驻显示操作员与目标设备，点击回到远程会话
  // [EN] Global active session pill: shows operator and target device bottom-right, click to reopen
  const sessionsQuery = useQuery({
    queryKey: ['sessions'],
    queryFn: api.sessions,
    refetchInterval: 4000,
  })
  const devicesQuery = useQuery({
    queryKey: ['devices'],
    queryFn: api.devices,
    refetchInterval: 8000,
  })
  const activeSessions = (sessionsQuery.data || []).filter(
    session => session.status === 'REMOTE_SESSION_STATUS_ACTIVE',
  )
  const activeSession = activeSessions[0]
  const viewerOpen = Boolean(viewer.current)
  const prevViewerOpenRef = useRef(false)

  useEffect(() => {
    if (prevViewerOpenRef.current && !viewerOpen) {
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    }
    prevViewerOpenRef.current = viewerOpen
  }, [viewerOpen, queryClient])

  const activeDevice = activeSession
    ? (devicesQuery.data || []).find(device => device.agentId === activeSession.agentId)
    : undefined
  const activeDeviceLabel = activeSession
    ? activeDevice?.hostname || activeDevice?.deviceCode || activeSession.agentId
    : ''

  const logout = () => {
    tokenStore.clear()
    toast.success('已退出登录')
    window.location.reload()
  }

  const refreshAll = useCallback(() => {
    refreshStartedAtRef.current = performance.now()
    setRefreshing(true)
    sawActivityRef.current = false
    void queryClient.invalidateQueries()
    // 兜底收起，避免没有活跃查询时进度条常驻
    window.setTimeout(() => setRefreshing(false), 1200)
    toast.success('已刷新')
  }, [queryClient])

  const paletteActions = useMemo<PaletteAction[]>(
    () => [
      {
        id: 'nav-overview',
        group: '页面',
        label: '总览',
        hint: '设备在线、远程连接与安全告警',
        keywords: 'overview home dashboard',
        icon: IconLayoutDashboard,
        run: () => navigate('/'),
      },
      {
        id: 'nav-devices',
        group: '页面',
        label: '设备与远程',
        hint: '远程桌面、文件、终端、音视频',
        keywords: 'devices remote',
        icon: IconServer2,
        run: () => navigate('/devices'),
      },
      {
        id: 'nav-sessions',
        group: '页面',
        label: '远程会话',
        hint: '查看与关闭活跃会话',
        keywords: 'sessions',
        icon: IconActivity,
        run: () => navigate('/sessions'),
      },
      {
        id: 'nav-alerts',
        group: '页面',
        label: '告警',
        hint: '确认终端上报的安全告警',
        keywords: 'alerts',
        icon: IconBell,
        run: () => navigate('/alerts'),
      },
      {
        id: 'nav-commands',
        group: '页面',
        label: '处置命令',
        hint: '下发并审批远程处置动作',
        keywords: 'commands',
        icon: IconCommand,
        run: () => navigate('/commands'),
      },
      {
        id: 'nav-audit',
        group: '页面',
        label: '审计',
        hint: '远程操作与系统变更哈希链留痕',
        keywords: 'audit logs',
        icon: IconHistory,
        run: () => navigate('/audit'),
      },
      {
        id: 'act-refresh',
        group: '操作',
        label: '刷新全部数据',
        hint: '重新拉取控制台所有查询',
        keywords: 'refresh reload',
        icon: IconRefresh,
        run: refreshAll,
      },
      {
        id: 'act-theme',
        group: '操作',
        label: dark ? '切换到浅色模式' : '切换到深色模式',
        hint: '快速切换控制台明暗主题',
        keywords: 'theme dark light mode',
        icon: dark ? IconSun : IconMoon,
        run: () => setMode(dark ? 'light' : 'dark'),
      },
      {
        id: 'act-appearance',
        group: '操作',
        label: '打开外观设置',
        hint: '主题色、字号、侧边栏样式',
        keywords: 'appearance settings palette',
        icon: IconPalette,
        run: () => setAppearanceOpen(true),
      },
      {
        id: 'act-shortcuts',
        group: '操作',
        label: '查看键盘快捷键',
        hint: '命令面板、页面跳转与缩放快捷键',
        keywords: 'shortcut keyboard help keys',
        icon: IconKeyboard,
        run: () => setShortcutsOpen(true),
      },
      {
        id: 'act-logout',
        group: '操作',
        label: '退出登录',
        hint: '清除本地访问令牌',
        keywords: 'logout sign out',
        icon: IconLogout,
        run: logout,
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [navigate, queryClient, dark, setMode, refreshAll],
  )

  // 手动刷新触发的请求全部结束后立即收起进度条
  useEffect(() => {
    if (anyFetching || mutating) {
      sawActivityRef.current = true
      return
    }
    if (sawActivityRef.current) {
      sawActivityRef.current = false
      // 至少展示 500ms，避免本地接口过快导致进度条一闪而过
      const elapsed = performance.now() - refreshStartedAtRef.current
      const remaining = Math.max(0, 500 - elapsed)
      if (remaining > 0) {
        window.setTimeout(() => setRefreshing(false), remaining)
      } else {
        setRefreshing(false)
      }
    }
  }, [anyFetching, mutating])

  // 切换页面后回到顶部，避免保留上一页滚动位置
  useEffect(() => {
    scrollRef.current?.scrollTo({ top: 0 })
    setScrolled(false)
    setShowTop(false)
    const bar = progressRef.current
    if (bar) {
      bar.style.transform = 'scaleX(0)'
      bar.style.opacity = '0'
    }
  }, [location.pathname])

  useEffect(() => {
    if (!navOpen) return
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setNavOpen(false)
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [navOpen])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPaletteOpen(prev => !prev)
        return
      }
      const target = event.target as HTMLElement | null
      const tag = target?.tagName
      const typing =
        tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable
      if (typing || event.metaKey || event.ctrlKey || event.altKey) return
      if (event.key === '/') {
        event.preventDefault()
        setPaletteOpen(true)
        return
      }
      if (event.key === '?') {
        event.preventDefault()
        setShortcutsOpen(true)
        return
      }
      const key = event.key.toLowerCase()
      if (pendingGRef.current) {
        pendingGRef.current = false
        const routes: Record<string, string> = {
          o: '/',
          d: '/devices',
          a: '/alerts',
          s: '/sessions',
          c: '/commands',
          u: '/audit',
        }
        if (routes[key]) {
          event.preventDefault()
          navigate(routes[key])
        }
        return
      }
      if (key === 'g') {
        pendingGRef.current = true
        window.setTimeout(() => {
          pendingGRef.current = false
        }, 900)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [navigate])

  return (
    <div
      className={clsx(
        'flex h-dvh overflow-hidden bg-app',
        framed ? 'gap-3 p-3 max-lg:gap-0 max-lg:p-0' : 'gap-0 p-0',
      )}
    >
      {showProgress ? <div className="rg-top-progress" aria-hidden="true" /> : null}
      {hiddenSidebar ? null : (
        <aside
          className={clsx(
            'console-sidebar flex shrink-0 flex-col max-lg:hidden',
            framed
              ? clsx(
                  'rounded-[14px] border border-border shadow-sm',
                  sidebarVariant === 'floating' && 'shadow-md',
                )
              : 'border-r border-border',
            compact ? 'w-16' : 'w-52',
          )}
        >
          <SidebarContent compact={compact} online={online} />
        </aside>
      )}

      <main
        className={clsx(
          'console-main flex min-w-0 flex-1 flex-col overflow-hidden bg-background max-lg:rounded-none max-lg:border-0',
          framed && 'rounded-[14px] border border-border',
        )}
      >
        <header
          className={clsx(
            'console-main-head relative flex h-16 shrink-0 items-center justify-between gap-4 border-b border-border px-8 max-lg:h-auto max-lg:flex-wrap max-lg:px-4 max-lg:py-3',
            scrolled && 'is-scrolled',
          )}
        >
          <div ref={progressRef} className="rg-scroll-progress" aria-hidden="true" />
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              className="btn btn-sm btn-ghost lg:hidden"
              title="打开导航"
              onClick={() => setNavOpen(true)}
            >
              <IconMenu2 size={16} stroke={1.7} />
            </button>
            <button
              type="button"
              className="btn btn-sm btn-ghost max-lg:hidden"
              title={compact ? '展开侧边栏' : '收起侧边栏'}
              onClick={() => setLayoutMode(compact ? 'default' : 'compact')}
            >
              <IconMenu2 size={16} stroke={1.7} />
            </button>
            <div className="breadcrumb">
              <span>控制台</span>
              <span className="text-subtle">›</span>
              <strong>{meta.title}</strong>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              className="rg-command-trigger"
              title="打开命令面板（⌘K）"
              onClick={() => setPaletteOpen(true)}
            >
              <IconSearch size={15} stroke={1.8} />
              <span>搜索页面或操作…</span>
              <kbd>⌘K</kbd>
            </button>
            <span className={clsx('sync-status max-sm:hidden', !online && 'is-busy')}>
              <span className="sync-dot" />
              {online ? '已连接' : '重连中'}
            </span>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              title={fetching ? '正在刷新…' : '刷新全部数据'}
              onClick={refreshAll}
            >
              <IconRefresh size={16} stroke={1.7} className={fetching ? 'rg-spin' : undefined} />
            </button>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              title={dark ? '切换到浅色模式' : '切换到深色模式'}
              onClick={event => setMode(dark ? 'light' : 'dark', { x: event.clientX, y: event.clientY })}
            >
              {dark ? <IconSun size={16} stroke={1.7} /> : <IconMoon size={16} stroke={1.7} />}
            </button>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              title="外观设置"
              onClick={() => setAppearanceOpen(true)}
            >
              <IconPalette size={16} stroke={1.7} />
            </button>
            <button
              type="button"
              className="btn btn-sm btn-ghost max-sm:hidden"
              title="退出登录"
              onClick={logout}
            >
              <IconLogout size={16} stroke={1.7} />
            </button>
            <span className="avatar">RG</span>
          </div>
        </header>

        {health.isError ? (
          <div className="rg-offline-bar" role="status">
            <IconAlertTriangle size={14} stroke={1.9} />
            <span>与控制面的连接已中断，正在自动重试</span>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              disabled={health.isFetching}
              onClick={() => void health.refetch()}
            >
              <IconRefresh size={13} stroke={1.8} className={health.isFetching ? 'rg-spin' : undefined} />
              {health.isFetching ? '重试中…' : '立即重试'}
            </button>
          </div>
        ) : null}

        <div
          ref={scrollRef}
          className="scroll-stable flex-1 overflow-y-auto"
          onScroll={event => {
            const el = event.currentTarget
            const next = el.scrollTop > 6
            setScrolled(prev => (prev === next ? prev : next))
            const nextTop = el.scrollTop > 420
            setShowTop(prev => (prev === nextTop ? prev : nextTop))
            const max = el.scrollHeight - el.clientHeight
            const progress = max > 0 ? Math.min(1, Math.max(0, el.scrollTop / max)) : 0
            const bar = progressRef.current
            if (bar) {
              bar.style.transform = `scaleX(${progress})`
              bar.style.opacity = el.scrollTop > 4 ? '1' : '0'
            }
          }}
        >
          <div className="w-full px-8 pb-12 pt-7 max-lg:px-4 max-lg:pb-8 max-lg:pt-4">
            <h1 className="app-title">{meta.title}</h1>
            <p className="app-subtitle mt-1.5">{meta.subtitle}</p>
            <div key={location.pathname} className="page-enter mt-6 flex flex-col gap-5 max-lg:mt-4">
              {children}
            </div>
          </div>
        </div>

        <nav className="rg-mobile-tabbar flex lg:hidden" aria-label="主导航">
          {MOBILE_TABS.map(item => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) => clsx('rg-mobile-tab', isActive && 'is-active')}
            >
              <item.icon size={19} stroke={1.8} />
              <span>{item.label}</span>
            </NavLink>
          ))}
          <button type="button" className="rg-mobile-tab" onClick={() => setNavOpen(true)}>
            <IconMenu2 size={19} stroke={1.8} />
            <span>更多</span>
          </button>
        </nav>
      </main>

      {navOpen ? (
        <div className="nav-drawer-mask" onClick={() => setNavOpen(false)}>
          <aside className="nav-drawer-panel" onClick={event => event.stopPropagation()}>
            <SidebarContent
              compact={false}
              online={online}
              onClose={() => setNavOpen(false)}
              onNavigate={() => setNavOpen(false)}
            />
          </aside>
        </div>
      ) : null}

      <AppearancePanel open={appearanceOpen} onClose={() => setAppearanceOpen(false)} />
      {activeSession && !viewerOpen ? (
        <button
          type="button"
          className="rg-active-pill"
          title="点击回到远程会话"
          onClick={() => viewer.open(activeSession)}
        >
          <span className="rg-live-dot" />
          <span className="rg-active-pill-text">
            {activeSessions.length > 1
              ? `${activeSession.requestedBy || '操作员'} 等 ${activeSessions.length} 个会话正在远控`
              : `${activeSession.requestedBy || '操作员'} 正在远控`}
          </span>
          <span className="rg-active-pill-device">{activeDeviceLabel}</span>
        </button>
      ) : null}

      <button
        type="button"
        className={clsx('rg-back-top', showTop && 'is-visible')}
        title="回到顶部"
        aria-label="回到顶部"
        onClick={() => {
          const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
          scrollRef.current?.scrollTo({ top: 0, behavior: reduce ? 'auto' : 'smooth' })
        }}
      >
        <IconArrowUp size={16} stroke={1.9} />
      </button>

      <CommandPalette open={paletteOpen} actions={paletteActions} onClose={() => setPaletteOpen(false)} />
      <ShortcutHelp open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
    </div>
  )
}

export const ShellIcons = { IconAlertTriangle, IconTerminal2 }
