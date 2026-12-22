import { useState, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  IconActivity,
  IconAlertTriangle,
  IconBell,
  IconCommand,
  IconHistory,
  IconLayoutDashboard,
  IconLogout,
  IconMenu2,
  IconPalette,
  IconRefresh,
  IconServer2,
  IconTerminal2,
  IconX,
} from '@tabler/icons-react'
import { NavLink, useLocation } from 'react-router'
import clsx from 'clsx'
import { toast } from 'sonner'
import { AppearancePanel } from '@/components/appearance-panel'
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

const PAGE_META: Array<{ test: RegExp; title: string; subtitle: string }> = [
  { test: /^\/$/, title: '总览', subtitle: '实时掌握设备在线状态、远程连接与安全告警' },
  {
    test: /^\/devices$/,
    title: '设备与远程',
    subtitle: '访问密钥 · 远程桌面 · 文件管理 · 终端 · 摄像头与麦克风',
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
}: {
  compact: boolean
  online: boolean
  onClose?: () => void
}) {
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

      <nav className={clsx('flex flex-1 flex-col overflow-y-auto p-3', compact && 'items-center px-2')}>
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
  const meta = resolveMeta(location.pathname)
  const queryClient = useQueryClient()
  const { sidebarVariant, layoutMode } = useTheme()
  const [appearanceOpen, setAppearanceOpen] = useState(false)
  const [navOpen, setNavOpen] = useState(false)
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

  const logout = () => {
    tokenStore.clear()
    toast.success('已退出登录')
    window.location.reload()
  }

  return (
    <div
      className={clsx(
        'flex h-dvh overflow-hidden bg-app',
        framed ? 'gap-3 p-3 max-lg:gap-0 max-lg:p-0' : 'gap-0 p-0',
      )}
    >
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
        <header className="flex h-16 shrink-0 items-center justify-between gap-4 border-b border-border px-8 max-lg:h-auto max-lg:flex-wrap max-lg:px-4 max-lg:py-3">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              className="btn btn-sm btn-ghost lg:hidden"
              title="打开导航"
              onClick={() => setNavOpen(true)}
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
            <span className={clsx('sync-status max-sm:hidden', !online && 'is-busy')}>
              <span className="sync-dot" />
              {online ? '已连接' : '重连中'}
            </span>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              title="刷新全部数据"
              onClick={() => {
                void queryClient.invalidateQueries()
                toast.success('已刷新')
              }}
            >
              <IconRefresh size={16} stroke={1.7} />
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

        <div className="scroll-stable flex-1 overflow-y-auto">
          <div className="w-full px-8 pb-12 pt-7 max-lg:px-4 max-lg:pb-8 max-lg:pt-4">
            <h1 className="app-title">{meta.title}</h1>
            <p className="app-subtitle mt-1.5">{meta.subtitle}</p>
            <div key={location.pathname} className="page-enter mt-6 flex flex-col gap-5 max-lg:mt-4">
              {children}
            </div>
          </div>
        </div>
      </main>

      {navOpen ? (
        <div className="nav-drawer-mask" onClick={() => setNavOpen(false)}>
          <aside className="nav-drawer-panel" onClick={event => event.stopPropagation()}>
            <SidebarContent compact={false} online={online} onClose={() => setNavOpen(false)} />
          </aside>
        </div>
      ) : null}

      <AppearancePanel open={appearanceOpen} onClose={() => setAppearanceOpen(false)} />
    </div>
  )
}

export const ShellIcons = { IconAlertTriangle, IconTerminal2 }
