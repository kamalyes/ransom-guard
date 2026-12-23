import { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  IconClock,
  IconDeviceDesktop,
  IconEye,
  IconEyeOff,
  IconFolder,
  IconPlugConnected,
  IconTerminal2,
} from '@tabler/icons-react'
import { toast } from 'sonner'
import { useViewer, type ViewerTab } from '@/components/remote-viewer'
import { Panel, PanelHead, Segmented, StatusBadge } from '@/components/ui'
import { api, type RemoteDevice, type RemoteSession } from '@/lib/api'
import { REMOTE_STATUS } from '@/lib/display'
import { formatTimeAgo, toNumber } from '@/lib/format'

type ConnectMode = 'control' | 'files' | 'terminal' | 'watch'

const MODES: Array<{
  value: ConnectMode
  label: string
  icon: typeof IconDeviceDesktop
  tab: ViewerTab
  inputEnabled: boolean
  hint: string
}> = [
  {
    value: 'control',
    label: '远程控制',
    icon: IconDeviceDesktop,
    tab: 'desktop',
    inputEnabled: true,
    hint: '键鼠完全控制远端桌面，支持虚拟键盘与触控板',
  },
  {
    value: 'files',
    label: '文件传输',
    icon: IconFolder,
    tab: 'files',
    inputEnabled: false,
    hint: '连接后直接进入文件管理，支持断点续传与拖拽上传',
  },
  {
    value: 'terminal',
    label: '终端',
    icon: IconTerminal2,
    tab: 'terminal',
    inputEnabled: false,
    hint: '连接后直接进入 PTY 终端，全程审计留痕',
  },
  {
    value: 'watch',
    label: '观看模式',
    icon: IconEye,
    tab: 'desktop',
    inputEnabled: false,
    hint: '只读观看远端画面，不发送任何键鼠输入',
  },
]

const isActiveSession = (session: RemoteSession) =>
  session.status === 'REMOTE_SESSION_STATUS_ACTIVE' || session.status === 'REMOTE_SESSION_STATUS_PENDING_APPROVAL'

export function QuickConnect({ devices }: { devices: RemoteDevice[] }) {
  const viewer = useViewer()
  const queryClient = useQueryClient()
  const [deviceCode, setDeviceCode] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [mode, setMode] = useState<ConnectMode>('control')
  const [submitting, setSubmitting] = useState(false)

  const sessions = useQuery({ queryKey: ['sessions'], queryFn: api.sessions, refetchInterval: 5000 })
  const recent = useMemo(() => {
    const list = [...(sessions.data || [])]
    list.sort((a, b) => toNumber(b.createdAtUnix) - toNumber(a.createdAtUnix))
    return list.slice(0, 5)
  }, [sessions.data])

  const hostnameOf = (agentId: string) =>
    devices.find(device => device.agentId === agentId)?.hostname || agentId

  const modeDef = MODES.find(item => item.value === mode) || MODES[0]
  const canSubmit = deviceCode.trim().length > 0 && password.length > 0 && !submitting

  const submit = async () => {
    if (!canSubmit) return
    setSubmitting(true)
    try {
      const session = await api.quickConnect({
        deviceCode: deviceCode.trim(),
        password,
        reason: `web console quick connect (${mode})`,
        ttlSecs: 1800,
        fps: 15,
        inputEnabled: modeDef.inputEnabled,
      })
      toast.success('远程会话已建立')
      setPassword('')
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
      viewer.open(session, modeDef.tab)
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '快速连接失败')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Panel>
      <PanelHead
        title="快速连接"
        subtitle="输入对方设备代码与临时密码，选择连接模式后一键建立远程会话"
        actions={<span className="badge badge-good">端到端加密</span>}
      />
      <div className="grid gap-4 p-5 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="flex flex-col gap-3">
          <div className="grid gap-3 md:grid-cols-2">
            <label className="flex flex-col gap-1.5">
              <span className="text-xs font-medium text-muted-fg">设备代码 / 主机名</span>
              <input
                className="input h-10 font-mono"
                value={deviceCode}
                onChange={event => setDeviceCode(event.target.value)}
                onKeyDown={event => {
                  if (event.key === 'Enter') void submit()
                }}
                placeholder="输入设备代码或主机名"
                autoComplete="off"
                spellCheck={false}
              />
            </label>
            <label className="flex flex-col gap-1.5">
              <span className="text-xs font-medium text-muted-fg">临时密码</span>
              <div className="relative">
                <input
                  className="input h-10 w-full pr-10 font-mono"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={event => setPassword(event.target.value)}
                  onKeyDown={event => {
                    if (event.key === 'Enter') void submit()
                  }}
                  placeholder="输入对方访问密码"
                  autoComplete="off"
                />
                <button
                  type="button"
                  className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-muted-fg hover:text-fg"
                  title={showPassword ? '隐藏密码' : '显示密码'}
                  onClick={() => setShowPassword(value => !value)}
                >
                  {showPassword ? <IconEyeOff size={15} stroke={1.8} /> : <IconEye size={15} stroke={1.8} />}
                </button>
              </div>
            </label>
          </div>

          <div className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-muted-fg">连接模式</span>
            <Segmented
              value={mode}
              onChange={setMode}
              options={MODES.map(item => ({
                value: item.value,
                label: (
                  <span className="inline-flex items-center gap-1.5">
                    <item.icon size={13} stroke={1.8} />
                    {item.label}
                  </span>
                ),
              }))}
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className="btn btn-primary" disabled={!canSubmit} onClick={() => void submit()}>
              <IconPlugConnected size={14} stroke={1.8} />
              {submitting ? '连接中…' : '连接'}
            </button>
            <span className="text-xs text-subtle">{modeDef.hint}</span>
          </div>
        </div>

        <div className="rounded-xl border border-border bg-muted/20 p-3">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-xs font-medium text-muted-fg">最近连接</span>
            <IconClock size={13} stroke={1.8} className="text-subtle" />
          </div>
          {recent.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border px-3 py-6 text-center text-[11px] text-subtle">
              暂无连接记录
            </div>
          ) : (
            <div className="flex flex-col gap-1.5">
              {recent.map(session => {
                const meta = REMOTE_STATUS[session.status] || { label: session.status || '未知', tone: 'muted' as const }
                const active = isActiveSession(session)
                return (
                  <button
                    key={session.sessionId}
                    type="button"
                    className="flex items-center gap-2 rounded-lg border border-transparent px-2 py-1.5 text-left transition hover:border-border hover:bg-muted/40 disabled:cursor-default disabled:opacity-60"
                    disabled={!active}
                    title={active ? '打开该会话' : '会话已结束'}
                    onClick={() => viewer.open(session, 'desktop')}
                  >
                    <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-muted/60 text-muted-fg">
                      {session.inputEnabled ? (
                        <IconDeviceDesktop size={14} stroke={1.8} />
                      ) : (
                        <IconTerminal2 size={14} stroke={1.8} />
                      )}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-xs font-medium">{hostnameOf(session.agentId)}</span>
                      <span className="block text-[10.5px] text-subtle">
                        {session.createdAtUnix ? formatTimeAgo(new Date(toNumber(session.createdAtUnix) * 1000).toISOString()) : '—'}
                      </span>
                    </span>
                    <StatusBadge tone={meta.tone}>{meta.label}</StatusBadge>
                  </button>
                )
              })}
            </div>
          )}
        </div>
      </div>
    </Panel>
  )
}
