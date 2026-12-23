import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  IconArrowRight,
  IconArrowUpRight,
  IconBell,
  IconDeviceDesktop,
  IconKey,
  IconServer2,
  IconShieldCheck,
} from '@tabler/icons-react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { useViewer } from '@/components/remote-viewer'
import {
  AnimatedNumber,
  EmptyState,
  Field,
  Kpi,
  Panel,
  PanelHead,
  StatusBadge,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui'
import { api, type RemoteSession } from '@/lib/api'
import { REMOTE_STATUS, SEVERITY, fmtUnix } from '@/lib/display'
import { toNumber } from '@/lib/format'

export function OverviewPage() {
  const queryClient = useQueryClient()
  const viewer = useViewer()
  const [deviceCode, setDeviceCode] = useState('')
  const [password, setPassword] = useState('')
  const [reason, setReason] = useState('')
  const [connecting, setConnecting] = useState(false)

  const overview = useQuery({ queryKey: ['overview'], queryFn: api.overview, refetchInterval: 4000 })
  const devices = useQuery({ queryKey: ['devices'], queryFn: api.devices, refetchInterval: 4000 })
  const sessions = useQuery({ queryKey: ['sessions'], queryFn: api.sessions, refetchInterval: 4000 })
  const alerts = useQuery({ queryKey: ['alerts'], queryFn: api.alerts, refetchInterval: 5000 })

  const onlineDevices = (devices.data || []).filter(device => device.online)
  const activeSessions = (sessions.data || []).filter(
    session => session.status === 'REMOTE_SESSION_STATUS_ACTIVE',
  )
  const recentAlerts = (alerts.data || [])
    .filter(alert => alert.status === 'ALERT_STATUS_OPEN')
    .sort((a, b) => toNumber(b.receivedAtUnix || b.occurredAtUnix) - toNumber(a.receivedAtUnix || a.occurredAtUnix))
    .slice(0, 5)
  const stats = overview.data || {}

  const quickConnect = async (event?: React.FormEvent) => {
    event?.preventDefault()
    if (!deviceCode.trim() || !password) {
      toast.error('请输入设备代码和访问密码')
      return
    }
    setConnecting(true)
    try {
      const session = await api.quickConnect({
        deviceCode: deviceCode.trim(),
        password,
        reason: reason.trim() || 'web console quick connect',
        ttlSecs: 1800,
        fps: 15,
        inputEnabled: true,
      })
      toast.success('快速连接成功')
      setPassword('')
      void queryClient.invalidateQueries()
      viewer.open(session)
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '快速连接失败')
    } finally {
      setConnecting(false)
    }
  }

  const connectDevice = async (agentId: string) => {
    try {
      const session = await api.createSession({
        agentId,
        reason: 'web console remote assist',
        ttlSecs: 1800,
        autoApprove: true,
        fps: 15,
        inputEnabled: true,
      })
      toast.success('远程会话已创建')
      void queryClient.invalidateQueries()
      viewer.open(session)
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '创建远程会话失败')
    }
  }

  const closeSession = async (session: RemoteSession) => {
    try {
      await api.closeSession(session.sessionId)
      toast.success('会话已关闭')
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '关闭会话失败')
    }
  }

  return (
    <>
      <div className="kpi-grid">
        <Kpi
          label="在线 Agent"
          loading={overview.isLoading}
          value={
            <>
              <AnimatedNumber value={Number(stats.onlineAgents ?? 0)} />{' '}
              <small className="text-sm font-normal text-muted-fg">
                / {stats.totalAgents ?? 0}
              </small>
            </>
          }
          foot={`${onlineDevices.length} 台设备可远程连接`}
          tone="info"
        />
        <Kpi
          label="活跃远程会话"
          loading={overview.isLoading}
          value={<AnimatedNumber value={activeSessions.length} />}
          foot={activeSessions.length > 0 ? '正在进行的远程协助' : '当前没有远程会话'}
          tone={activeSessions.length > 0 ? 'good' : undefined}
        />
        <Kpi
          label="待处理告警"
          loading={overview.isLoading}
          value={
            <>
              <AnimatedNumber value={Number(stats.openAlerts ?? 0)} />{' '}
              <small className="text-sm font-normal text-muted-fg">
                / {stats.totalAlerts ?? 0}
              </small>
            </>
          }
          foot={Number(stats.openAlerts || 0) > 0 ? '建议优先处理严重 / 高危告警' : '当前没有待处理告警'}
          tone={Number(stats.openAlerts || 0) > 0 ? 'bad' : 'good'}
        />
        <Kpi
          label="生效策略版本"
          loading={overview.isLoading}
          value={
            <>
              v<AnimatedNumber value={Number(stats.activePolicyVersion ?? 0)} />
            </>
          }
          foot="Master 下发的最新策略"
          tone="good"
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-[1.15fr_0.85fr]">
        <Panel>
          <PanelHead
            title="快速连接"
            subtitle="输入设备代码与访问密码即可建立已授权远程会话，全程写入审计"
          />
          <form onSubmit={quickConnect} className="flex flex-col gap-3 p-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="设备代码" required>
                <input
                  className="input h-10 font-mono"
                  value={deviceCode}
                  onChange={event => setDeviceCode(event.target.value)}
                  placeholder="9 位设备代码"
                />
              </Field>
              <Field label="访问密码" required>
                <input
                  type="password"
                  className="input h-10 font-mono"
                  value={password}
                  onChange={event => setPassword(event.target.value)}
                  placeholder="访问密钥或临时密码"
                />
              </Field>
            </div>
            <Field label="连接理由">
              <input
                className="input h-10"
                value={reason}
                onChange={event => setReason(event.target.value)}
                placeholder="例如 安全事件排查 / 远程协助"
              />
            </Field>
            <div className="flex flex-wrap items-center gap-3">
              <button type="submit" className="btn btn-primary" disabled={connecting}>
                <IconArrowRight size={16} stroke={1.9} className={connecting ? 'rg-spin' : undefined} />
                {connecting ? '连接中…' : '立即连接'}
              </button>
              <span className="text-xs text-subtle">需要目标设备已设置访问密钥并在线</span>
            </div>
          </form>
        </Panel>

        <Panel>
          <PanelHead title="在线设备" subtitle="点击设备卡片直接发起连接" />
          <div className="max-h-[300px] overflow-y-auto p-4">
            {onlineDevices.length === 0 ? (
              <EmptyState
                icon={<IconServer2 size={24} stroke={1.6} />}
                title="暂无在线设备"
                hint="启动 Agent 并连接到 Master 后可在这里一键连接"
              />
            ) : (
              <div className="grid gap-2.5 sm:grid-cols-2">
                {onlineDevices.slice(0, 8).map(device => (
                  <button
                    key={device.agentId}
                    type="button"
                    className="rg-device-tile text-left"
                    onClick={() => void connectDevice(device.agentId)}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="rg-code">{device.deviceCode}</span>
                      <StatusBadge tone="good">在线</StatusBadge>
                    </div>
                    <div className="mt-2 truncate text-sm font-semibold">{device.hostname || device.agentId}</div>
                    <div className="mt-0.5 truncate text-[11px] text-muted-fg">
                      {device.os} · {device.agentId}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        </Panel>
      </div>

      <Panel>
        <PanelHead
          title="最近告警"
          subtitle={`待处理 ${stats.openAlerts ?? recentAlerts.length} 条`}
          actions={
            <Link to="/alerts" className="inline-flex items-center gap-1 text-xs text-primary hover:underline">
              查看全部 <IconArrowUpRight size={13} />
            </Link>
          }
        />
        {recentAlerts.length === 0 ? (
          <EmptyState
            icon={<IconBell size={24} stroke={1.6} />}
            title="当前没有待处理告警"
            hint="终端上报的安全告警会实时汇总到这里"
          />
        ) : (
          <div className="grid gap-2 p-4">
            {recentAlerts.map(alert => {
              const severity = SEVERITY[alert.severity] || { label: '未知', tone: 'muted' as const }
              return (
                <Link
                  key={alert.alertUuid}
                  to="/alerts"
                  className="flex items-center gap-3 rounded-xl border border-border/70 px-3 py-2.5 transition hover:border-primary/40 hover:bg-primary/4"
                >
                  <StatusBadge tone={severity.tone}>{severity.label}</StatusBadge>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-medium">{alert.title}</div>
                    <div className="mt-0.5 truncate text-[11px] text-muted-fg">
                      {alert.category} · {alert.detail || '无详细证据'}
                    </div>
                  </div>
                  <span className="shrink-0 text-[11px] text-muted-fg">
                    {fmtUnix(alert.receivedAtUnix || alert.occurredAtUnix)}
                  </span>
                </Link>
              )
            })}
          </div>
        )}
      </Panel>

      <Panel>
        <PanelHead title="活跃远程会话" subtitle={`共 ${activeSessions.length} 个`} />
        {activeSessions.length === 0 ? (
          <EmptyState
            icon={<IconDeviceDesktop size={24} stroke={1.6} />}
            title="当前没有活跃的远程会话"
            hint="从快速连接或设备页发起连接后会显示在这里"
          />
        ) : (
          <Table containerClassName="rounded-none border-x-0 border-b-0" className="min-w-[760px]">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>会话</TableHead>
                <TableHead>设备</TableHead>
                <TableHead>申请人</TableHead>
                <TableHead>审批人</TableHead>
                <TableHead>帧率</TableHead>
                <TableHead>输入</TableHead>
                <TableHead>操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {activeSessions.map(session => {
                const device = (devices.data || []).find(item => item.agentId === session.agentId)
                const status = REMOTE_STATUS[session.status] || { label: '未知', tone: 'muted' as const }
                return (
                  <TableRow key={session.sessionId}>
                    <TableCell className="font-mono text-xs">{session.sessionId}</TableCell>
                    <TableCell>{device ? `${device.hostname} · ${device.deviceCode}` : session.agentId}</TableCell>
                    <TableCell>{session.requestedBy}</TableCell>
                    <TableCell>{session.approvedBy || '—'}</TableCell>
                    <TableCell>{toNumber(session.fps)} fps</TableCell>
                    <TableCell>
                      <StatusBadge tone={session.inputEnabled ? 'info' : 'muted'}>
                        {session.inputEnabled ? '允许' : '只读'}
                      </StatusBadge>
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1.5">
                        <button type="button" className="btn btn-xs btn-primary" onClick={() => viewer.open(session)}>
                          <IconShieldCheck size={13} /> 打开
                        </button>
                        <button type="button" className="btn btn-xs btn-danger" onClick={() => void closeSession(session)}>
                          关闭
                        </button>
                        <StatusBadge tone={status.tone}>{status.label}</StatusBadge>
                      </div>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
      </Panel>
    </>
  )
}
