import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  IconArrowRight,
  IconBell,
  IconDeviceDesktop,
  IconKey,
  IconServer2,
  IconShieldCheck,
} from '@tabler/icons-react'
import { toast } from 'sonner'
import { useViewer } from '@/components/remote-viewer'
import { api, type RemoteSession } from '@/lib/api'
import { REMOTE_STATUS } from '@/lib/display'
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

  const onlineDevices = (devices.data || []).filter(device => device.online)
  const activeSessions = (sessions.data || []).filter(
    session => session.status === 'REMOTE_SESSION_STATUS_ACTIVE',
  )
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
        fps: 5,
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
        fps: 5,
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
      <div className="grid gap-4 lg:grid-cols-[1.15fr_0.85fr]">
        <section className="rg-card">
          <div className="flex items-start gap-3">
            <div className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-primary/12 text-primary">
              <IconKey size={20} stroke={1.8} />
            </div>
            <div>
              <h3 className="text-base font-semibold tracking-tight">快速连接</h3>
              <p className="mt-1 text-xs text-muted-fg">
                输入设备代码与访问密码即可建立已授权远程会话，等价 ToDesk / 向日葵临时密码连接，全程写入审计
              </p>
            </div>
          </div>
          <form onSubmit={quickConnect} className="mt-4 flex flex-col gap-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="flex flex-col gap-1.5">
                <span className="text-xs font-medium text-muted-fg">设备代码</span>
                <input
                  className="input h-10 font-mono"
                  value={deviceCode}
                  onChange={event => setDeviceCode(event.target.value)}
                  placeholder="9 位设备代码"
                />
              </label>
              <label className="flex flex-col gap-1.5">
                <span className="text-xs font-medium text-muted-fg">访问密码</span>
                <input
                  type="password"
                  className="input h-10 font-mono"
                  value={password}
                  onChange={event => setPassword(event.target.value)}
                  placeholder="访问密钥或临时密码"
                />
              </label>
            </div>
            <label className="flex flex-col gap-1.5">
              <span className="text-xs font-medium text-muted-fg">连接理由</span>
              <input
                className="input h-10"
                value={reason}
                onChange={event => setReason(event.target.value)}
                placeholder="例如 安全事件排查 / 远程协助"
              />
            </label>
            <div className="flex flex-wrap items-center gap-3">
              <button type="submit" className="btn btn-primary" disabled={connecting}>
                <IconArrowRight size={16} stroke={1.9} />
                {connecting ? '连接中…' : '立即连接'}
              </button>
              <span className="text-xs text-subtle">需要目标设备已设置访问密钥并在线</span>
            </div>
          </form>
        </section>

        <section className="rg-card">
          <div className="rg-card-head">
            <h3>在线设备</h3>
            <span className="rg-hint">点击设备卡片直接发起连接</span>
          </div>
          <div className="grid max-h-[280px] gap-2.5 overflow-y-auto sm:grid-cols-2">
            {onlineDevices.slice(0, 8).map(device => (
              <button
                key={device.agentId}
                type="button"
                className="rg-device-tile text-left"
                onClick={() => void connectDevice(device.agentId)}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="rg-code">{device.deviceCode}</span>
                  <span className="badge badge-good">在线</span>
                </div>
                <div className="mt-2 truncate text-sm font-semibold">{device.hostname || device.agentId}</div>
                <div className="mt-0.5 truncate text-[11px] text-muted-fg">
                  {device.os} · {device.agentId}
                </div>
              </button>
            ))}
            {onlineDevices.length === 0 ? (
              <div className="col-span-full py-8 text-center text-sm text-muted-fg">暂无在线设备</div>
            ) : null}
          </div>
        </section>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rg-card rg-stat">
          <div className="rg-stat-label">在线 Agent</div>
          <div className="rg-stat-value">
            {stats.onlineAgents ?? 0} <small>/ {stats.totalAgents ?? 0}</small>
          </div>
          <IconServer2 size={18} className="mt-2 text-primary" />
        </div>
        <div className="rg-card rg-stat">
          <div className="rg-stat-label">活跃远程会话</div>
          <div className="rg-stat-value">{activeSessions.length}</div>
          <IconDeviceDesktop size={18} className="mt-2 text-primary" />
        </div>
        <div className="rg-card rg-stat">
          <div className="rg-stat-label">待处理告警</div>
          <div className="rg-stat-value">
            {stats.openAlerts ?? 0} <small>/ {stats.totalAlerts ?? 0}</small>
          </div>
          <IconBell size={18} className="mt-2 text-warning" />
        </div>
        <div className="rg-card rg-stat">
          <div className="rg-stat-label">生效策略版本</div>
          <div className="rg-stat-value">v{stats.activePolicyVersion ?? 0}</div>
          <IconShieldCheck size={18} className="mt-2 text-success" />
        </div>
      </div>

      <section className="rg-card">
        <div className="rg-card-head">
          <h3>活跃远程会话</h3>
          <span className="rg-hint">共 {activeSessions.length} 个</span>
        </div>
        {activeSessions.length === 0 ? (
          <div className="py-8 text-center text-sm text-muted-fg">当前没有活跃的远程会话</div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-border">
            <table className="w-full min-w-[760px] text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs text-muted-fg">
                  <th className="px-3 py-2.5 font-medium">会话</th>
                  <th className="px-3 py-2.5 font-medium">设备</th>
                  <th className="px-3 py-2.5 font-medium">申请人</th>
                  <th className="px-3 py-2.5 font-medium">审批人</th>
                  <th className="px-3 py-2.5 font-medium">帧率</th>
                  <th className="px-3 py-2.5 font-medium">输入</th>
                  <th className="px-3 py-2.5 font-medium">操作</th>
                </tr>
              </thead>
              <tbody>
                {activeSessions.map(session => {
                  const device = (devices.data || []).find(item => item.agentId === session.agentId)
                  const status = REMOTE_STATUS[session.status] || { label: '未知', tone: 'badge-muted' }
                  return (
                    <tr key={session.sessionId} className="border-b border-border/60 last:border-0">
                      <td className="px-3 py-2.5 font-mono text-xs">{session.sessionId}</td>
                      <td className="px-3 py-2.5">{device ? `${device.hostname} · ${device.deviceCode}` : session.agentId}</td>
                      <td className="px-3 py-2.5">{session.requestedBy}</td>
                      <td className="px-3 py-2.5">{session.approvedBy || '—'}</td>
                      <td className="px-3 py-2.5">{toNumber(session.fps)} fps</td>
                      <td className="px-3 py-2.5">
                        <span className={`badge ${session.inputEnabled ? 'badge-info' : 'badge-muted'}`}>
                          {session.inputEnabled ? '允许' : '只读'}
                        </span>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-1.5">
                          <button type="button" className="btn btn-xs btn-primary" onClick={() => viewer.open(session)}>
                            打开
                          </button>
                          <button type="button" className="btn btn-xs btn-danger" onClick={() => void closeSession(session)}>
                            关闭
                          </button>
                          <span className={`badge ${status.tone}`}>{status.label}</span>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  )
}
