import { useQuery, useQueryClient } from '@tanstack/react-query'
import { IconCheck } from '@tabler/icons-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { SEVERITY, fmtUnix } from '@/lib/display'

export function AlertsPage() {
  const queryClient = useQueryClient()
  const alerts = useQuery({ queryKey: ['alerts'], queryFn: api.alerts, refetchInterval: 5000 })
  const devices = useQuery({ queryKey: ['devices'], queryFn: api.devices, refetchInterval: 8000 })

  const deviceLabel = (agentId: string) => {
    const device = (devices.data || []).find(item => item.agentId === agentId)
    return device ? `${device.hostname || ''} · ${device.deviceCode}` : agentId
  }

  const ack = async (alertUuid: string) => {
    try {
      await api.ackAlert(alertUuid)
      toast.success('告警已确认')
      void queryClient.invalidateQueries({ queryKey: ['alerts'] })
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '确认失败')
    }
  }

  return (
    <section className="rg-card">
      <div className="rg-card-head">
        <h3>告警列表</h3>
        <span className="rg-hint">共 {alerts.data?.length ?? 0} 条</span>
      </div>
      <div className="overflow-x-auto rounded-xl border border-border">
        <table className="w-full min-w-[940px] text-sm">
          <thead>
            <tr className="border-b border-border text-left text-xs text-muted-fg">
              <th className="px-3 py-2.5 font-medium">级别</th>
              <th className="px-3 py-2.5 font-medium">标题</th>
              <th className="px-3 py-2.5 font-medium">设备</th>
              <th className="px-3 py-2.5 font-medium">分类</th>
              <th className="px-3 py-2.5 font-medium">时间</th>
              <th className="px-3 py-2.5 font-medium">状态</th>
              <th className="px-3 py-2.5 font-medium">操作</th>
            </tr>
          </thead>
          <tbody>
            {(alerts.data || []).map(alert => {
              const severity = SEVERITY[alert.severity] || { label: '未知', tone: 'badge-muted' }
              const open = alert.status === 'ALERT_STATUS_OPEN'
              return (
                <tr key={alert.alertUuid} className="border-b border-border/60 last:border-0 hover:bg-primary/4">
                  <td className="px-3 py-3">
                    <span className={`badge ${severity.tone}`}>{severity.label}</span>
                  </td>
                  <td className="px-3 py-3">
                    <div className="font-semibold">{alert.title}</div>
                    {alert.detail ? (
                      <div className="mt-0.5 max-w-[420px] truncate text-[11px] text-muted-fg" title={alert.detail}>
                        {alert.detail}
                      </div>
                    ) : null}
                  </td>
                  <td className="px-3 py-3">{deviceLabel(alert.agentId)}</td>
                  <td className="px-3 py-3 text-muted-fg">{alert.category}</td>
                  <td className="px-3 py-3 text-xs text-muted-fg">{fmtUnix(alert.receivedAtUnix || alert.occurredAtUnix)}</td>
                  <td className="px-3 py-3">
                    <span className={`badge ${open ? 'badge-warn' : 'badge-good'}`}>
                      {open ? '待处理' : '已确认'}
                    </span>
                  </td>
                  <td className="px-3 py-3">
                    {open ? (
                      <button type="button" className="btn btn-xs" onClick={() => void ack(alert.alertUuid)}>
                        <IconCheck size={13} /> 确认
                      </button>
                    ) : (
                      <span className="text-xs text-subtle">—</span>
                    )}
                  </td>
                </tr>
              )
            })}
            {(alerts.data || []).length === 0 ? (
              <tr>
                <td colSpan={7} className="px-3 py-10 text-center text-sm text-muted-fg">
                  {alerts.isLoading ? '正在加载告警…' : '暂无告警'}
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </section>
  )
}
