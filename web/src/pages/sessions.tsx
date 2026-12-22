import { useQuery, useQueryClient } from '@tanstack/react-query'
import { IconCheck, IconPlayerPlay, IconX } from '@tabler/icons-react'
import { toast } from 'sonner'
import { useConfirm } from '@/components/confirm'
import { useViewer } from '@/components/remote-viewer'
import { api, type RemoteSession } from '@/lib/api'
import { REMOTE_STATUS, fmtUnix } from '@/lib/display'

export function SessionsPage() {
  const queryClient = useQueryClient()
  const viewer = useViewer()
  const confirm = useConfirm()
  const sessions = useQuery({ queryKey: ['sessions'], queryFn: api.sessions, refetchInterval: 4000 })
  const devices = useQuery({ queryKey: ['devices'], queryFn: api.devices, refetchInterval: 4000 })

  const deviceLabel = (agentId: string) => {
    const device = (devices.data || []).find(item => item.agentId === agentId)
    return device ? `${device.hostname || ''} · ${device.deviceCode}` : agentId
  }

  const approve = async (session: RemoteSession) => {
    try {
      await api.approveSession(session.sessionId, true)
      toast.success('已审批通过')
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '审批失败')
    }
  }

  const close = async (session: RemoteSession) => {
    const ok = await confirm({
      title: '结束远程会话',
      message: `确认结束会话 ${session.sessionId}？活跃中的画面与文件传输会立即中断`,
      confirmText: '结束会话',
      danger: true,
    })
    if (!ok) return
    try {
      await api.closeSession(session.sessionId)
      toast.success('会话已关闭')
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '关闭失败')
    }
  }

  return (
    <section className="rg-card">
      <div className="rg-card-head">
        <h3>远程会话</h3>
        <span className="rg-hint">共 {sessions.data?.length ?? 0} 条</span>
      </div>
      <div className="overflow-x-auto rounded-xl border border-border">
        <table className="w-full min-w-[900px] text-sm">
          <thead>
            <tr className="border-b border-border text-left text-xs text-muted-fg">
              <th className="px-3 py-2.5 font-medium">会话</th>
              <th className="px-3 py-2.5 font-medium">设备</th>
              <th className="px-3 py-2.5 font-medium">状态</th>
              <th className="px-3 py-2.5 font-medium">申请人</th>
              <th className="px-3 py-2.5 font-medium">审批人</th>
              <th className="px-3 py-2.5 font-medium">创建时间</th>
              <th className="px-3 py-2.5 font-medium">操作</th>
            </tr>
          </thead>
          <tbody>
            {(sessions.data || []).map(session => {
              const status = REMOTE_STATUS[session.status] || { label: '未知', tone: 'badge-muted' }
              return (
                <tr key={session.sessionId} className="border-b border-border/60 last:border-0 hover:bg-primary/4">
                  <td className="px-3 py-3 font-mono text-xs">{session.sessionId}</td>
                  <td className="px-3 py-3">{deviceLabel(session.agentId)}</td>
                  <td className="px-3 py-3">
                    <span className={`badge ${status.tone}`}>{status.label}</span>
                  </td>
                  <td className="px-3 py-3">{session.requestedBy}</td>
                  <td className="px-3 py-3 text-muted-fg">{session.approvedBy || '—'}</td>
                  <td className="px-3 py-3 text-xs text-muted-fg">{fmtUnix(session.createdAtUnix)}</td>
                  <td className="px-3 py-3">
                    <div className="flex items-center gap-1.5">
                      {session.status === 'REMOTE_SESSION_STATUS_PENDING_APPROVAL' ? (
                        <button type="button" className="btn btn-xs btn-primary" onClick={() => void approve(session)}>
                          <IconCheck size={13} /> 审批通过
                        </button>
                      ) : null}
                      {session.status === 'REMOTE_SESSION_STATUS_ACTIVE' ? (
                        <>
                          <button type="button" className="btn btn-xs btn-primary" onClick={() => viewer.open(session)}>
                            <IconPlayerPlay size={13} /> 打开
                          </button>
                          <button type="button" className="btn btn-xs btn-danger" onClick={() => void close(session)}>
                            <IconX size={13} /> 关闭
                          </button>
                        </>
                      ) : null}
                    </div>
                  </td>
                </tr>
              )
            })}
            {(sessions.data || []).length === 0 ? (
              <tr>
                <td colSpan={7} className="px-3 py-10 text-center text-sm text-muted-fg">
                  {sessions.isLoading ? '正在加载会话…' : '暂无远程会话'}
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </section>
  )
}
