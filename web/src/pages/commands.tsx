import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { IconCheck, IconSend, IconX } from '@tabler/icons-react'
import { toast } from 'sonner'
import { Select } from '@/components/select'
import { api } from '@/lib/api'
import { COMMAND_KIND, COMMAND_STATUS, fmtUnix } from '@/lib/display'

const KIND_OPTIONS = [
  { value: 'kill_process', label: '结束进程', params: '{"pid": 1234}' },
  { value: 'block_ip', label: '封禁 IP', params: '{"ip": "203.0.113.10"}' },
  { value: 'collect_forensics', label: '采集取证包', params: '{"duration_secs": 60}' },
]

export function CommandsPage() {
  const queryClient = useQueryClient()
  const devices = useQuery({ queryKey: ['devices'], queryFn: api.devices, refetchInterval: 8000 })
  const commands = useQuery({ queryKey: ['commands'], queryFn: api.commands, refetchInterval: 4000 })
  const [agentId, setAgentId] = useState('')
  const [kind, setKind] = useState('kill_process')
  const [params, setParams] = useState('{"pid": 1234}')
  const [reason, setReason] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const deviceLabel = (id: string) => {
    const device = (devices.data || []).find(item => item.agentId === id)
    return device ? `${device.hostname || ''} · ${device.deviceCode}` : id
  }

  const submit = async () => {
    const target = agentId || devices.data?.[0]?.agentId
    if (!target) {
      toast.error('请选择目标 Agent')
      return
    }
    let parsed: Record<string, string> = {}
    try {
      const raw = JSON.parse(params || '{}') as Record<string, unknown>
      parsed = Object.fromEntries(Object.entries(raw).map(([key, value]) => [key, String(value)]))
    } catch {
      toast.error('参数 JSON 格式非法')
      return
    }
    setSubmitting(true)
    try {
      await api.createCommand({ agentId: target, kind, params: parsed, reason })
      toast.success('命令已提交，等待审批')
      setReason('')
      void queryClient.invalidateQueries({ queryKey: ['commands'] })
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '提交失败')
    } finally {
      setSubmitting(false)
    }
  }

  const approve = async (commandId: string, ok: boolean) => {
    try {
      await api.approveCommand(commandId, ok)
      toast.success(ok ? '已批准' : '已拒绝')
      void queryClient.invalidateQueries({ queryKey: ['commands'] })
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '审批失败')
    }
  }

  return (
    <div className="grid gap-4 xl:grid-cols-[0.9fr_1.1fr]">
      <section className="rg-card">
        <div className="rg-card-head">
          <h3>下发处置命令</h3>
          <span className="rg-hint">提交后需审批通过才会下发</span>
        </div>
        <div className="flex flex-col gap-3">
          <label className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-muted-fg">目标 Agent</span>
            <Select value={agentId || devices.data?.[0]?.agentId || ''} onChange={event => setAgentId(event.target.value)}>
              {(devices.data || []).map(device => (
                <option key={device.agentId} value={device.agentId}>
                  {device.hostname || device.agentId} · {device.deviceCode}
                </option>
              ))}
            </Select>
          </label>
          <label className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-muted-fg">命令类型</span>
            <Select
              value={kind}
              onChange={event => {
                const next = event.target.value
                setKind(next)
                const option = KIND_OPTIONS.find(item => item.value === next)
                if (option) setParams(option.params)
              }}
            >
              {KIND_OPTIONS.map(option => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </Select>
          </label>
          <label className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-muted-fg">参数 JSON</span>
            <textarea
              rows={3}
              className="input font-mono text-xs"
              value={params}
              onChange={event => setParams(event.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-muted-fg">理由</span>
            <input
              className="input h-10"
              value={reason}
              onChange={event => setReason(event.target.value)}
              placeholder="处置依据"
            />
          </label>
          <div>
            <button type="button" className="btn btn-primary" disabled={submitting} onClick={() => void submit()}>
              <IconSend size={15} stroke={1.8} />
              {submitting ? '提交中…' : '提交命令'}
            </button>
          </div>
        </div>
      </section>

      <section className="rg-card">
        <div className="rg-card-head">
          <h3>命令记录</h3>
          <span className="rg-hint">共 {commands.data?.length ?? 0} 条</span>
        </div>
        <div className="max-h-[560px] overflow-auto rounded-xl border border-border">
          <table className="w-full min-w-[560px] text-sm">
            <thead>
              <tr className="sticky top-0 border-b border-border bg-card text-left text-xs text-muted-fg">
                <th className="px-3 py-2.5 font-medium">类型</th>
                <th className="px-3 py-2.5 font-medium">设备</th>
                <th className="px-3 py-2.5 font-medium">状态</th>
                <th className="px-3 py-2.5 font-medium">时间</th>
                <th className="px-3 py-2.5 font-medium">操作</th>
              </tr>
            </thead>
            <tbody>
              {(commands.data || []).map(command => {
                const status = COMMAND_STATUS[command.status] || { label: '未知', tone: 'badge-muted' }
                return (
                  <tr key={command.commandId} className="border-b border-border/60 last:border-0 hover:bg-primary/4">
                    <td className="px-3 py-3">{COMMAND_KIND[command.kind] || command.kind}</td>
                    <td className="px-3 py-3">{deviceLabel(command.agentId)}</td>
                    <td className="px-3 py-3">
                      <span className={`badge ${status.tone}`}>{status.label}</span>
                    </td>
                    <td className="px-3 py-3 text-xs text-muted-fg">{fmtUnix(command.createdAtUnix)}</td>
                    <td className="px-3 py-3">
                      {command.status === 'COMMAND_STATUS_PENDING_APPROVAL' ? (
                        <div className="flex items-center gap-1.5">
                          <button type="button" className="btn btn-xs btn-primary" onClick={() => void approve(command.commandId, true)}>
                            <IconCheck size={13} /> 批准
                          </button>
                          <button type="button" className="btn btn-xs btn-danger" onClick={() => void approve(command.commandId, false)}>
                            <IconX size={13} /> 拒绝
                          </button>
                        </div>
                      ) : (
                        <span className="text-xs text-subtle">—</span>
                      )}
                    </td>
                  </tr>
                )
              })}
              {(commands.data || []).length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-10 text-center text-sm text-muted-fg">
                    {commands.isLoading ? '正在加载命令…' : '暂无命令'}
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
