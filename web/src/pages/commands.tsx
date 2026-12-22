import { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { IconCheck, IconSend, IconX } from '@tabler/icons-react'
import { toast } from 'sonner'
import { Select } from '@/components/select'
import {
  EmptyState,
  Field,
  Panel,
  PanelHead,
  SearchInput,
  Segmented,
  StatusBadge,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TableSkeleton,
} from '@/components/ui'
import { api } from '@/lib/api'
import { COMMAND_KIND, COMMAND_STATUS, fmtUnix } from '@/lib/display'

const KIND_OPTIONS = [
  { value: 'kill_process', label: '结束进程', params: '{"pid": 1234}' },
  { value: 'block_ip', label: '封禁 IP', params: '{"ip": "203.0.113.10"}' },
  { value: 'collect_forensics', label: '采集取证包', params: '{"duration_secs": 60}' },
]

type CommandFilter = 'all' | 'pending' | 'done'

export function CommandsPage() {
  const queryClient = useQueryClient()
  const devices = useQuery({ queryKey: ['devices'], queryFn: api.devices, refetchInterval: 8000 })
  const commands = useQuery({ queryKey: ['commands'], queryFn: api.commands, refetchInterval: 4000 })
  const [agentId, setAgentId] = useState('')
  const [kind, setKind] = useState('kill_process')
  const [params, setParams] = useState('{"pid": 1234}')
  const [reason, setReason] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [keyword, setKeyword] = useState('')
  const [filter, setFilter] = useState<CommandFilter>('all')

  const deviceLabel = (id: string) => {
    const device = (devices.data || []).find(item => item.agentId === id)
    return device ? `${device.hostname || ''} · ${device.deviceCode}` : id
  }

  const all = commands.data || []
  const pendingCount = all.filter(command => command.status === 'COMMAND_STATUS_PENDING_APPROVAL').length
  const rows = useMemo(() => {
    const query = keyword.trim().toLowerCase()
    return all.filter(command => {
      const pending = command.status === 'COMMAND_STATUS_PENDING_APPROVAL'
      if (filter === 'pending' && !pending) return false
      if (filter === 'done' && pending) return false
      if (!query) return true
      return [
        COMMAND_KIND[command.kind] || command.kind,
        command.kind,
        command.agentId,
        deviceLabel(command.agentId),
        command.status,
      ].some(value => String(value || '').toLowerCase().includes(query))
    })
  }, [all, keyword, filter, devices.data])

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
      <Panel>
        <PanelHead title="下发处置命令" subtitle="提交后需审批通过才会下发" />
        <div className="flex flex-col gap-3 p-4">
          <Field label="目标 Agent" required>
            <Select value={agentId || devices.data?.[0]?.agentId || ''} onChange={event => setAgentId(event.target.value)}>
              {(devices.data || []).map(device => (
                <option key={device.agentId} value={device.agentId}>
                  {device.hostname || device.agentId} · {device.deviceCode}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="命令类型" required>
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
          </Field>
          <Field label="参数 JSON" required hint="不同命令类型对应不同参数，例如结束进程使用 pid">
            <textarea
              rows={3}
              className="input font-mono text-xs"
              value={params}
              onChange={event => setParams(event.target.value)}
            />
          </Field>
          <Field label="理由" hint="处置依据会写入审计与命令记录">
            <input
              className="input h-10"
              value={reason}
              onChange={event => setReason(event.target.value)}
              placeholder="处置依据"
            />
          </Field>
          <div>
            <button type="button" className="btn btn-primary" disabled={submitting} onClick={() => void submit()}>
              <IconSend size={15} stroke={1.8} />
              {submitting ? '提交中…' : '提交命令'}
            </button>
          </div>
        </div>
      </Panel>

      <Panel>
        <PanelHead
          title="命令记录"
          subtitle={`共 ${all.length} 条 · 待审批 ${pendingCount} 条`}
          actions={
            <>
              <SearchInput value={keyword} onChange={setKeyword} placeholder="搜索类型 / 设备 / 状态" />
              <Segmented
                value={filter}
                onChange={setFilter}
                options={[
                  { value: 'all', label: `全部 ${all.length}` },
                  { value: 'pending', label: `待审批 ${pendingCount}` },
                  { value: 'done', label: `已处理 ${all.length - pendingCount}` },
                ]}
              />
            </>
          }
        />
        {commands.isLoading ? (
          <div className="p-5">
            <TableSkeleton rows={4} />
          </div>
        ) : rows.length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={<IconSend size={26} stroke={1.6} />}
              title={keyword || filter !== 'all' ? '没有匹配的命令' : '暂无处置命令'}
              hint={keyword || filter !== 'all' ? '调整搜索词或筛选条件后重试' : '在左侧选择目标与命令类型后提交'}
            />
          </div>
        ) : (
          <Table containerClassName="max-h-[560px] overflow-auto rounded-none border-x-0 border-b-0" className="min-w-[560px]">
            <TableHeader>
              <TableRow className="sticky top-0 z-10 bg-card hover:bg-transparent">
                <TableHead>类型</TableHead>
                <TableHead>设备</TableHead>
                <TableHead>状态</TableHead>
                <TableHead>时间</TableHead>
                <TableHead>操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(command => {
                const status = COMMAND_STATUS[command.status] || { label: '未知', tone: 'muted' as const }
                return (
                  <TableRow key={command.commandId}>
                    <TableCell>{COMMAND_KIND[command.kind] || command.kind}</TableCell>
                    <TableCell>{deviceLabel(command.agentId)}</TableCell>
                    <TableCell>
                      <StatusBadge tone={status.tone}>{status.label}</StatusBadge>
                    </TableCell>
                    <TableCell className="text-xs text-muted-fg">{fmtUnix(command.createdAtUnix)}</TableCell>
                    <TableCell>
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
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
      </Panel>
    </div>
  )
}
