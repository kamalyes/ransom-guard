import { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { IconBug, IconCheck, IconSend, IconX } from '@tabler/icons-react'
import { toast } from 'sonner'
import { CommandResultDrawer } from '@/components/command-result-drawer'
import { HighlightText } from '@/components/highlight'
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
import { api, type CommandTask } from '@/lib/api'
import { COMMAND_KIND, COMMAND_STATUS, fmtUnix } from '@/lib/display'

const KIND_OPTIONS = [
  { value: 'kill_process', label: '结束进程', params: '{"pid": 1234}' },
  { value: 'block_ip', label: '封禁 IP', params: '{"ip": "203.0.113.10"}' },
  { value: 'collect_forensics', label: '采集取证包', params: '{"duration_secs": 60}' },
  { value: 'run_script', label: '自定义脚本 (JS / Python / Go / Shell)', params: '' },
  { value: 'collect_device_info', label: '采集设备信息', params: '{}' },
]

const SCRIPT_LANGUAGES = [
  { value: 'javascript', label: 'JavaScript (Node / Bun)' },
  { value: 'python', label: 'Python 3' },
  { value: 'go', label: 'Go' },
  { value: 'shell', label: 'Shell / Bash' },
]

const SCRIPT_TEMPLATES: Record<string, string> = {
  javascript: [
    "const info = JSON.parse(require('fs').readFileSync(process.env.RG_DEVICE_INFO, 'utf8'))",
    "console.log('hello from javascript on', process.env.RG_DEVICE_OS, info.arch)",
    "console.log('host:', process.env.RG_DEVICE_HOSTNAME, 'user:', process.env.RG_DEVICE_USER)",
  ].join('\n'),
  python: [
    'import os, json',
    "with open(os.environ['RG_DEVICE_INFO'], encoding='utf-8') as fh:",
    '    info = json.load(fh)',
    "print('hello from python on', os.environ['RG_DEVICE_OS'], info['arch'])",
    "print('host:', os.environ['RG_DEVICE_HOSTNAME'], 'user:', os.environ['RG_DEVICE_USER'])",
  ].join('\n'),
  go: [
    'package main',
    '',
    'import (',
    '\t"fmt"',
    '\t"os"',
    ')',
    '',
    'func main() {',
    '\tfmt.Println("hello from go on", os.Getenv("RG_DEVICE_OS"), os.Getenv("RG_DEVICE_ARCH"))',
    '\tfmt.Println("host:", os.Getenv("RG_DEVICE_HOSTNAME"), "user:", os.Getenv("RG_DEVICE_USER"))',
    '}',
  ].join('\n'),
  shell: [
    'echo "hello from shell on $RG_DEVICE_OS $RG_DEVICE_ARCH"',
    'echo "host: $RG_DEVICE_HOSTNAME user: $RG_DEVICE_USER"',
    'cat "$RG_DEVICE_INFO" | head -n 8',
  ].join('\n'),
}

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
  const [busyCommandId, setBusyCommandId] = useState<string | null>(null)
  const [keyword, setKeyword] = useState('')
  const [filter, setFilter] = useState<CommandFilter>('all')

  const [scriptLanguage, setScriptLanguage] = useState('python')
  const [scriptCode, setScriptCode] = useState(SCRIPT_TEMPLATES.python)
  const [scriptArgs, setScriptArgs] = useState('')
  const [scriptTimeout, setScriptTimeout] = useState('30')
  const [scriptDebug, setScriptDebug] = useState(true)
  const [debugRunning, setDebugRunning] = useState(false)

  const [detailCommand, setDetailCommand] = useState<CommandTask | null>(null)
  const [detailOpen, setDetailOpen] = useState(false)

  const isScript = kind === 'run_script'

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
        command.params?.language,
        command.agentId,
        deviceLabel(command.agentId),
        command.status,
      ].some(value => String(value || '').toLowerCase().includes(query))
    })
  }, [all, keyword, filter, devices.data])

  const openDetail = (command: CommandTask) => {
    setDetailCommand(command)
    setDetailOpen(true)
  }

  const submit = async () => {
    const target = agentId || devices.data?.[0]?.agentId
    if (!target) {
      toast.error('请选择目标 Agent')
      return
    }
    let finalParams: Record<string, string> = {}
    if (isScript) {
      if (!scriptCode.trim()) {
        toast.error('请输入脚本代码')
        return
      }
      finalParams = {
        language: scriptLanguage,
        code: scriptCode,
        timeout_secs: scriptTimeout || '30',
      }
      if (scriptArgs.trim()) finalParams.args = scriptArgs.trim()
      if (scriptDebug) finalParams.debug = '1'
    } else {
      try {
        const raw = JSON.parse(params || '{}') as Record<string, unknown>
        finalParams = Object.fromEntries(Object.entries(raw).map(([key, value]) => [key, String(value)]))
      } catch {
        toast.error('参数 JSON 格式非法')
        return
      }
    }
    setSubmitting(true)
    try {
      await api.createCommand({ agentId: target, kind, params: finalParams, reason })
      toast.success('命令已提交，等待审批')
      setReason('')
      void queryClient.invalidateQueries({ queryKey: ['commands'] })
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '提交失败')
    } finally {
      setSubmitting(false)
    }
  }

  const debugRun = async () => {
    const target = agentId || devices.data?.[0]?.agentId
    if (!target) {
      toast.error('请选择目标 Agent')
      return
    }
    if (!scriptCode.trim()) {
      toast.error('请输入脚本代码')
      return
    }
    setDebugRunning(true)
    try {
      const command = await api.debugCommand({
        agentId: target,
        language: scriptLanguage,
        code: scriptCode,
        args: scriptArgs.trim() || undefined,
        timeoutSecs: Number(scriptTimeout) || 30,
        reason: reason.trim() || 'web console debug run',
      })
      openDetail(command)
      if (command.status === 'COMMAND_STATUS_SUCCEEDED') {
        toast.success('调试执行成功')
      } else if (command.status === 'COMMAND_STATUS_FAILED') {
        toast.error('调试执行失败，请查看输出')
      } else {
        toast.message('调试命令已下发，等待 Agent 返回结果')
      }
      void queryClient.invalidateQueries({ queryKey: ['commands'] })
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '调试运行失败')
    } finally {
      setDebugRunning(false)
    }
  }

  const approve = async (commandId: string, ok: boolean) => {
    setBusyCommandId(commandId)
    const previous = queryClient.getQueryData(['commands'])
    queryClient.setQueryData<typeof all>(['commands'], list =>
      list?.map(command =>
        command.commandId === commandId
          ? { ...command, status: ok ? 'COMMAND_STATUS_APPROVED' : 'COMMAND_STATUS_REJECTED' }
          : command,
      ),
    )
    try {
      await api.approveCommand(commandId, ok)
      toast.success(ok ? '已批准' : '已拒绝')
      void queryClient.invalidateQueries({ queryKey: ['commands'] })
    } catch (error) {
      queryClient.setQueryData(['commands'], previous)
      toast.error(error instanceof Error ? error.message : '审批失败')
    } finally {
      setBusyCommandId(null)
    }
  }

  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,440px)_minmax(0,1fr)]">
      <Panel>
        <PanelHead
          title="下发处置命令"
          subtitle={isScript ? '支持 JS / Python / Go / Shell，调试运行会直接下发并返回日志' : '提交后需审批通过才会下发'}
        />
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
                if (option && option.params) setParams(option.params)
              }}
            >
              {KIND_OPTIONS.map(option => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </Select>
          </Field>

          {isScript ? (
            <>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="脚本语言" required>
                  <Select
                    value={scriptLanguage}
                    onChange={event => {
                      const next = event.target.value
                      setScriptLanguage(next)
                      setScriptCode(SCRIPT_TEMPLATES[next] || '')
                    }}
                  >
                    {SCRIPT_LANGUAGES.map(option => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </Select>
                </Field>
                <Field label="超时（秒）" hint="1 - 300，默认 30">
                  <input
                    className="input h-10 font-mono"
                    value={scriptTimeout}
                    onChange={event => setScriptTimeout(event.target.value)}
                    placeholder="30"
                  />
                </Field>
              </div>
              <Field
                label="脚本代码"
                required
                hint="可通过 RG_DEVICE_INFO 读取设备信息 JSON 文件，RG_AGENT_ID / RG_DEVICE_OS / RG_DEVICE_IP / RG_DEBUG 等环境变量直接可用"
              >
                <textarea
                  rows={11}
                  spellCheck={false}
                  className="input font-mono text-xs leading-relaxed"
                  value={scriptCode}
                  onChange={event => setScriptCode(event.target.value)}
                />
              </Field>
              <Field label="脚本参数" hint="JSON 数组或空格分隔，通过 argv 传入脚本">
                <input
                  className="input h-10 font-mono text-xs"
                  value={scriptArgs}
                  onChange={event => setScriptArgs(event.target.value)}
                  placeholder='["--target", "demo"]'
                />
              </Field>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={scriptDebug}
                  onChange={event => setScriptDebug(event.target.checked)}
                />
                <span className="track" />
                <span>调试模式（返回完整日志、耗时与设备信息）</span>
              </label>
            </>
          ) : (
            <Field label="参数 JSON" required hint="不同命令类型对应不同参数，例如结束进程使用 pid">
              <textarea
                rows={3}
                className="input font-mono text-xs"
                value={params}
                onChange={event => setParams(event.target.value)}
              />
            </Field>
          )}

          <Field label="理由" hint="处置依据会写入审计与命令记录">
            <input
              className="input h-10"
              value={reason}
              onChange={event => setReason(event.target.value)}
              placeholder="处置依据"
            />
          </Field>
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className="btn btn-primary" disabled={submitting} onClick={() => void submit()}>
              <IconSend size={15} stroke={1.8} className={submitting ? 'rg-spin' : undefined} />
              {submitting ? '提交中…' : '提交命令'}
            </button>
            {isScript ? (
              <button
                type="button"
                className="btn"
                disabled={debugRunning}
                title="需要审批权限，直接下发并等待输出"
                onClick={() => void debugRun()}
              >
                <IconBug size={15} stroke={1.8} className={debugRunning ? 'rg-spin' : undefined} />
                {debugRunning ? '调试运行中…' : '调试运行'}
              </button>
            ) : null}
            {isScript ? (
              <span className="text-xs text-subtle">调试运行跳过双人复核，需要审批权限</span>
            ) : null}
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
          <Table containerClassName="max-h-[560px] overflow-auto rounded-none border-x-0 border-b-0" className="min-w-[640px]">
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
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span>
                          <HighlightText text={COMMAND_KIND[command.kind] || command.kind} query={keyword} />
                        </span>
                        {command.params?.language ? (
                          <span className="rounded-md border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[10.5px] text-muted-fg">
                            {command.params.language}
                          </span>
                        ) : null}
                        {command.params?.debug === '1' ? (
                          <span className="rounded-md border border-primary/25 bg-primary/8 px-1.5 py-0.5 text-[10.5px] text-primary">
                            debug
                          </span>
                        ) : null}
                      </div>
                    </TableCell>
                    <TableCell>
                      <HighlightText text={deviceLabel(command.agentId)} query={keyword} />
                    </TableCell>
                    <TableCell>
                      <StatusBadge tone={status.tone}>{status.label}</StatusBadge>
                    </TableCell>
                    <TableCell className="text-xs text-muted-fg">{fmtUnix(command.createdAtUnix)}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {command.status === 'COMMAND_STATUS_PENDING_APPROVAL' ? (
                          <>
                            <button
                              type="button"
                              className="btn btn-xs btn-primary"
                              disabled={busyCommandId === command.commandId}
                              onClick={() => void approve(command.commandId, true)}
                            >
                              <IconCheck size={13} className={busyCommandId === command.commandId ? 'rg-spin' : undefined} /> 批准
                            </button>
                            <button
                              type="button"
                              className="btn btn-xs btn-danger"
                              disabled={busyCommandId === command.commandId}
                              onClick={() => void approve(command.commandId, false)}
                            >
                              <IconX size={13} /> 拒绝
                            </button>
                          </>
                        ) : null}
                        {command.result || command.error ? (
                          <button type="button" className="btn btn-xs btn-ghost" onClick={() => openDetail(command)}>
                            查看结果
                          </button>
                        ) : command.status !== 'COMMAND_STATUS_PENDING_APPROVAL' ? (
                          <span className="text-xs text-subtle">—</span>
                        ) : null}
                      </div>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
      </Panel>

      <CommandResultDrawer
        command={detailCommand}
        open={detailOpen}
        onClose={() => setDetailOpen(false)}
      />
    </div>
  )
}
