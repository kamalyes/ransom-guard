import { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  IconAlertTriangle,
  IconCheck,
  IconChevronDown,
  IconChevronRight,
  IconCircleCheck,
  IconShieldExclamation,
} from '@tabler/icons-react'
import { toast } from 'sonner'
import { useConfirm } from '@/components/confirm'
import { HighlightText } from '@/components/highlight'
import {
  EmptyState,
  Panel,
  PanelHead,
  SearchInput,
  Segmented,
  StatusBadge,
  SummaryStrip,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TableSkeleton,
} from '@/components/ui'
import { api, type AlertSummary } from '@/lib/api'
import { SEVERITY, fmtUnix } from '@/lib/display'
import { toNumber } from '@/lib/format'

type StatusFilter = 'all' | 'open' | 'acked'
type SeverityFilter = 'all' | 'SEVERITY_CRITICAL' | 'SEVERITY_HIGH' | 'SEVERITY_MEDIUM' | 'SEVERITY_INFO'

const SEVERITY_ORDER: Record<string, number> = {
  SEVERITY_CRITICAL: 0,
  SEVERITY_HIGH: 1,
  SEVERITY_MEDIUM: 2,
  SEVERITY_INFO: 3,
}

function alertTime(alert: AlertSummary) {
  return toNumber(alert.receivedAtUnix || alert.occurredAtUnix)
}

export function AlertsPage() {
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const alerts = useQuery({ queryKey: ['alerts'], queryFn: api.alerts, refetchInterval: 5000 })
  const devices = useQuery({ queryKey: ['devices'], queryFn: api.devices, refetchInterval: 8000 })
  const [keyword, setKeyword] = useState('')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all')
  const [expanded, setExpanded] = useState<string | null>(null)
  const [acking, setAcking] = useState<string | null>(null)
  const [ackingAll, setAckingAll] = useState(false)

  const deviceLabel = (agentId: string) => {
    const device = (devices.data || []).find(item => item.agentId === agentId)
    return device ? `${device.hostname || ''} · ${device.deviceCode}` : agentId
  }

  const all = alerts.data || []
  const openAlerts = all.filter(alert => alert.status === 'ALERT_STATUS_OPEN')
  const counts = useMemo(
    () => ({
      critical: all.filter(alert => alert.severity === 'SEVERITY_CRITICAL').length,
      high: all.filter(alert => alert.severity === 'SEVERITY_HIGH').length,
      medium: all.filter(alert => alert.severity === 'SEVERITY_MEDIUM').length,
      info: all.filter(alert => alert.severity === 'SEVERITY_INFO').length,
    }),
    [all],
  )

  const rows = useMemo(() => {
    const query = keyword.trim().toLowerCase()
    return all
      .filter(alert => {
        if (statusFilter === 'open' && alert.status !== 'ALERT_STATUS_OPEN') return false
        if (statusFilter === 'acked' && alert.status === 'ALERT_STATUS_OPEN') return false
        if (severityFilter !== 'all' && alert.severity !== severityFilter) return false
        if (!query) return true
        return [alert.title, alert.detail, alert.category, alert.agentId, deviceLabel(alert.agentId)]
          .some(value => String(value || '').toLowerCase().includes(query))
      })
      .sort((a, b) => {
        const openDiff = Number(b.status === 'ALERT_STATUS_OPEN') - Number(a.status === 'ALERT_STATUS_OPEN')
        if (openDiff !== 0) return openDiff
        const severityDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
        if (severityDiff !== 0) return severityDiff
        return alertTime(b) - alertTime(a)
      })
  }, [all, keyword, statusFilter, severityFilter, devices.data])

  const openInRows = rows.filter(alert => alert.status === 'ALERT_STATUS_OPEN')

  const ack = async (alertUuid: string) => {
    setAcking(alertUuid)
    const previous = queryClient.getQueryData<AlertSummary[]>(['alerts'])
    queryClient.setQueryData<AlertSummary[]>(['alerts'], list =>
      list?.map(item =>
        item.alertUuid === alertUuid ? { ...item, status: 'ALERT_STATUS_ACKNOWLEDGED' } : item,
      ),
    )
    try {
      await api.ackAlert(alertUuid)
      toast.success('告警已确认')
      void queryClient.invalidateQueries({ queryKey: ['alerts'] })
    } catch (error) {
      queryClient.setQueryData(['alerts'], previous)
      toast.error(error instanceof Error ? error.message : '确认失败')
    } finally {
      setAcking(null)
    }
  }

  const ackFiltered = async () => {
    if (openInRows.length === 0) return
    const ok = await confirm({
      title: '批量确认告警',
      message: `确认将当前筛选出的 ${openInRows.length} 条待处理告警全部标记为已确认？`,
      confirmText: '全部确认',
    })
    if (!ok) return
    setAckingAll(true)
    let success = 0
    try {
      for (const alert of openInRows) {
        try {
          await api.ackAlert(alert.alertUuid)
          success += 1
        } catch {
          // 单条失败不中断批量操作 / Continue on single failure
        }
      }
      if (success === openInRows.length) {
        toast.success(`已确认 ${success} 条告警`)
      } else {
        toast.warning(`已确认 ${success} 条，${openInRows.length - success} 条失败`)
      }
      void queryClient.invalidateQueries({ queryKey: ['alerts'] })
    } finally {
      setAckingAll(false)
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <SummaryStrip
        loading={alerts.isLoading}
        items={[
          {
            key: 'all',
            label: '全部告警',
            value: all.length,
            onClick: () => {
              setSeverityFilter('all')
              setStatusFilter('all')
            },
            active: severityFilter === 'all' && statusFilter === 'all',
          },
          {
            key: 'open',
            label: '待处理',
            value: openAlerts.length,
            tone: openAlerts.length > 0 ? 'warning' : 'default',
            onClick: () => {
              setSeverityFilter('all')
              setStatusFilter('open')
            },
            active: severityFilter === 'all' && statusFilter === 'open',
          },
          {
            key: 'critical',
            label: '严重',
            value: counts.critical,
            tone: counts.critical > 0 ? 'danger' : 'default',
            active: severityFilter === 'SEVERITY_CRITICAL',
            onClick: () => setSeverityFilter(current => (current === 'SEVERITY_CRITICAL' ? 'all' : 'SEVERITY_CRITICAL')),
          },
          {
            key: 'high',
            label: '高危',
            value: counts.high,
            tone: counts.high > 0 ? 'warning' : 'default',
            active: severityFilter === 'SEVERITY_HIGH',
            onClick: () => setSeverityFilter(current => (current === 'SEVERITY_HIGH' ? 'all' : 'SEVERITY_HIGH')),
          },
          {
            key: 'medium',
            label: '中危',
            value: counts.medium,
            active: severityFilter === 'SEVERITY_MEDIUM',
            onClick: () => setSeverityFilter(current => (current === 'SEVERITY_MEDIUM' ? 'all' : 'SEVERITY_MEDIUM')),
          },
        ]}
      />

      <Panel>
        <PanelHead
          title="告警列表"
          subtitle={`筛选后 ${rows.length} 条 · 待处理 ${openInRows.length} 条`}
          actions={
            <>
              <SearchInput
                value={keyword}
                onChange={setKeyword}
                placeholder="搜索标题 / 详情 / 设备 / 分类"
              />
              {openInRows.length > 0 ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={ackingAll}
                  onClick={() => void ackFiltered()}
                >
                  <IconCircleCheck size={14} stroke={1.8} />
                  {ackingAll ? '确认中…' : `确认当前 ${openInRows.length} 条`}
                </button>
              ) : null}
            </>
          }
        />

        <div className="flex flex-wrap items-center gap-2 border-b border-border px-4 py-2.5">
          <Segmented
            value={statusFilter}
            onChange={setStatusFilter}
            options={[
              { value: 'all', label: `全部 ${all.length}` },
              { value: 'open', label: `待处理 ${openAlerts.length}` },
              { value: 'acked', label: `已确认 ${all.length - openAlerts.length}` },
            ]}
          />
          {severityFilter !== 'all' ? (
            <button type="button" className="text-xs text-primary" onClick={() => setSeverityFilter('all')}>
              清除级别筛选
            </button>
          ) : null}
          <span className="ml-auto text-xs text-subtle">点击行展开完整证据</span>
        </div>

        {alerts.isLoading ? (
          <div className="p-5">
            <TableSkeleton rows={5} />
          </div>
        ) : rows.length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={<IconCircleCheck size={26} stroke={1.6} />}
              title={keyword || statusFilter !== 'all' || severityFilter !== 'all' ? '没有匹配的告警' : '暂无告警'}
              hint={
                keyword || statusFilter !== 'all' || severityFilter !== 'all'
                  ? '调整搜索词或筛选条件后重试'
                  : '终端上报的告警会实时出现在这里'
              }
            />
          </div>
        ) : (
          <Table containerClassName="rounded-none border-x-0 border-b-0" className="min-w-[960px]">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="w-8" />
                <TableHead>级别</TableHead>
                <TableHead>标题</TableHead>
                <TableHead>设备</TableHead>
                <TableHead>分类</TableHead>
                <TableHead>时间</TableHead>
                <TableHead>状态</TableHead>
                <TableHead>操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(alert => {
                const severity = SEVERITY[alert.severity] || { label: '未知', tone: 'muted' as const }
                const open = alert.status === 'ALERT_STATUS_OPEN'
                const isExpanded = expanded === alert.alertUuid
                return (
                  <AlertRow
                    key={alert.alertUuid}
                    alert={alert}
                    severity={severity}
                    open={open}
                    expanded={isExpanded}
                    device={deviceLabel(alert.agentId)}
                    query={keyword}
                    acking={acking === alert.alertUuid}
                    onToggle={() => setExpanded(current => (current === alert.alertUuid ? null : alert.alertUuid))}
                    onAck={() => void ack(alert.alertUuid)}
                  />
                )
              })}
            </TableBody>
          </Table>
        )}
      </Panel>
    </div>
  )
}

function AlertRow({
  alert,
  severity,
  open,
  expanded,
  device,
  query,
  acking,
  onToggle,
  onAck,
}: {
  alert: AlertSummary
  severity: { label: string; tone: 'good' | 'info' | 'warn' | 'bad' | 'muted' }
  open: boolean
  expanded: boolean
  device: string
  query: string
  acking: boolean
  onToggle: () => void
  onAck: () => void
}) {
  return (
    <>
      <TableRow className={`cursor-pointer ${expanded ? 'bg-primary/4' : ''}`} onClick={onToggle}>
        <TableCell className="text-muted-fg">
          {expanded ? <IconChevronDown size={14} /> : <IconChevronRight size={14} />}
        </TableCell>
        <TableCell>
          <StatusBadge tone={severity.tone}>
            {alert.severity === 'SEVERITY_CRITICAL' ? <IconShieldExclamation size={12} /> : null}
            {alert.severity === 'SEVERITY_HIGH' ? <IconAlertTriangle size={12} /> : null}
            {severity.label}
          </StatusBadge>
        </TableCell>
        <TableCell>
          <div className="font-semibold">
            <HighlightText text={alert.title} query={query} />
          </div>
          {alert.detail ? (
            <div className="mt-0.5 max-w-[460px] truncate text-[11px] text-muted-fg" title={alert.detail}>
              <HighlightText text={alert.detail} query={query} />
            </div>
          ) : null}
        </TableCell>
        <TableCell>
          <HighlightText text={device} query={query} />
        </TableCell>
        <TableCell className="text-muted-fg">{alert.category}</TableCell>
        <TableCell className="text-xs text-muted-fg">{fmtUnix(alert.receivedAtUnix || alert.occurredAtUnix)}</TableCell>
        <TableCell>
          <StatusBadge tone={open ? 'warn' : 'good'}>{open ? '待处理' : '已确认'}</StatusBadge>
        </TableCell>
        <TableCell>
          {open ? (
            <button
              type="button"
              className="btn btn-xs"
              disabled={acking}
              onClick={event => {
                event.stopPropagation()
                onAck()
              }}
            >
              <IconCheck size={13} /> {acking ? '确认中…' : '确认'}
            </button>
          ) : (
            <span className="text-xs text-subtle">—</span>
          )}
        </TableCell>
      </TableRow>
      {expanded ? (
        <TableRow className="rg-detail-row bg-muted/30 hover:bg-muted/30">
          <TableCell />
          <TableCell colSpan={7}>
            <div className="grid gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-2 text-muted-fg">
                <span className="badge badge-muted">告警 ID {alert.alertUuid}</span>
                <span className="badge badge-muted">Agent {alert.agentId}</span>
                <span className="badge badge-muted">{alert.category}</span>
                <span>发生时间 {fmtUnix(alert.occurredAtUnix)}</span>
                <span>接收时间 {fmtUnix(alert.receivedAtUnix)}</span>
              </div>
              <pre className="rg-alert-detail">{alert.detail || '无详细证据'}</pre>
            </div>
          </TableCell>
        </TableRow>
      ) : null}
    </>
  )
}
