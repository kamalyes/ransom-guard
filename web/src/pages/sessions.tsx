import { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { IconCheck, IconCopy, IconPlayerPlay, IconX } from '@tabler/icons-react'
import { toast } from 'sonner'
import { useConfirm } from '@/components/confirm'
import { HighlightText } from '@/components/highlight'
import { useViewer } from '@/components/remote-viewer'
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
import { api, type RemoteSession } from '@/lib/api'
import { REMOTE_STATUS, fmtUnix } from '@/lib/display'
import { copyText } from '@/lib/format'

type SessionFilter = 'all' | 'active' | 'pending' | 'ended'

const ACTIVE = 'REMOTE_SESSION_STATUS_ACTIVE'
const PENDING = 'REMOTE_SESSION_STATUS_PENDING_APPROVAL'

export function SessionsPage() {
  const queryClient = useQueryClient()
  const viewer = useViewer()
  const confirm = useConfirm()
  const sessions = useQuery({ queryKey: ['sessions'], queryFn: api.sessions, refetchInterval: 4000 })
  const devices = useQuery({ queryKey: ['devices'], queryFn: api.devices, refetchInterval: 4000 })
  const [keyword, setKeyword] = useState('')
  const [filter, setFilter] = useState<SessionFilter>('all')
  const [busyId, setBusyId] = useState<string | null>(null)

  const deviceLabel = (agentId: string) => {
    const device = (devices.data || []).find(item => item.agentId === agentId)
    return device ? `${device.hostname || ''} · ${device.deviceCode}` : agentId
  }

  const all = sessions.data || []
  const activeCount = all.filter(item => item.status === ACTIVE).length
  const pendingCount = all.filter(item => item.status === PENDING).length
  const endedCount = all.length - activeCount - pendingCount

  const rows = useMemo(() => {
    const query = keyword.trim().toLowerCase()
    return all
      .filter(session => {
        if (filter === 'active' && session.status !== ACTIVE) return false
        if (filter === 'pending' && session.status !== PENDING) return false
        if (filter === 'ended' && (session.status === ACTIVE || session.status === PENDING)) return false
        if (!query) return true
        return [
          session.sessionId,
          session.agentId,
          session.requestedBy,
          session.approvedBy,
          session.reason,
          deviceLabel(session.agentId),
        ].some(value => String(value || '').toLowerCase().includes(query))
      })
      .sort((a, b) => {
        const rank = (status: string) => (status === ACTIVE ? 0 : status === PENDING ? 1 : 2)
        const rankDiff = rank(a.status) - rank(b.status)
        if (rankDiff !== 0) return rankDiff
        return Number(b.createdAtUnix || 0) - Number(a.createdAtUnix || 0)
      })
  }, [all, keyword, filter, devices.data])

  const approve = async (session: RemoteSession) => {
    setBusyId(session.sessionId)
    const previous = queryClient.getQueryData<RemoteSession[]>(['sessions'])
    queryClient.setQueryData<RemoteSession[]>(['sessions'], list =>
      list?.map(item => (item.sessionId === session.sessionId ? { ...item, status: ACTIVE } : item)),
    )
    try {
      await api.approveSession(session.sessionId, true)
      toast.success('已审批通过')
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    } catch (error) {
      queryClient.setQueryData(['sessions'], previous)
      toast.error(error instanceof Error ? error.message : '审批失败')
    } finally {
      setBusyId(null)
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
    setBusyId(session.sessionId)
    const previous = queryClient.getQueryData<RemoteSession[]>(['sessions'])
    queryClient.setQueryData<RemoteSession[]>(['sessions'], list =>
      list?.map(item =>
        item.sessionId === session.sessionId ? { ...item, status: 'REMOTE_SESSION_STATUS_ENDED' } : item,
      ),
    )
    try {
      await api.closeSession(session.sessionId)
      toast.success('会话已关闭')
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    } catch (error) {
      queryClient.setQueryData(['sessions'], previous)
      toast.error(error instanceof Error ? error.message : '关闭失败')
    } finally {
      setBusyId(null)
    }
  }

  const copy = (value: string) => {
    void copyText(value).then(ok => (ok ? toast.success('已复制会话 ID') : toast.error('复制失败')))
  }

  return (
    <div className="flex flex-col gap-4">
      <SummaryStrip
        loading={sessions.isLoading}
        items={[
          { key: 'all', label: '全部会话', value: all.length, onClick: () => setFilter('all'), active: filter === 'all' },
          {
            key: 'active',
            label: '活跃',
            value: activeCount,
            tone: activeCount > 0 ? 'success' : 'default',
            onClick: () => setFilter('active'),
            active: filter === 'active',
          },
          {
            key: 'pending',
            label: '待审批',
            value: pendingCount,
            tone: pendingCount > 0 ? 'warning' : 'default',
            onClick: () => setFilter('pending'),
            active: filter === 'pending',
          },
          { key: 'ended', label: '已结束', value: endedCount, onClick: () => setFilter('ended'), active: filter === 'ended' },
        ]}
      />

      <Panel>
        <PanelHead
          title="远程会话"
          subtitle={`筛选后 ${rows.length} 条`}
          actions={
            <SearchInput
              value={keyword}
              onChange={setKeyword}
              placeholder="搜索会话 / 设备 / 申请人"
            />
          }
        />

        <div className="flex flex-wrap items-center gap-2 border-b border-border px-4 py-2.5">
          <Segmented
            value={filter}
            onChange={setFilter}
            options={[
              { value: 'all', label: `全部 ${all.length}` },
              { value: 'active', label: `活跃 ${activeCount}` },
              { value: 'pending', label: `待审批 ${pendingCount}` },
              { value: 'ended', label: `已结束 ${endedCount}` },
            ]}
          />
          <span className="ml-auto text-xs text-subtle">点击会话 ID 可复制</span>
        </div>

        {sessions.isLoading ? (
          <div className="p-5">
            <TableSkeleton rows={4} />
          </div>
        ) : rows.length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={<IconPlayerPlay size={26} stroke={1.6} />}
              title={keyword || filter !== 'all' ? '没有匹配的会话' : '暂无远程会话'}
              hint={
                keyword || filter !== 'all'
                  ? '调整搜索词或筛选条件后重试'
                  : '在设备页发起远程协助或快速连接后，会话会出现在这里'
              }
            />
          </div>
        ) : (
          <Table containerClassName="rounded-none border-x-0 border-b-0" className="min-w-[960px]">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>会话</TableHead>
                <TableHead>设备</TableHead>
                <TableHead>状态</TableHead>
                <TableHead>申请人</TableHead>
                <TableHead>审批人</TableHead>
                <TableHead>创建时间</TableHead>
                <TableHead>操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(session => {
                const status = REMOTE_STATUS[session.status] || { label: '未知', tone: 'muted' as const }
                return (
                  <TableRow key={session.sessionId}>
                    <TableCell>
                      <button
                        type="button"
                        className="inline-flex items-center gap-1 font-mono text-xs hover:text-primary"
                        onClick={() => copy(session.sessionId)}
                      >
                        <HighlightText text={session.sessionId} query={keyword} /> <IconCopy size={11} />
                      </button>
                      {session.reason ? (
                        <div className="mt-0.5 max-w-[220px] truncate text-[11px] text-muted-fg" title={session.reason}>
                          <HighlightText text={session.reason} query={keyword} />
                        </div>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <HighlightText text={deviceLabel(session.agentId)} query={keyword} />
                    </TableCell>
                    <TableCell>
                      <StatusBadge tone={status.tone}>{status.label}</StatusBadge>
                    </TableCell>
                    <TableCell>
                      <HighlightText text={session.requestedBy || '—'} query={keyword} />
                    </TableCell>
                    <TableCell className="text-muted-fg">{session.approvedBy || '—'}</TableCell>
                    <TableCell className="text-xs text-muted-fg">{fmtUnix(session.createdAtUnix)}</TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1.5">
                        {session.status === PENDING ? (
                          <button
                            type="button"
                            className="btn btn-xs btn-primary"
                            disabled={busyId === session.sessionId}
                            onClick={() => void approve(session)}
                          >
                            <IconCheck size={13} className={busyId === session.sessionId ? 'rg-spin' : undefined} />
                            {busyId === session.sessionId ? '审批中…' : '审批通过'}
                          </button>
                        ) : null}
                        {session.status === ACTIVE ? (
                          <>
                            <button type="button" className="btn btn-xs btn-primary" onClick={() => viewer.open(session)}>
                              <IconPlayerPlay size={13} /> 打开
                            </button>
                            <button
                              type="button"
                              className="btn btn-xs btn-danger"
                              disabled={busyId === session.sessionId}
                              onClick={() => void close(session)}
                            >
                              <IconX size={13} />
                              {busyId === session.sessionId ? '关闭中…' : '关闭'}
                            </button>
                          </>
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
    </div>
  )
}
