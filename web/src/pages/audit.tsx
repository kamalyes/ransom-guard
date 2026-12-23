import { Fragment, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { IconChevronDown, IconChevronRight, IconHistory } from '@tabler/icons-react'
import { Select } from '@/components/select'
import { HighlightText } from '@/components/highlight'
import {
  EmptyState,
  Panel,
  PanelHead,
  SearchInput,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TableSkeleton,
} from '@/components/ui'
import { api } from '@/lib/api'
import { fmtUnix } from '@/lib/display'

export function AuditPage() {
  const audits = useQuery({ queryKey: ['audits'], queryFn: api.audits, refetchInterval: 6000 })
  const [keyword, setKeyword] = useState('')
  const [actionFilter, setActionFilter] = useState('all')
  const [expanded, setExpanded] = useState<string | null>(null)

  const all = audits.data || []
  const actions = useMemo(() => Array.from(new Set(all.map(record => record.action))).sort(), [all])

  const rows = useMemo(() => {
    const query = keyword.trim().toLowerCase()
    return all.filter(record => {
      if (actionFilter !== 'all' && record.action !== actionFilter) return false
      if (!query) return true
      return [record.actor, record.action, record.target, record.detail, String(record.seq)]
        .some(value => String(value || '').toLowerCase().includes(query))
    })
  }, [all, keyword, actionFilter])

  return (
    <Panel>
      <PanelHead
        title="审计记录"
        subtitle={`最近 ${all.length} 条 · 筛选后 ${rows.length} 条`}
        actions={
          <>
            <Select value={actionFilter} onChange={event => setActionFilter(event.target.value)}>
              <option value="all">全部动作</option>
              {actions.map(action => (
                <option key={action} value={action}>
                  {action}
                </option>
              ))}
            </Select>
            <SearchInput
              value={keyword}
              onChange={setKeyword}
              placeholder="搜索操作人 / 动作 / 对象 / 详情"
            />
          </>
        }
      />

      {audits.isLoading ? (
        <div className="p-5">
          <TableSkeleton rows={5} />
        </div>
      ) : rows.length === 0 ? (
        <div className="p-5">
          <EmptyState
            icon={<IconHistory size={26} stroke={1.6} />}
            title={keyword || actionFilter !== 'all' ? '没有匹配的审计记录' : '暂无审计记录'}
            hint={keyword || actionFilter !== 'all' ? '调整搜索词或动作筛选后重试' : '远程操作与系统变更会自动记录在这里'}
          />
        </div>
      ) : (
        <Table containerClassName="rounded-none border-x-0 border-b-0" className="min-w-[960px]">
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className="w-8" />
              <TableHead>序号</TableHead>
              <TableHead>时间</TableHead>
              <TableHead>操作人</TableHead>
              <TableHead>动作</TableHead>
              <TableHead>对象</TableHead>
              <TableHead>详情</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map(record => {
              const key = `${record.seq}-${record.atUnix}`
              const open = expanded === key
              return (
                <Fragment key={key}>
                  <TableRow
                    className={`cursor-pointer ${open ? 'bg-primary/4' : ''}`}
                    onClick={() => setExpanded(current => (current === key ? null : key))}
                  >
                    <TableCell className="text-muted-fg">
                      {open ? <IconChevronDown size={14} /> : <IconChevronRight size={14} />}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{record.seq}</TableCell>
                    <TableCell className="text-xs text-muted-fg">{fmtUnix(record.atUnix)}</TableCell>
                    <TableCell>
                      <HighlightText text={record.actor || '—'} query={keyword} />
                    </TableCell>
                    <TableCell>
                      <span className="badge badge-info">
                        <HighlightText text={record.action} query={keyword} />
                      </span>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      <HighlightText text={record.target || '—'} query={keyword} />
                    </TableCell>
                    <TableCell className="max-w-[460px] truncate text-xs text-muted-fg" title={record.detail}>
                      <HighlightText text={record.detail || ''} query={keyword} />
                    </TableCell>
                  </TableRow>
                  {open ? (
                    <TableRow className="rg-detail-row bg-muted/30 hover:bg-muted/30">
                      <TableCell />
                      <TableCell colSpan={6}>
                        <pre className="rg-alert-detail">{record.detail || '无详情'}</pre>
                      </TableCell>
                    </TableRow>
                  ) : null}
                </Fragment>
              )
            })}
          </TableBody>
        </Table>
      )}
    </Panel>
  )
}
