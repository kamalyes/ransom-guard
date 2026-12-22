import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { fmtUnix } from '@/lib/display'

export function AuditPage() {
  const audits = useQuery({ queryKey: ['audits'], queryFn: api.audits, refetchInterval: 6000 })

  return (
    <section className="rg-card">
      <div className="rg-card-head">
        <h3>审计记录</h3>
        <span className="rg-hint">最近 {audits.data?.length ?? 0} 条</span>
      </div>
      <div className="overflow-x-auto rounded-xl border border-border">
        <table className="w-full min-w-[900px] text-sm">
          <thead>
            <tr className="border-b border-border text-left text-xs text-muted-fg">
              <th className="px-3 py-2.5 font-medium">序号</th>
              <th className="px-3 py-2.5 font-medium">时间</th>
              <th className="px-3 py-2.5 font-medium">操作人</th>
              <th className="px-3 py-2.5 font-medium">动作</th>
              <th className="px-3 py-2.5 font-medium">对象</th>
              <th className="px-3 py-2.5 font-medium">详情</th>
            </tr>
          </thead>
          <tbody>
            {(audits.data || []).map(record => (
              <tr key={`${record.seq}-${record.atUnix}`} className="border-b border-border/60 last:border-0 hover:bg-primary/4">
                <td className="px-3 py-3 font-mono text-xs">{record.seq}</td>
                <td className="px-3 py-3 text-xs text-muted-fg">{fmtUnix(record.atUnix)}</td>
                <td className="px-3 py-3">{record.actor}</td>
                <td className="px-3 py-3">
                  <span className="badge badge-info">{record.action}</span>
                </td>
                <td className="px-3 py-3 font-mono text-xs">{record.target || '—'}</td>
                <td className="max-w-[460px] truncate px-3 py-3 text-xs text-muted-fg" title={record.detail}>
                  {record.detail}
                </td>
              </tr>
            ))}
            {(audits.data || []).length === 0 ? (
              <tr>
                <td colSpan={6} className="px-3 py-10 text-center text-sm text-muted-fg">
                  {audits.isLoading ? '正在加载审计记录…' : '暂无审计记录'}
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </section>
  )
}
