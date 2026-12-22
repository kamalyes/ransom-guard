import { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { IconCopy, IconKey, IconPlugConnected, IconSearch } from '@tabler/icons-react'
import { toast } from 'sonner'
import { AccessDrawer } from '@/components/access-drawer'
import { useViewer } from '@/components/remote-viewer'
import { api, type RemoteDevice } from '@/lib/api'
import { accessState } from '@/lib/display'

export function DevicesPage() {
  const queryClient = useQueryClient()
  const viewer = useViewer()
  const [keyword, setKeyword] = useState('')
  const [accessTarget, setAccessTarget] = useState<RemoteDevice | null>(null)
  const [connectingId, setConnectingId] = useState('')

  const devices = useQuery({ queryKey: ['devices'], queryFn: api.devices, refetchInterval: 4000 })

  const rows = useMemo(() => {
    const query = keyword.trim().toLowerCase()
    const list = devices.data || []
    if (!query) return list
    return list.filter(device =>
      [device.hostname, device.deviceCode, device.agentId, device.os].some(value =>
        String(value || '').toLowerCase().includes(query),
      ),
    )
  }, [devices.data, keyword])

  const connect = async (device: RemoteDevice) => {
    setConnectingId(device.agentId)
    try {
      const session = await api.createSession({
        agentId: device.agentId,
        reason: 'web console remote assist',
        ttlSecs: 1800,
        autoApprove: true,
        fps: 5,
        inputEnabled: true,
      })
      toast.success('远程会话已创建')
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
      viewer.open(session)
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '创建远程会话失败')
    } finally {
      setConnectingId('')
    }
  }

  const copy = (value: string) => {
    void navigator.clipboard?.writeText(value).then(
      () => toast.success(`已复制设备代码 ${value}`),
      () => toast.error('复制失败'),
    )
  }

  return (
    <section className="rg-card">
      <div className="rg-card-head flex-wrap">
        <h3>设备地址簿</h3>
        <span className="rg-hint">共 {devices.data?.length ?? 0} 台设备</span>
        <div className="ml-auto flex items-center gap-2">
          <div className="relative">
            <IconSearch size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-fg" />
            <input
              className="input h-9 w-64 pl-8 text-xs max-sm:w-44"
              value={keyword}
              onChange={event => setKeyword(event.target.value)}
              placeholder="搜索主机名 / 设备代码 / Agent ID"
            />
          </div>
        </div>
      </div>

      <div className="overflow-x-auto rounded-xl border border-border">
        <table className="w-full min-w-[860px] text-sm">
          <thead>
            <tr className="border-b border-border text-left text-xs text-muted-fg">
              <th className="px-3 py-2.5 font-medium">设备代码</th>
              <th className="px-3 py-2.5 font-medium">主机</th>
              <th className="px-3 py-2.5 font-medium">系统</th>
              <th className="px-3 py-2.5 font-medium">状态</th>
              <th className="px-3 py-2.5 font-medium">访问密钥</th>
              <th className="px-3 py-2.5 font-medium">操作</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(device => {
              const state = accessState(device)
              return (
                <tr key={device.agentId} className="border-b border-border/60 last:border-0 hover:bg-primary/4">
                  <td className="px-3 py-3">
                    <button type="button" className="rg-code inline-flex items-center gap-1" onClick={() => copy(device.deviceCode)}>
                      {device.deviceCode} <IconCopy size={11} />
                    </button>
                  </td>
                  <td className="px-3 py-3">
                    <div className="font-semibold">{device.hostname || '—'}</div>
                    <div className="mt-0.5 font-mono text-[11px] text-subtle">{device.agentId}</div>
                  </td>
                  <td className="px-3 py-3 text-muted-fg">{device.os || '—'}</td>
                  <td className="px-3 py-3">
                    <span className="badge badge-muted">
                      <span className={`status-dot ${device.online ? 'is-online' : 'is-offline'}`} />
                      {device.online ? '在线' : '离线'}
                    </span>
                  </td>
                  <td className="px-3 py-3">
                    <span className={`badge ${state.tone}`}>
                      {state.label}
                      {device.oneTime && device.accessEnabled ? ' · 一次性' : ''}
                    </span>
                  </td>
                  <td className="px-3 py-3">
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        className="btn btn-xs btn-primary"
                        disabled={!device.online || connectingId === device.agentId}
                        onClick={() => void connect(device)}
                      >
                        <IconPlugConnected size={13} />
                        {connectingId === device.agentId ? '连接中…' : '连接'}
                      </button>
                      <button type="button" className="btn btn-xs" onClick={() => setAccessTarget(device)}>
                        <IconKey size={13} /> 访问密钥
                      </button>
                    </div>
                  </td>
                </tr>
              )
            })}
            {rows.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-3 py-10 text-center text-sm text-muted-fg">
                  {devices.isLoading ? '正在加载设备…' : '没有匹配的设备'}
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>

      <AccessDrawer
        open={!!accessTarget}
        agentId={accessTarget?.agentId || ''}
        hostname={accessTarget?.hostname || ''}
        onClose={() => setAccessTarget(null)}
      />
    </section>
  )
}
