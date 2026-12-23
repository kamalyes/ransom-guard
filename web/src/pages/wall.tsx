import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  IconCopy,
  IconDeviceDesktop,
  IconEye,
  IconEyeOff,
  IconPlugConnected,
  IconRefresh,
} from '@tabler/icons-react'
import { toast } from 'sonner'
import { useViewer } from '@/components/remote-viewer'
import { EmptyState, Panel, PanelHead, StatusBadge } from '@/components/ui'
import { api, type RemoteDevice, type RemoteSession } from '@/lib/api'

type PreviewStatus = 'idle' | 'starting' | 'live' | 'error'

function WallCard({ device, live }: { device: RemoteDevice; live: boolean }) {
  const viewer = useViewer()
  const queryClient = useQueryClient()
  const [status, setStatus] = useState<PreviewStatus>('idle')
  const [error, setError] = useState('')
  const [frameUrl, setFrameUrl] = useState('')
  const [connecting, setConnecting] = useState(false)
  const sessionRef = useRef<RemoteSession | null>(null)

  useEffect(() => {
    if (!live || !device.online) {
      return
    }
    let cancelled = false
    let timer: number | undefined
    let lastUrl = ''
    let seq = 0
    const controller = new AbortController()
    setStatus('starting')
    setError('')

    const boot = async () => {
      try {
        const session = await api.createSession({
          agentId: device.agentId,
          reason: 'screen wall preview',
          ttlSecs: 900,
          autoApprove: true,
          fps: 2,
          inputEnabled: false,
        })
        if (cancelled) {
          void api.closeSession(session.sessionId, 'screen wall closed').catch(() => {})
          return
        }
        sessionRef.current = session
        setStatus('live')
        void queryClient.invalidateQueries({ queryKey: ['sessions'] })

        const tick = async () => {
          if (cancelled) return
          try {
            const frame = await api.frameBinary(session.sessionId, seq, controller.signal)
            if (frame) {
              seq = frame.seq
              const url = URL.createObjectURL(frame.blob)
              if (lastUrl) URL.revokeObjectURL(lastUrl)
              lastUrl = url
              setFrameUrl(url)
            }
          } catch {
            // 单帧失败不打断预览，下一轮继续拉取
          }
          if (!cancelled) timer = window.setTimeout(tick, 1200)
        }
        void tick()
      } catch (err) {
        if (!cancelled) {
          setStatus('error')
          setError(err instanceof Error ? err.message : '预览启动失败')
        }
      }
    }
    void boot()

    return () => {
      cancelled = true
      controller.abort()
      if (timer) window.clearTimeout(timer)
      if (lastUrl) URL.revokeObjectURL(lastUrl)
      const session = sessionRef.current
      sessionRef.current = null
      if (session) void api.closeSession(session.sessionId, 'screen wall closed').catch(() => {})
    }
  }, [live, device.online, device.agentId, queryClient])

  const connect = async () => {
    setConnecting(true)
    try {
      const session = await api.createSession({
        agentId: device.agentId,
        reason: 'screen wall remote assist',
        ttlSecs: 1800,
        autoApprove: true,
        fps: 15,
        inputEnabled: true,
      })
      toast.success('远程会话已创建')
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
      viewer.open(session, 'desktop')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '创建远程会话失败')
    } finally {
      setConnecting(false)
    }
  }

  const copy = (value: string) => {
    void navigator.clipboard?.writeText(value).then(
      () => toast.success(`已复制设备代码 ${value}`),
      () => toast.error('复制失败'),
    )
  }

  const showFrame = live && device.online && status === 'live' && frameUrl

  return (
    <div className="flex flex-col overflow-hidden rounded-xl border border-border bg-card/60">
      <div className="flex items-center gap-2 border-b border-border px-3 py-2">
        <span
          className={`h-2 w-2 shrink-0 rounded-full ${device.online ? 'bg-success' : 'bg-muted-fg/40'}`}
          title={device.online ? '在线' : '离线'}
        />
        <div className="min-w-0 flex-1">
          <div className="truncate text-sm font-semibold" title={device.hostname}>
            {device.hostname || device.agentId}
          </div>
          <div className="truncate text-[11px] text-subtle">{device.os || '未知系统'}</div>
        </div>
        <StatusBadge tone={device.online ? 'good' : 'muted'}>{device.online ? '在线' : '离线'}</StatusBadge>
      </div>

      <div className="relative aspect-video bg-black/85">
        {showFrame ? (
          <img src={frameUrl} alt={`${device.hostname} 屏幕预览`} className="h-full w-full object-contain" />
        ) : (
          <div className="flex h-full flex-col items-center justify-center gap-1.5 px-3 text-center">
            {!device.online ? (
              <span className="text-xs text-muted-fg">设备离线</span>
            ) : !live ? (
              <span className="text-xs text-muted-fg">已暂停预览</span>
            ) : status === 'starting' ? (
              <>
                <span className="rg-spinner" />
                <span className="text-xs text-muted-fg">正在建立预览…</span>
              </>
            ) : status === 'error' ? (
              <span className="text-xs text-danger">{error || '预览失败'}</span>
            ) : (
              <span className="text-xs text-muted-fg">等待首帧画面…</span>
            )}
          </div>
        )}
        {showFrame ? (
          <span className="absolute left-2 top-2 inline-flex items-center gap-1 rounded bg-black/60 px-1.5 py-0.5 text-[10px] text-success">
            <span className="h-1.5 w-1.5 rounded-full bg-success" /> 预览中
          </span>
        ) : null}
      </div>

      <div className="flex items-center gap-2 border-t border-border px-3 py-2">
        <button
          type="button"
          className="rg-code inline-flex items-center gap-1 text-[11px]"
          title="点击复制设备代码"
          onClick={() => copy(device.deviceCode)}
        >
          {device.deviceCode} <IconCopy size={11} />
        </button>
        <button
          type="button"
          className="btn btn-xs btn-primary ml-auto"
          disabled={!device.online || connecting}
          onClick={() => void connect()}
        >
          <IconPlugConnected size={12} />
          {connecting ? '连接中…' : '远程控制'}
        </button>
      </div>
    </div>
  )
}

export function WallPage() {
  const [live, setLive] = useState(true)
  const [keyword, setKeyword] = useState('')
  const devices = useQuery({ queryKey: ['devices'], queryFn: api.devices, refetchInterval: 4000 })

  const list = useMemo(() => {
    const query = keyword.trim().toLowerCase()
    const all = devices.data || []
    const filtered = query
      ? all.filter(device =>
          [device.hostname, device.deviceCode, device.agentId, device.os].some(value =>
            String(value || '').toLowerCase().includes(query),
          ),
        )
      : all
    return [...filtered].sort((a, b) => Number(b.online) - Number(a.online))
  }, [devices.data, keyword])

  const onlineCount = useMemo(() => (devices.data || []).filter(device => device.online).length, [devices.data])

  return (
    <Panel>
      <PanelHead
        title="屏幕墙"
        subtitle={`在线 ${onlineCount} / 共 ${devices.data?.length ?? 0} 台设备 · 实时查看屏幕缩略图，点击卡片发起远程控制`}
        actions={
          <div className="flex items-center gap-2">
            <input
              className="input h-8 w-44 text-xs"
              value={keyword}
              onChange={event => setKeyword(event.target.value)}
              placeholder="搜索主机名 / 设备代码"
            />
            <button type="button" className="btn btn-sm" onClick={() => void devices.refetch()}>
              <IconRefresh size={13} stroke={1.8} className={devices.isFetching ? 'rg-spin' : undefined} />
              刷新
            </button>
            <button
              type="button"
              className={`btn btn-sm ${live ? 'btn-primary' : ''}`}
              onClick={() => setLive(value => !value)}
              title={live ? '暂停所有设备预览' : '开始实时预览在线设备'}
            >
              {live ? <IconEye size={13} stroke={1.8} /> : <IconEyeOff size={13} stroke={1.8} />}
              {live ? '实时预览中' : '已暂停预览'}
            </button>
          </div>
        }
      />

      {devices.isLoading ? (
        <div className="flex items-center gap-2 p-10 text-sm text-muted-fg">
          <span className="rg-spinner" /> 正在加载设备…
        </div>
      ) : list.length === 0 ? (
        <div className="p-5">
          <EmptyState
            icon={<IconDeviceDesktop size={26} stroke={1.6} />}
            title={keyword ? '没有匹配的设备' : '暂无接入设备'}
            hint={keyword ? '调整搜索关键词后重试' : '启动 Agent 并连接到 Master 后会自动出现在这里'}
          />
        </div>
      ) : (
        <div className="grid gap-4 p-5 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
          {list.map(device => (
            <WallCard key={device.agentId} device={device} live={live} />
          ))}
        </div>
      )}
    </Panel>
  )
}
