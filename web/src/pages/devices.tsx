import { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { IconCopy, IconInfoCircle, IconKey, IconPlugConnected, IconRefresh } from '@tabler/icons-react'
import { toast } from 'sonner'
import { AccessDrawer } from '@/components/access-drawer'
import { Drawer } from '@/components/drawer'
import { DeviceInfoView, parseDeviceInfo } from '@/components/device-info'
import { HighlightText } from '@/components/highlight'
import { QuickConnect } from '@/components/quick-connect'
import { useViewer } from '@/components/remote-viewer'
import {
  EmptyState,
  Panel,
  PanelHead,
  SearchInput,
  StatusBadge,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TableSkeleton,
} from '@/components/ui'
import { api, type DeviceInfo, type RemoteDevice } from '@/lib/api'
import { accessState } from '@/lib/display'

export function DevicesPage() {
  const queryClient = useQueryClient()
  const viewer = useViewer()
  const [keyword, setKeyword] = useState('')
  const [accessTarget, setAccessTarget] = useState<RemoteDevice | null>(null)
  const [connectingId, setConnectingId] = useState('')
  const [infoTarget, setInfoTarget] = useState<RemoteDevice | null>(null)
  const [infoLoading, setInfoLoading] = useState(false)
  const [infoError, setInfoError] = useState('')
  const [deviceInfo, setDeviceInfo] = useState<DeviceInfo | null>(null)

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
        fps: 15,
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

  const loadDeviceInfo = async (device: RemoteDevice) => {
    setInfoTarget(device)
    setDeviceInfo(null)
    setInfoError('')
    setInfoLoading(true)
    try {
      const command = await api.deviceInfo(device.agentId)
      const parsed = parseDeviceInfo(command.result)
      if (parsed) {
        setDeviceInfo(parsed)
      } else {
        setInfoError(command.error || '设备未返回有效信息，请确认 Agent 在线且版本已更新')
      }
    } catch (error) {
      setInfoError(error instanceof Error ? error.message : '采集设备信息失败')
    } finally {
      setInfoLoading(false)
    }
  }

  const copy = (value: string) => {
    void navigator.clipboard?.writeText(value).then(
      () => toast.success(`已复制设备代码 ${value}`),
      () => toast.error('复制失败'),
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <QuickConnect devices={devices.data || []} />
      <Panel>
      <PanelHead
        title="设备地址簿"
        subtitle={`共 ${devices.data?.length ?? 0} 台设备`}
        actions={
          <SearchInput
            value={keyword}
            onChange={setKeyword}
            placeholder="搜索主机名 / 设备代码"
          />
        }
      />

      {devices.isLoading ? (
        <div className="p-5">
          <TableSkeleton rows={4} />
        </div>
      ) : rows.length === 0 ? (
        <div className="p-5">
          <EmptyState
            icon={<IconPlugConnected size={26} stroke={1.6} />}
            title={keyword ? '没有匹配的设备' : '暂无接入设备'}
            hint={keyword ? '调整搜索关键词后重试' : '启动 Agent 并连接到 Master 后会自动出现在这里'}
          />
        </div>
      ) : (
        <Table containerClassName="rounded-none border-x-0 border-b-0" className="min-w-[860px]">
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead>设备代码</TableHead>
              <TableHead>主机</TableHead>
              <TableHead>系统</TableHead>
              <TableHead>状态</TableHead>
              <TableHead>访问密钥</TableHead>
              <TableHead>操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map(device => {
              const state = accessState(device)
              return (
                <TableRow key={device.agentId}>
                  <TableCell>
                    <button type="button" className="rg-code inline-flex items-center gap-1" onClick={() => copy(device.deviceCode)}>
                      <HighlightText text={device.deviceCode} query={keyword} /> <IconCopy size={11} />
                    </button>
                  </TableCell>
                  <TableCell>
                    <div className="font-semibold">
                      <HighlightText text={device.hostname || '—'} query={keyword} />
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-subtle">
                      <HighlightText text={device.agentId} query={keyword} />
                    </div>
                  </TableCell>
                  <TableCell className="text-muted-fg">
                    <HighlightText text={device.os || '—'} query={keyword} />
                  </TableCell>
                  <TableCell>
                    <StatusBadge tone={device.online ? 'good' : 'muted'}>
                      {device.online ? '在线' : '离线'}
                    </StatusBadge>
                  </TableCell>
                  <TableCell>
                    <StatusBadge tone={state.tone}>
                      {state.label}
                      {device.oneTime && device.accessEnabled ? ' · 一次性' : ''}
                    </StatusBadge>
                  </TableCell>
                  <TableCell>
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
                      <button
                        type="button"
                        className="btn btn-xs"
                        disabled={!device.online}
                        onClick={() => void loadDeviceInfo(device)}
                      >
                        <IconInfoCircle size={13} /> 设备信息
                      </button>
                    </div>
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      )}

      <AccessDrawer
        open={!!accessTarget}
        agentId={accessTarget?.agentId || ''}
        hostname={accessTarget?.hostname || ''}
        onClose={() => setAccessTarget(null)}
      />

      <Drawer
        open={!!infoTarget}
        title={`设备信息 · ${infoTarget?.hostname || infoTarget?.agentId || ''}`}
        subtitle={infoTarget ? `${infoTarget.agentId} · ${infoTarget.os}` : ''}
        width={820}
        onClose={() => setInfoTarget(null)}
        footer={
          <>
            {infoTarget ? (
              <button
                type="button"
                className="btn btn-sm"
                disabled={infoLoading}
                onClick={() => void loadDeviceInfo(infoTarget)}
              >
                <IconRefresh size={13} stroke={1.8} className={infoLoading ? 'rg-spin' : undefined} />
                {infoLoading ? '采集中…' : '重新采集'}
              </button>
            ) : null}
            <button type="button" className="btn btn-sm ml-auto" onClick={() => setInfoTarget(null)}>
              关闭
            </button>
          </>
        }
      >
        {infoLoading ? (
          <div className="flex items-center gap-2 py-10 text-sm text-muted-fg">
            <span className="rg-spinner" /> 正在采集设备信息…
          </div>
        ) : infoError ? (
          <div className="rounded-lg border border-danger/30 bg-danger/[0.06] px-3 py-2.5 text-xs text-danger">
            {infoError}
          </div>
        ) : deviceInfo ? (
          <DeviceInfoView info={deviceInfo} />
        ) : null}
      </Drawer>
      </Panel>
    </div>
  )
}
