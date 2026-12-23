import type { ReactNode } from 'react'
import {
  IconCpu,
  IconDeviceDesktop,
  IconNetwork,
  IconTerminal2,
  IconUser,
} from '@tabler/icons-react'
import type { DeviceInfo } from '@/lib/api'
import { fmtUnix } from '@/lib/display'
import { formatBytes } from '@/lib/format'

/** 解析设备信息 JSON，兼容脚本调试载荷与采集命令结果 */
export function parseDeviceInfo(raw?: string): DeviceInfo | null {
  if (!raw) return null
  try {
    const data = JSON.parse(raw) as DeviceInfo
    if (data && typeof data === 'object' && typeof data.hostname === 'string') return data
  } catch {
    /* 非 JSON 结果忽略 */
  }
  return null
}

function formatUptime(seconds: number) {
  if (!seconds || seconds <= 0) return '—'
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  const parts: string[] = []
  if (days > 0) parts.push(`${days} 天`)
  if (hours > 0) parts.push(`${hours} 小时`)
  if (parts.length < 2) parts.push(`${minutes} 分钟`)
  return parts.join(' ')
}

function InfoCell({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="min-w-0 rounded-lg border border-border/70 bg-muted/20 px-3 py-2">
      <div className="text-[11px] text-muted-fg">{label}</div>
      <div className="mt-0.5 truncate text-[13px] font-medium" title={typeof value === 'string' ? value : undefined}>
        {value || '—'}
      </div>
    </div>
  )
}

export function DeviceInfoView({ info }: { info: DeviceInfo }) {
  const osVersion = info.osVersion || info.os_version || ''
  const ips = info.localIps || info.local_ips || []
  const cpuCount = info.cpuCount ?? info.cpu_count ?? 0
  const totalMemoryMb = info.totalMemoryMb ?? info.total_memory_mb ?? 0
  const uptimeSecs = info.uptimeSecs ?? info.uptime_secs ?? 0
  const collectedAt = info.collectedAtUnix ?? info.collected_at_unix
  const agentId = info.agentId || info.agent_id || ''
  const runtimes = info.runtimes || []

  return (
    <div className="flex flex-col gap-4">
      <div>
        <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-muted-fg">
          <IconDeviceDesktop size={14} stroke={1.8} /> 主机信息
        </div>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          <InfoCell label="主机名" value={info.hostname} />
          <InfoCell label="Agent ID" value={<span className="font-mono text-xs">{agentId}</span>} />
          <InfoCell label="操作系统" value={`${info.os} ${osVersion}`.trim()} />
          <InfoCell label="CPU 架构" value={info.arch} />
          <InfoCell
            label="当前用户"
            value={
              <span className="inline-flex items-center gap-1">
                <IconUser size={12} stroke={1.8} /> {info.username}
              </span>
            }
          />
          <InfoCell label="采集时间" value={collectedAt ? fmtUnix(collectedAt) : '—'} />
        </div>
      </div>

      <div>
        <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-muted-fg">
          <IconNetwork size={14} stroke={1.8} /> 网络与资源
        </div>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          <InfoCell
            label="本机 IP"
            value={ips.length > 0 ? <span className="font-mono text-xs">{ips.join(' / ')}</span> : '—'}
          />
          <InfoCell
            label="CPU 核心"
            value={
              <span className="inline-flex items-center gap-1">
                <IconCpu size={12} stroke={1.8} /> {cpuCount || '—'} 核
              </span>
            }
          />
          <InfoCell
            label="内存"
            value={totalMemoryMb > 0 ? formatBytes(totalMemoryMb * 1024 * 1024) : '—'}
          />
          <InfoCell label="运行时长" value={formatUptime(uptimeSecs)} />
          <InfoCell label="工作目录" value={<span className="font-mono text-[11px]">{info.currentDir || info.current_dir || '—'}</span>} />
          <InfoCell label="主目录" value={<span className="font-mono text-[11px]">{info.homeDir || info.home_dir || '—'}</span>} />
        </div>
      </div>

      <div>
        <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-muted-fg">
          <IconTerminal2 size={14} stroke={1.8} /> 可用脚本运行时
        </div>
        {runtimes.length === 0 ? (
          <div className="rounded-lg border border-dashed border-border px-3 py-3 text-xs text-muted-fg">
            未检测到可用的 JS / Python / Go / Shell 运行时
          </div>
        ) : (
          <div className="grid gap-2 sm:grid-cols-2">
            {runtimes.map(runtime => (
              <div
                key={`${runtime.language}-${runtime.name}`}
                className="flex items-center justify-between gap-2 rounded-lg border border-border/70 bg-muted/20 px-3 py-2"
              >
                <div className="min-w-0">
                  <div className="text-[13px] font-medium">
                    {runtime.language} · {runtime.name}
                  </div>
                  <div className="truncate font-mono text-[11px] text-muted-fg" title={runtime.path}>
                    {runtime.path}
                  </div>
                </div>
                <span className="shrink-0 rounded-md border border-border bg-card px-2 py-0.5 font-mono text-[11px] text-muted-fg">
                  {runtime.version || '已安装'}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
