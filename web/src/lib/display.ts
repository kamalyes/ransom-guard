import type { BadgeTone } from './labels'
import { formatDateTime, toNumber } from './format'

export const fmtUnix = (value?: string | number | null) => {
  const seconds = toNumber(value)
  if (!seconds) return '—'
  return formatDateTime(new Date(seconds * 1000).toISOString())
}

export const REMOTE_STATUS: Record<string, { label: string; tone: BadgeTone }> = {
  REMOTE_SESSION_STATUS_PENDING_APPROVAL: { label: '待审批', tone: 'warn' },
  REMOTE_SESSION_STATUS_ACTIVE: { label: '活跃', tone: 'good' },
  REMOTE_SESSION_STATUS_REJECTED: { label: '已拒绝', tone: 'bad' },
  REMOTE_SESSION_STATUS_ENDED: { label: '已结束', tone: 'muted' },
  REMOTE_SESSION_STATUS_EXPIRED: { label: '已过期', tone: 'warn' },
  REMOTE_SESSION_STATUS_FAILED: { label: '失败', tone: 'bad' },
}

export const SEVERITY: Record<string, { label: string; tone: BadgeTone }> = {
  SEVERITY_CRITICAL: { label: '严重', tone: 'bad' },
  SEVERITY_HIGH: { label: '高危', tone: 'warn' },
  SEVERITY_MEDIUM: { label: '中危', tone: 'info' },
  SEVERITY_INFO: { label: '提示', tone: 'muted' },
}

export const COMMAND_STATUS: Record<string, { label: string; tone: BadgeTone }> = {
  COMMAND_STATUS_PENDING_APPROVAL: { label: '待审批', tone: 'warn' },
  COMMAND_STATUS_APPROVED: { label: '已批准', tone: 'info' },
  COMMAND_STATUS_SENT: { label: '已下发', tone: 'info' },
  COMMAND_STATUS_SUCCEEDED: { label: '成功', tone: 'good' },
  COMMAND_STATUS_FAILED: { label: '失败', tone: 'bad' },
  COMMAND_STATUS_REJECTED: { label: '已拒绝', tone: 'bad' },
  COMMAND_STATUS_EXPIRED: { label: '已过期', tone: 'muted' },
}

export const COMMAND_KIND: Record<string, string> = {
  COMMAND_KIND_KILL_PROCESS: '结束进程',
  COMMAND_KIND_BLOCK_IP: '封禁 IP',
  COMMAND_KIND_COLLECT_FORENSICS: '采集取证',
  COMMAND_KIND_RUN_SCRIPT: '自定义脚本',
  COMMAND_KIND_COLLECT_DEVICE_INFO: '采集设备信息',
}

export function joinRemote(dir: string, name: string) {
  if (!dir) return name
  const sep = dir.includes('\\') && !dir.includes('/') ? '\\' : '/'
  return `${dir.replace(/[\\/]+$/, '')}${sep}${name}`
}

export function parentRemote(dir: string) {
  if (!dir) return ''
  const norm = dir.replace(/[\\/]+$/, '')
  if (!norm) return dir.startsWith('/') ? '/' : ''
  const index = Math.max(norm.lastIndexOf('/'), norm.lastIndexOf('\\'))
  if (index < 0) return ''
  if (index === 0) return norm[0] === '/' ? '/' : ''
  const parent = norm.slice(0, index)
  if (/^[A-Za-z]:$/.test(parent)) return `${parent}\\`
  return parent
}

export function accessState(input: {
  accessEnabled?: boolean
  passwordSet?: boolean
  expiresAtUnix?: string | number
}): { label: string; tone: BadgeTone } {
  if (!input.accessEnabled || !input.passwordSet) {
    return { label: '未启用', tone: 'muted' }
  }
  const expires = toNumber(input.expiresAtUnix)
  if (expires && Date.now() / 1000 >= expires) {
    return { label: '已过期', tone: 'warn' }
  }
  return { label: '已启用', tone: 'good' }
}
