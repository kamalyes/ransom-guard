import { formatDateTime, toNumber } from './format'

export const fmtUnix = (value?: string | number | null) => {
  const seconds = toNumber(value)
  if (!seconds) return '—'
  return formatDateTime(new Date(seconds * 1000).toISOString())
}

export const REMOTE_STATUS: Record<string, { label: string; tone: string }> = {
  REMOTE_SESSION_STATUS_PENDING_APPROVAL: { label: '待审批', tone: 'badge-warn' },
  REMOTE_SESSION_STATUS_ACTIVE: { label: '活跃', tone: 'badge-good' },
  REMOTE_SESSION_STATUS_REJECTED: { label: '已拒绝', tone: 'badge-bad' },
  REMOTE_SESSION_STATUS_ENDED: { label: '已结束', tone: 'badge-muted' },
  REMOTE_SESSION_STATUS_EXPIRED: { label: '已过期', tone: 'badge-warn' },
  REMOTE_SESSION_STATUS_FAILED: { label: '失败', tone: 'badge-bad' },
}

export const SEVERITY: Record<string, { label: string; tone: string }> = {
  SEVERITY_CRITICAL: { label: '严重', tone: 'badge-bad' },
  SEVERITY_HIGH: { label: '高危', tone: 'badge-warn' },
  SEVERITY_MEDIUM: { label: '中危', tone: 'badge-info' },
  SEVERITY_INFO: { label: '提示', tone: 'badge-muted' },
}

export const COMMAND_STATUS: Record<string, { label: string; tone: string }> = {
  COMMAND_STATUS_PENDING_APPROVAL: { label: '待审批', tone: 'badge-warn' },
  COMMAND_STATUS_APPROVED: { label: '已批准', tone: 'badge-info' },
  COMMAND_STATUS_SENT: { label: '已下发', tone: 'badge-info' },
  COMMAND_STATUS_SUCCEEDED: { label: '成功', tone: 'badge-good' },
  COMMAND_STATUS_FAILED: { label: '失败', tone: 'badge-bad' },
  COMMAND_STATUS_REJECTED: { label: '已拒绝', tone: 'badge-bad' },
  COMMAND_STATUS_EXPIRED: { label: '已过期', tone: 'badge-muted' },
}

export const COMMAND_KIND: Record<string, string> = {
  COMMAND_KIND_KILL_PROCESS: '结束进程',
  COMMAND_KIND_BLOCK_IP: '封禁 IP',
  COMMAND_KIND_COLLECT_FORENSICS: '采集取证',
}

export function joinRemote(dir: string, name: string) {
  if (!dir) return name
  const sep = dir.includes('\\') && !dir.includes('/') ? '\\' : '/'
  return `${dir.replace(/[\\/]+$/, '')}${sep}${name}`
}

export function parentRemote(dir: string) {
  if (!dir) return ''
  const norm = dir.replace(/[\\/]+$/, '')
  const index = Math.max(norm.lastIndexOf('/'), norm.lastIndexOf('\\'))
  if (index <= 0) return norm.slice(0, 1) === '/' ? '/' : ''
  return norm.slice(0, index)
}

export function accessState(input: {
  accessEnabled?: boolean
  passwordSet?: boolean
  expiresAtUnix?: string | number
}) {
  if (!input.accessEnabled || !input.passwordSet) {
    return { label: '未启用', tone: 'badge-muted' }
  }
  const expires = toNumber(input.expiresAtUnix)
  if (expires && Date.now() / 1000 >= expires) {
    return { label: '已过期', tone: 'badge-warn' }
  }
  return { label: '已启用', tone: 'badge-good' }
}
