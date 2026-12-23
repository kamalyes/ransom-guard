/** 时间、字节、时长等展示格式化 */

const MINUTE = 60
const HOUR = 3600
const DAY = 86400

export function formatTimeAgo(value?: string | null): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'

  const diff = (Date.now() - date.getTime()) / 1000
  if (diff < 0) return date.toLocaleString('zh-CN', { hour12: false })
  if (diff < MINUTE) return '刚刚'
  if (diff < HOUR) return `${Math.floor(diff / MINUTE)} 分钟前`
  if (diff < DAY) return `${Math.floor(diff / HOUR)} 小时前`
  return `${Math.floor(diff / DAY)} 天前`
}

export function formatDateTime(value?: string | null): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime()) || date.getFullYear() < 2000) return '—'
  return date.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
}

export function formatDuration(startAt?: string | null, endAt?: string | null, configured?: number): string {
  const started = startAt ? new Date(startAt) : null
  if (!started || Number.isNaN(started.getTime()) || started.getFullYear() < 2000) {
    return configured && configured > 0 ? `${configured}s（计划）` : '—'
  }

  const finished = endAt ? new Date(endAt) : null
  const end = finished && !Number.isNaN(finished.getTime()) && finished.getFullYear() >= 2000 ? finished : new Date()
  const seconds = Math.max(0, Math.round((end.getTime() - started.getTime()) / 1000))
  const suffix = finished && finished.getFullYear() >= 2000 ? '' : '（运行中）'
  return `${seconds}s${suffix}`
}

export function formatBytes(bytes?: number | null): string {
  if (!bytes || bytes <= 0) return '—'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let size = bytes
  let unit = 0
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024
    unit += 1
  }
  return `${size.toFixed(size >= 10 ? 0 : 1)} ${units[unit]}`
}

export function formatNumber(value?: number | null, digits = 0): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '—'
  return value.toLocaleString('zh-CN', {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  })
}

/**
 * protobuf 的 int64 / uint64 在 JSON 里按标准编码成字符串
 *
 * 展示或参与计算前统一转成 number；proto 里是 double 的字段本来就是 number，直接透传。
 *
 * [EN] protobuf encodes int64 / uint64 as strings in JSON, so convert before display or arithmetic.
 * [EN] Fields declared as double already arrive as numbers and pass through untouched.
 */
export function toNumber(value?: number | string | null): number {
  if (value === null || value === undefined) return 0
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : 0
}

export function truncate(value: string | null | undefined, max: number): string {
  const text = value || ''
  return text.length > max ? `${text.slice(0, max - 1)}…` : text
}

/**
 * 长 ID 的紧凑写法：只留末 6 位并加 # 前缀
 *
 * 任务号与计划号是雪花 ID，整串铺在表格里既占地方又难扫；
 * 完整值通过 title 提示保留，需要复制时仍拿得到
 */
export function shortId(value: string | null | undefined, tail = 6): string {
  const text = (value || '').trim()
  if (!text) return '—'
  return `#${text.length > tail ? text.slice(-tail) : text}`
}

export function loadBadgeClass(load?: number | null): string {
  const value = load ?? 0
  if (value >= 0.85) return 'meter-fill is-bad'
  if (value >= 0.6) return 'meter-fill is-warn'
  return 'meter-fill'
}

/** 复制文本到剪贴板，优先异步剪贴板 API，失败回退 execCommand */
export async function copyText(value: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value)
      return true
    }
  } catch {
    /* 回退到 execCommand */
  }
  try {
    const area = document.createElement('textarea')
    area.value = value
    area.style.position = 'fixed'
    area.style.opacity = '0'
    document.body.appendChild(area)
    area.select()
    const ok = document.execCommand('copy')
    area.remove()
    return ok
  } catch {
    return false
  }
}
