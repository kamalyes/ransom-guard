/**
 * Control HTTP API 客户端：所有请求携带 Bearer Token
 * 64 位整型在 JSON 中为字符串，展示前统一用 toNumber 转换
 */

const TOKEN_KEY = 'rg_token'

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

export const tokenStore = {
  get: () => localStorage.getItem(TOKEN_KEY) || '',
  set: (token: string) => localStorage.setItem(TOKEN_KEY, token),
  clear: () => localStorage.removeItem(TOKEN_KEY),
}

export function notifyUnauthorized() {
  window.dispatchEvent(new Event('rg:unauthorized'))
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers || {})
  const token = tokenStore.get()
  if (token) headers.set('Authorization', `Bearer ${token}`)
  if (init.body !== undefined && !(init.body instanceof FormData)) {
    headers.set('Content-Type', 'application/json')
  }
  let response: Response
  try {
    response = await fetch(path, { ...init, headers })
  } catch {
    throw new ApiError(0, '网络异常，请检查 Control 服务是否可达')
  }
  const text = await response.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }
  if (!response.ok) {
    if (response.status === 401) notifyUnauthorized()
    const record = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>
    const message = String(record.error || record.message || `HTTP ${response.status}`)
    throw new ApiError(response.status, message)
  }
  return data as T
}

const get = <T>(path: string) => request<T>(path)
const post = <T>(path: string, body: unknown) =>
  request<T>(path, { method: 'POST', body: JSON.stringify(body ?? {}) })

export interface Overview {
  totalAgents?: number
  onlineAgents?: number
  totalAlerts?: number
  openAlerts?: number
  activePolicyVersion?: string | number
}

export interface RemoteDevice {
  agentId: string
  deviceCode: string
  hostname: string
  os: string
  online: boolean
  accessEnabled: boolean
  passwordSet: boolean
  expiresAtUnix?: string | number
  oneTime?: boolean
}

export interface RemoteSession {
  sessionId: string
  agentId: string
  status: string
  requestedBy: string
  approvedBy?: string
  reason?: string
  fps?: number
  inputEnabled?: boolean
  createdAtUnix?: string | number
  expiresAtUnix?: string | number
  width?: number
  height?: number
  frameSeq?: string | number
  error?: string
}

export interface RemoteAccessCredential {
  agentId: string
  deviceCode: string
  enabled: boolean
  passwordSet: boolean
  passwordUpdatedAtUnix?: string | number
  expiresAtUnix?: string | number
  oneTime?: boolean
  lastUsedAtUnix?: string | number
  updatedBy?: string
  plainPassword?: string
}

export interface RemoteFileEntry {
  name: string
  path: string
  isDir: boolean
  size: string | number
  modifiedAtUnix?: string | number
}

export interface RemoteFileListResult {
  requestId?: string
  sessionId?: string
  path: string
  entries: RemoteFileEntry[]
  error?: string
}

export interface RemoteFileData {
  requestId?: string
  sessionId?: string
  path: string
  data?: string
  size: string | number
  eof: boolean
  error?: string
  offset: string | number
  nextOffset: string | number
}

export interface RemoteFileUploadAck {
  success: boolean
  error?: string
  offset?: string | number
  nextOffset?: string | number
  eof?: boolean
  totalSize?: string | number
}

export interface RemoteShellOpened {
  requestId: string
  sessionId: string
  success: boolean
  cwd?: string
  shell?: string
  error?: string
}

export interface RemoteShellOutput {
  requestId?: string
  sessionId?: string
  data?: string
  eof?: boolean
  error?: string
  offset?: string | number
}

export interface RemoteMediaResult {
  requestId?: string
  sessionId?: string
  kind: string
  success: boolean
  width?: number
  height?: number
  mime?: string
  error?: string
}

export interface RemoteMediaChunk {
  requestId?: string
  sessionId?: string
  kind: string
  seq: string | number
  data?: string
  width?: number
  height?: number
  mime?: string
  error?: string
}

export interface AlertSummary {
  alertUuid: string
  agentId: string
  severity: string
  category: string
  title: string
  detail?: string
  occurredAtUnix?: string | number
  receivedAtUnix?: string | number
  status: string
}

export interface CommandTask {
  commandId: string
  agentId: string
  kind: string
  params?: Record<string, string>
  status: string
  requestedBy?: string
  approvedBy?: string
  reason?: string
  createdAtUnix?: string | number
  completedAtUnix?: string | number
  result?: string
  error?: string
}

export interface ScriptRuntimeInfo {
  language: string
  name: string
  path: string
  version: string
}

export interface DeviceInfo {
  agentId?: string
  agent_id?: string
  hostname: string
  os: string
  osVersion?: string
  os_version?: string
  arch: string
  username: string
  homeDir?: string
  home_dir?: string
  currentDir?: string
  current_dir?: string
  localIps?: string[]
  local_ips?: string[]
  cpuCount?: number
  cpu_count?: number
  totalMemoryMb?: number
  total_memory_mb?: number
  uptimeSecs?: number
  uptime_secs?: number
  runtimes?: ScriptRuntimeInfo[]
  collectedAtUnix?: string | number
  collected_at_unix?: string | number
}

export interface ScriptDebugPayload {
  kind?: string
  debug?: boolean
  language?: string
  runtime?: string
  runtime_version?: string
  script_path?: string
  args?: string[]
  exit_code?: number | null
  timed_out?: boolean
  duration_ms?: number
  stdout?: string
  stderr?: string
  device?: DeviceInfo
}

export interface AuditRecord {
  seq: string | number
  actor: string
  action: string
  target: string
  detail: string
  atUnix?: string | number
}

export const api = {
  overview: () => get<Overview>('/api/v1/overview'),
  devices: () => get<{ devices?: RemoteDevice[] }>('/api/v1/remote/devices').then(r => r.devices || []),
  sessions: () =>
    get<{ sessions?: RemoteSession[] }>('/api/v1/remote/sessions?limit=100').then(r => r.sessions || []),
  alerts: () => get<{ alerts?: AlertSummary[] }>('/api/v1/alerts?limit=200').then(r => r.alerts || []),
  ackAlert: (alertUuid: string) => post(`/api/v1/alerts/${alertUuid}/ack`, {}),
  commands: () =>
    get<{ commands?: CommandTask[] }>('/api/v1/commands?limit=100').then(r => r.commands || []),
  createCommand: (body: {
    agentId: string
    kind: string
    params: Record<string, string>
    reason: string
  }) => post<CommandTask>('/api/v1/commands', body),
  approveCommand: (commandId: string, approve: boolean) =>
    post<CommandTask>(`/api/v1/commands/${commandId}/approve`, { approve, reason: 'web console' }),
  debugCommand: (body: {
    agentId: string
    language: string
    code: string
    args?: string
    timeoutSecs?: number
    reason?: string
  }) => post<CommandTask>('/api/v1/commands/debug', body),
  deviceInfo: (agentId: string) =>
    post<CommandTask>(`/api/v1/remote/device-info/${encodeURIComponent(agentId)}`, {}),
  audits: () => get<{ records?: AuditRecord[] }>('/api/v1/audit?limit=150').then(r => r.records || []),

  getAccess: (agentId: string) =>
    get<RemoteAccessCredential>(`/api/v1/remote/access/${encodeURIComponent(agentId)}`),
  setAccess: (
    agentId: string,
    body: { enabled: boolean; password: string; rotate: boolean; ttlSecs: number; oneTime: boolean },
  ) => post<RemoteAccessCredential>(`/api/v1/remote/access/${encodeURIComponent(agentId)}`, body),
  quickConnect: (body: {
    deviceCode: string
    password: string
    reason: string
    ttlSecs?: number
    fps?: number
    inputEnabled?: boolean
  }) => post<RemoteSession>('/api/v1/remote/quick-connect', body),
  createSession: (body: {
    agentId: string
    reason: string
    ttlSecs?: number
    autoApprove?: boolean
    fps?: number
    inputEnabled?: boolean
  }) => post<RemoteSession>('/api/v1/remote/sessions', body),
  approveSession: (sessionId: string, approve: boolean) =>
    post<RemoteSession>(`/api/v1/remote/sessions/${sessionId}/approve`, {
      approve,
      reason: 'web console',
    }),
  closeSession: (sessionId: string, reason = 'web console closed') =>
    post<RemoteSession>(`/api/v1/remote/sessions/${sessionId}/close`, { reason }),

  frame: (sessionId: string, afterSeq: number) =>
    get<{ seq?: string | number; width?: number; height?: number; data?: string; error?: string }>(
      `/api/v1/remote/sessions/${sessionId}/frame?after_seq=${afterSeq}`,
    ),
  frameBinary: async (
    sessionId: string,
    afterSeq: number,
    signal?: AbortSignal,
  ): Promise<{ seq: number; width: number; height: number; blob: Blob } | null> => {
    const headers = new Headers()
    const token = tokenStore.get()
    if (token) headers.set('Authorization', `Bearer ${token}`)
    let response: Response
    try {
      response = await fetch(`/api/v1/remote/sessions/${sessionId}/frame.bin?after_seq=${afterSeq}`, {
        headers,
        signal,
        cache: 'no-store',
      })
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') throw error
      throw new ApiError(0, '网络异常，请检查 Control 服务是否可达')
    }
    if (response.status === 204) return null
    if (!response.ok) {
      if (response.status === 401) notifyUnauthorized()
      let message = `HTTP ${response.status}`
      try {
        const data = (await response.json()) as Record<string, unknown>
        message = String(data.error || data.message || message)
      } catch {
        // 忽略非 JSON 错误体
      }
      throw new ApiError(response.status, message)
    }
    const blob = await response.blob()
    return {
      seq: Number(response.headers.get('x-frame-seq') || 0),
      width: Number(response.headers.get('x-frame-width') || 0),
      height: Number(response.headers.get('x-frame-height') || 0),
      blob,
    }
  },
  sendInput: (sessionId: string, event: Record<string, unknown>) =>
    post<{ accepted?: boolean; error?: string }>(`/api/v1/remote/sessions/${sessionId}/input`, { event }),

  listFiles: (sessionId: string, path: string) =>
    get<RemoteFileListResult>(
      `/api/v1/remote/sessions/${sessionId}/files?path=${encodeURIComponent(path)}`,
    ),
  downloadChunk: (sessionId: string, path: string, offset: number) =>
    get<RemoteFileData>(
      `/api/v1/remote/sessions/${sessionId}/files/download?path=${encodeURIComponent(path)}&offset=${offset}`,
    ),
  uploadChunk: (
    sessionId: string,
    body: { path: string; dataBase64: string; overwrite: boolean; offset: number; eof: boolean },
  ) => post<RemoteFileUploadAck>(`/api/v1/remote/sessions/${sessionId}/files/upload`, body),

  openShell: (sessionId: string, cols = 120, rows = 40) =>
    post<RemoteShellOpened>(`/api/v1/remote/sessions/${sessionId}/shell`, { cols, rows }),
  shellInput: (sessionId: string, shellId: string, dataBase64: string) =>
    post<{ accepted?: boolean }>(
      `/api/v1/remote/sessions/${sessionId}/shell/${shellId}/input`,
      { dataBase64 },
    ),
  shellOutput: (sessionId: string, shellId: string, after: number) =>
    get<RemoteShellOutput>(
      `/api/v1/remote/sessions/${sessionId}/shell/${shellId}/output?after=${after}`,
    ),
  closeShell: (sessionId: string, shellId: string) =>
    post<{ accepted?: boolean }>(`/api/v1/remote/sessions/${sessionId}/shell/${shellId}/close`, {}),
  resizeShell: (sessionId: string, shellId: string, cols: number, rows: number) =>
    post<{ accepted?: boolean }>(
      `/api/v1/remote/sessions/${sessionId}/shell/${shellId}/resize`,
      { cols, rows },
    ),

  startMedia: (sessionId: string, kind: MediaKind, fps = 2) =>
    post<RemoteMediaResult>(`/api/v1/remote/sessions/${sessionId}/media`, { kind, fps }),
  stopMedia: (sessionId: string, kind: MediaKind) =>
    post<{ accepted?: boolean }>(`/api/v1/remote/sessions/${sessionId}/media/stop`, { kind }),
  getMedia: (sessionId: string, kind: 'camera' | 'mic', afterSeq: number) =>
    get<RemoteMediaChunk>(
      `/api/v1/remote/sessions/${sessionId}/media?kind=${kind}&after_seq=${afterSeq}`,
    ),
  sendMedia: (
    sessionId: string,
    kind: 'operator_camera' | 'operator_mic',
    data: string,
    width = 0,
    height = 0,
    mime = '',
  ) =>
    post<{ accepted?: boolean }>(`/api/v1/remote/sessions/${sessionId}/media/send`, {
      kind,
      data,
      width,
      height,
      mime,
    }),
}

export type MediaKind = 'camera' | 'mic' | 'operator_camera' | 'operator_mic'

export const b64ToBytes = (value?: string) => {
  const binary = atob(value || '')
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i)
  return out
}

export const bytesToB64 = (bytes: Uint8Array) => {
  let binary = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk))
  }
  return btoa(binary)
}

export const textToB64 = (text: string) => bytesToB64(new TextEncoder().encode(text))
export const b64ToText = (value?: string) => new TextDecoder().decode(b64ToBytes(value))
