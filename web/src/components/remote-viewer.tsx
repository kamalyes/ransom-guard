import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import {
  IconAlertTriangle,
  IconCamera,
  IconDeviceDesktop,
  IconDownload,
  IconFile,
  IconFolder,
  IconFolderUp,
  IconMicrophone,
  IconPlayerPlay,
  IconPlayerStop,
  IconRefresh,
  IconTerminal2,
  IconUpload,
  IconX,
} from '@tabler/icons-react'
import { toast } from 'sonner'
import {
  api,
  b64ToBytes,
  b64ToText,
  bytesToB64,
  textToB64,
  type RemoteFileEntry,
  type RemoteSession,
} from '@/lib/api'
import { fmtUnix, joinRemote, parentRemote } from '@/lib/display'
import { formatBytes, toNumber } from '@/lib/format'

type ViewerTab = 'desktop' | 'files' | 'terminal' | 'camera' | 'mic'

interface ViewerContextValue {
  open: (session: RemoteSession) => void
}

const ViewerContext = createContext<ViewerContextValue | null>(null)

export function useViewer() {
  const value = useContext(ViewerContext)
  if (!value) throw new Error('useViewer must be used within ViewerProvider')
  return value
}

export function ViewerProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<RemoteSession | null>(null)
  const open = useCallback((next: RemoteSession) => setSession(next), [])
  const value = useMemo(() => ({ open }), [open])
  return (
    <ViewerContext.Provider value={value}>
      {children}
      {session ? <RemoteViewer key={session.sessionId} session={session} onClose={() => setSession(null)} /> : null}
    </ViewerContext.Provider>
  )
}

function sleep(ms: number) {
  return new Promise(resolve => setTimeout(resolve, ms))
}

const TABS: Array<{ key: ViewerTab; label: string; icon: typeof IconDeviceDesktop }> = [
  { key: 'desktop', label: '远程桌面', icon: IconDeviceDesktop },
  { key: 'files', label: '文件管理', icon: IconFolder },
  { key: 'terminal', label: '终端', icon: IconTerminal2 },
  { key: 'camera', label: '摄像头', icon: IconCamera },
  { key: 'mic', label: '麦克风', icon: IconMicrophone },
]

function RemoteViewer({ session, onClose }: { session: RemoteSession; onClose: () => void }) {
  const [tab, setTab] = useState<ViewerTab>('desktop')
  const [closing, setClosing] = useState(false)
  const shellRef = useRef<{ shellId: string | null; stop: () => Promise<void> }>({
    shellId: null,
    stop: async () => {},
  })
  const mediaRef = useRef<{ camera: boolean; mic: boolean; stop: (kind: 'camera' | 'mic') => Promise<void> }>({
    camera: false,
    mic: false,
    stop: async () => {},
  })

  const closeViewer = async () => {
    setClosing(true)
    try {
      await shellRef.current.stop()
      if (mediaRef.current.camera) await mediaRef.current.stop('camera')
      if (mediaRef.current.mic) await mediaRef.current.stop('mic')
      await api.closeSession(session.sessionId)
      toast.success('远程会话已结束')
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '关闭会话失败')
    } finally {
      setClosing(false)
      onClose()
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm">
      <div className="flex h-[92vh] w-[min(1240px,97vw)] flex-col overflow-hidden rounded-2xl border border-border bg-card shadow-2xl">
        <div className="flex shrink-0 items-center gap-3 border-b border-border px-5 py-3.5">
          <div className="grid h-9 w-9 place-items-center rounded-xl bg-primary/12 text-primary">
            <IconDeviceDesktop size={18} />
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold">远程控制 · {session.agentId}</div>
            <div className="truncate font-mono text-[11px] text-muted-fg">
              {session.sessionId} · {session.reason || '远程协助'}
            </div>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <span className="badge badge-good">
              <span className="status-dot is-online" /> 会话活跃
            </span>
            <button type="button" className="btn btn-sm btn-danger" disabled={closing} onClick={closeViewer}>
              <IconX size={15} stroke={1.8} />
              {closing ? '关闭中…' : '结束会话'}
            </button>
          </div>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
          <div className="rg-tabs">
            {TABS.map(item => (
              <button
                key={item.key}
                type="button"
                className={tab === item.key ? 'is-active' : ''}
                onClick={() => setTab(item.key)}
              >
                <span className="inline-flex items-center gap-1.5">
                  <item.icon size={15} stroke={1.7} />
                  {item.label}
                </span>
              </button>
            ))}
          </div>

          {tab === 'desktop' ? <DesktopTab session={session} /> : null}
          {tab === 'files' ? <FilesTab session={session} /> : null}
          {tab === 'terminal' ? <TerminalTab session={session} shellRef={shellRef} /> : null}
          {tab === 'camera' ? <MediaTab session={session} kind="camera" mediaRef={mediaRef} /> : null}
          {tab === 'mic' ? <MediaTab session={session} kind="mic" mediaRef={mediaRef} /> : null}
        </div>
      </div>
    </div>
  )
}

/* ---------------- Desktop ---------------- */

function DesktopTab({ session }: { session: RemoteSession }) {
  const imgRef = useRef<HTMLImageElement>(null)
  const wrapRef = useRef<HTMLDivElement>(null)
  const seqRef = useRef(0)
  const dimsRef = useRef({ width: session.width || 0, height: session.height || 0 })
  const lastMoveRef = useRef(0)
  const [info, setInfo] = useState({ seq: 0, width: session.width || 0, height: session.height || 0, hint: '等待画面…' })

  const sendInput = useCallback(
    (event: Record<string, unknown>) => {
      void api.sendInput(session.sessionId, event).catch(() => {})
    },
    [session.sessionId],
  )

  useEffect(() => {
    let alive = true
    let inFlight = false
    const poll = async () => {
      if (!alive || inFlight) return
      inFlight = true
      try {
        const frame = await api.frame(session.sessionId, seqRef.current)
        if (!alive) return
        const seq = toNumber(frame.seq)
        if (frame.data && imgRef.current) {
          seqRef.current = seq
          dimsRef.current = { width: frame.width || dimsRef.current.width, height: frame.height || dimsRef.current.height }
          imgRef.current.src = `data:image/png;base64,${frame.data}`
          setInfo({
            seq,
            width: dimsRef.current.width,
            height: dimsRef.current.height,
            hint: `画面 ${dimsRef.current.width}×${dimsRef.current.height}`,
          })
        } else if (frame.error) {
          setInfo(prev => ({ ...prev, hint: frame.error || '' }))
        }
      } catch (error) {
        if (alive) {
          setInfo(prev => ({ ...prev, hint: error instanceof Error ? error.message : '画面获取失败' }))
        }
      } finally {
        inFlight = false
      }
    }
    void poll()
    const timer = setInterval(poll, 110)
    return () => {
      alive = false
      clearInterval(timer)
    }
  }, [session.sessionId])

  const toRemote = (event: { clientX: number; clientY: number }) => {
    const img = imgRef.current
    if (!img) return { x: 0, y: 0 }
    const rect = img.getBoundingClientRect()
    const width = dimsRef.current.width || rect.width
    const height = dimsRef.current.height || rect.height
    const x = Math.round(((event.clientX - rect.left) / Math.max(1, rect.width)) * width)
    const y = Math.round(((event.clientY - rect.top) / Math.max(1, rect.height)) * height)
    return {
      x: Math.max(0, Math.min(width - 1, x)),
      y: Math.max(0, Math.min(height - 1, y)),
    }
  }

  const modifiersOf = (event: React.KeyboardEvent | React.MouseEvent) =>
    (event.shiftKey ? 1 : 0) | (event.ctrlKey ? 2 : 0) | (event.altKey ? 4 : 0) | (event.metaKey ? 8 : 0)

  const SPECIAL = new Set([
    'Escape', 'Enter', 'Tab', 'Backspace', 'Delete', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',
    'Home', 'End', 'PageUp', 'PageDown', 'Insert', 'F1', 'F2', 'F3', 'F4', 'F5', 'F6', 'F7', 'F8', 'F9', 'F10', 'F11', 'F12',
  ])
  const MODIFIERS = new Set(['Shift', 'Control', 'Alt', 'Meta'])

  const onKeyDown = (event: React.KeyboardEvent) => {
    if (!session.inputEnabled || MODIFIERS.has(event.key)) return
    const modifiers = modifiersOf(event)
    if (SPECIAL.has(event.key)) {
      event.preventDefault()
      sendInput({ kind: 'REMOTE_INPUT_KIND_KEY_DOWN', key: event.key, modifiers })
      return
    }
    if (event.key.length === 1) {
      event.preventDefault()
      if (event.ctrlKey || event.metaKey || event.altKey) {
        sendInput({ kind: 'REMOTE_INPUT_KIND_KEY_DOWN', key: event.key, modifiers })
        sendInput({ kind: 'REMOTE_INPUT_KIND_KEY_UP', key: event.key, modifiers })
      } else {
        sendInput({ kind: 'REMOTE_INPUT_KIND_TEXT', text: event.key })
      }
    }
  }

  const onKeyUp = (event: React.KeyboardEvent) => {
    if (!session.inputEnabled || MODIFIERS.has(event.key)) return
    if (SPECIAL.has(event.key)) {
      event.preventDefault()
      sendInput({ kind: 'REMOTE_INPUT_KIND_KEY_UP', key: event.key, modifiers: modifiersOf(event) })
    }
  }

  return (
    <div>
      <div
        ref={wrapRef}
        tabIndex={0}
        className="rg-screen"
        onKeyDown={onKeyDown}
        onKeyUp={onKeyUp}
        onMouseDown={event => {
          if (!session.inputEnabled) return
          wrapRef.current?.focus()
          const point = toRemote(event)
          sendInput({ kind: 'REMOTE_INPUT_KIND_MOUSE_DOWN', ...point, button: event.button === 2 ? 2 : event.button === 1 ? 1 : 0 })
        }}
        onMouseUp={event => {
          if (!session.inputEnabled) return
          const point = toRemote(event)
          sendInput({ kind: 'REMOTE_INPUT_KIND_MOUSE_UP', ...point, button: event.button === 2 ? 2 : event.button === 1 ? 1 : 0 })
        }}
        onMouseMove={event => {
          if (!session.inputEnabled) return
          const now = Date.now()
          if (now - lastMoveRef.current < 40) return
          lastMoveRef.current = now
          sendInput({ kind: 'REMOTE_INPUT_KIND_MOUSE_MOVE', ...toRemote(event) })
        }}
        onWheel={event => {
          if (!session.inputEnabled) return
          const point = toRemote(event)
          sendInput({
            kind: 'REMOTE_INPUT_KIND_MOUSE_WHEEL',
            ...point,
            deltaX: Math.round(event.deltaX / 100),
            deltaY: Math.round(event.deltaY / 100),
          })
        }}
        onContextMenu={event => event.preventDefault()}
      >
        <img ref={imgRef} alt="远程桌面" draggable={false} />
        <div className="rg-screen-hint">{info.hint}</div>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-muted-fg">
        <span>点击画面获取键盘焦点</span>
        <span>·</span>
        <span>{session.inputEnabled ? '键鼠可用' : '只读模式'}</span>
        <span className="ml-auto font-mono">帧 {info.seq}</span>
      </div>
    </div>
  )
}

/* ---------------- Files ---------------- */

function FilesTab({ session }: { session: RemoteSession }) {
  const [path, setPath] = useState('')
  const [inputPath, setInputPath] = useState('')
  const [entries, setEntries] = useState<RemoteFileEntry[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [progress, setProgress] = useState<{ label: string; percent: number; tone: 'info' | 'ok' | 'bad' } | null>(null)
  const [busy, setBusy] = useState(false)
  const uploadRef = useRef<HTMLInputElement>(null)

  const load = useCallback(
    async (target: string) => {
      setLoading(true)
      setError('')
      try {
        const result = await api.listFiles(session.sessionId, target)
        if (result.error) throw new Error(result.error)
        setPath(result.path || target)
        setInputPath(result.path || target)
        setEntries(result.entries || [])
      } catch (err) {
        setError(err instanceof Error ? err.message : '读取目录失败')
        setEntries([])
      } finally {
        setLoading(false)
      }
    },
    [session.sessionId],
  )

  useEffect(() => {
    void load('')
  }, [load])

  const download = async (remotePath: string) => {
    const name = remotePath.split(/[\\/]/).pop() || 'download.bin'
    setBusy(true)
    let offset = 0
    let total = 0
    let retries = 0
    const parts: Uint8Array[] = []
    try {
      toast.info(`开始下载 ${name}`)
      for (;;) {
        try {
          const chunk = await api.downloadChunk(session.sessionId, remotePath, offset)
          if (chunk.error) throw new Error(chunk.error)
          total = toNumber(chunk.size)
          const bytes = b64ToBytes(chunk.data)
          if (bytes.length) {
            parts.push(bytes)
            offset = toNumber(chunk.nextOffset) || offset + bytes.length
          }
          setProgress({
            label: `下载中 ${formatBytes(offset)} / ${formatBytes(total)} · 续传偏移 ${offset}`,
            percent: total ? Math.min(100, (offset / total) * 100) : 0,
            tone: 'info',
          })
          if (chunk.eof || offset >= total) break
          retries = 0
        } catch (err) {
          retries += 1
          if (retries > 3) throw err
          toast.warning(`下载中断，从偏移 ${offset} 续传`)
          await sleep(600)
        }
      }
      const blob = new Blob(parts as BlobPart[], { type: 'application/octet-stream' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = name
      document.body.appendChild(link)
      link.click()
      link.remove()
      setTimeout(() => URL.revokeObjectURL(url), 5000)
      setProgress({ label: `下载完成 ${name} · ${formatBytes(offset)}`, percent: 100, tone: 'ok' })
      toast.success(`已下载 ${name}`)
    } catch (err) {
      const message = err instanceof Error ? err.message : '下载失败'
      setProgress({ label: `下载失败：${message} · 已确认偏移 ${offset}`, percent: 0, tone: 'bad' })
      toast.error(message)
    } finally {
      setBusy(false)
    }
  }

  const upload = async (file: File) => {
    const remotePath = joinRemote(path, file.name)
    const chunkSize = 512 * 1024
    let offset = 0
    let retries = 0
    setBusy(true)
    try {
      toast.info(`开始上传 ${file.name}`)
      for (;;) {
        try {
          const end = Math.min(file.size, offset + chunkSize)
          const buffer = new Uint8Array(await file.slice(offset, end).arrayBuffer())
          const eof = end >= file.size
          const ack = await api.uploadChunk(session.sessionId, {
            path: remotePath,
            dataBase64: bytesToB64(buffer),
            overwrite: offset === 0,
            offset,
            eof,
          })
          if (!ack.success) throw new Error(ack.error || '上传失败')
          offset = toNumber(ack.nextOffset) || end
          retries = 0
          setProgress({
            label: `上传中 ${formatBytes(offset)} / ${formatBytes(file.size)} · 续传偏移 ${offset}`,
            percent: file.size ? Math.min(100, (offset / file.size) * 100) : 100,
            tone: 'info',
          })
          if (eof || offset >= file.size) break
        } catch (err) {
          retries += 1
          if (retries > 3) throw err
          toast.warning(`上传中断，从偏移 ${offset} 续传`)
          await sleep(600)
        }
      }
      setProgress({ label: `上传完成 ${remotePath} · ${formatBytes(file.size)}`, percent: 100, tone: 'ok' })
      toast.success(`已上传 ${file.name}`)
      await load(path)
    } catch (err) {
      const message = err instanceof Error ? err.message : '上传失败'
      setProgress({ label: `上传失败：${message} · 已确认偏移 ${offset}`, percent: 0, tone: 'bad' })
      toast.error(message)
    } finally {
      setBusy(false)
      if (uploadRef.current) uploadRef.current.value = ''
    }
  }

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <input
          className="input h-9 min-w-[220px] flex-1 font-mono text-xs"
          value={inputPath}
          onChange={event => setInputPath(event.target.value)}
          onKeyDown={event => {
            if (event.key === 'Enter') void load(inputPath.trim())
          }}
          placeholder="远端目录路径，留空表示用户主目录"
        />
        <button type="button" className="btn btn-sm" onClick={() => void load(inputPath.trim())}>
          <IconRefresh size={14} stroke={1.7} /> 打开目录
        </button>
        <button type="button" className="btn btn-sm" onClick={() => void load(parentRemote(path))}>
          <IconFolderUp size={14} stroke={1.7} /> 上级
        </button>
        <button
          type="button"
          className="btn btn-sm btn-primary"
          disabled={busy}
          onClick={() => uploadRef.current?.click()}
        >
          <IconUpload size={14} stroke={1.7} /> 上传文件
        </button>
        <input
          ref={uploadRef}
          type="file"
          className="hidden"
          onChange={event => {
            const file = event.target.files?.[0]
            if (file) void upload(file)
          }}
        />
      </div>

      {progress ? (
        <div className="mb-3 rounded-xl border border-border bg-muted/30 p-3">
          <div className="rg-progress">
            <i style={{ width: `${progress.percent}%` }} />
          </div>
          <div className={`mt-2 text-xs ${progress.tone === 'bad' ? 'text-danger' : progress.tone === 'ok' ? 'text-success' : 'text-muted-fg'}`}>
            {progress.label}
          </div>
        </div>
      ) : null}

      <div className="overflow-hidden rounded-xl border border-border">
        <div className="flex items-center gap-2 border-b border-border bg-muted/25 px-3 py-2 text-xs text-muted-fg">
          <span className="truncate font-mono">{path || '~'}</span>
          <span className="ml-auto">{loading ? '读取中…' : `${entries.length} 项`}</span>
        </div>
        {error ? (
          <div className="flex items-center gap-2 p-6 text-sm text-danger">
            <IconAlertTriangle size={16} /> {error}
          </div>
        ) : entries.length === 0 ? (
          <div className="p-8 text-center text-sm text-muted-fg">{loading ? '正在读取目录…' : '空目录'}</div>
        ) : (
          <div className="max-h-[340px] overflow-auto">
            {entries.map(entry => (
              <div key={entry.path} className="rg-file-row">
                <button
                  type="button"
                  className={`flex min-w-0 items-center gap-2 text-left ${entry.isDir ? 'text-primary' : ''}`}
                  onClick={() => {
                    if (entry.isDir) void load(entry.path)
                    else void download(entry.path)
                  }}
                >
                  {entry.isDir ? <IconFolder size={16} className="shrink-0" /> : <IconFile size={16} className="shrink-0 text-muted-fg" />}
                  <span className="truncate">{entry.name}</span>
                </button>
                <span className="text-xs text-muted-fg">{entry.isDir ? '目录' : formatBytes(toNumber(entry.size))}</span>
                <span className="text-xs text-subtle">{fmtUnix(entry.modifiedAtUnix)}</span>
                <div>
                  {entry.isDir ? null : (
                    <button
                      type="button"
                      className="btn btn-xs"
                      disabled={busy}
                      onClick={() => void download(entry.path)}
                    >
                      <IconDownload size={13} /> 下载
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
      <p className="mt-3 text-xs text-subtle">
        支持断点续传：大文件按 1 MiB 分块下载、512 KiB 分块上传，中断后从已确认偏移继续
      </p>
    </div>
  )
}

/* ---------------- Terminal ---------------- */

interface ShellHandle {
  shellId: string | null
  stop: () => Promise<void>
}

function TerminalTab({ session, shellRef }: { session: RemoteSession; shellRef: React.MutableRefObject<ShellHandle> }) {
  const [shellId, setShellId] = useState<string | null>(null)
  const [output, setOutput] = useState('')
  const [input, setInput] = useState('')
  const [opening, setOpening] = useState(false)
  const [state, setState] = useState<'idle' | 'open' | 'exited'>('idle')
  const offsetRef = useRef(0)
  const outRef = useRef<HTMLPreElement>(null)
  const shellIdRef = useRef<string | null>(null)
  shellIdRef.current = shellId

  const append = useCallback((text: string) => {
    setOutput(prev => (prev + text).slice(-120000))
  }, [])

  const closeShell = useCallback(async () => {
    const id = shellIdRef.current
    if (!id) return
    try {
      await api.closeShell(session.sessionId, id)
    } catch {
      /* 关闭失败不阻塞会话结束 */
    }
    shellIdRef.current = null
    setShellId(null)
    setState('idle')
  }, [session.sessionId])

  useEffect(() => {
    shellRef.current = { shellId, stop: closeShell }
  }, [shellId, closeShell, shellRef])

  useEffect(() => {
    if (!shellId) return
    let alive = true
    let inFlight = false
    const poll = async () => {
      if (!alive || inFlight) return
      inFlight = true
      try {
        const result = await api.shellOutput(session.sessionId, shellId, offsetRef.current)
        if (!alive) return
        if (result.data) {
          const bytes = b64ToBytes(result.data)
          offsetRef.current = toNumber(result.offset) + bytes.length
          append(new TextDecoder().decode(bytes))
        }
        if (result.error) append(`\n[错误] ${result.error}\n`)
        if (result.eof) {
          append('\n[终端已退出]\n')
          setState('exited')
          setShellId(null)
        }
      } catch {
        /* 瞬时错误忽略，下一轮重试 */
      } finally {
        inFlight = false
      }
    }
    void poll()
    const timer = setInterval(poll, 220)
    return () => {
      alive = false
      clearInterval(timer)
    }
  }, [shellId, session.sessionId, append])

  useEffect(() => {
    const el = outRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [output])

  const openShell = async () => {
    setOpening(true)
    try {
      const opened = await api.openShell(session.sessionId, 120, 40)
      if (!opened.success) {
        toast.error(opened.error || '终端启动失败')
        return
      }
      offsetRef.current = 0
      setOutput('')
      setShellId(opened.requestId)
      setState('open')
      append(`# ${opened.shell || 'shell'} · ${opened.cwd || ''}\n`)
      toast.success('远程终端已打开')
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '终端启动失败')
    } finally {
      setOpening(false)
    }
  }

  const send = async (text: string) => {
    if (!shellId || !text) return
    try {
      await api.shellInput(session.sessionId, shellId, textToB64(text))
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '终端输入失败')
    }
  }

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <button type="button" className="btn btn-sm btn-primary" disabled={opening || !!shellId} onClick={openShell}>
          <IconPlayerPlay size={14} /> {opening ? '启动中…' : '打开终端'}
        </button>
        <button type="button" className="btn btn-sm" disabled={!shellId} onClick={() => void closeShell()}>
          <IconPlayerStop size={14} /> 关闭终端
        </button>
        <span className="badge badge-muted">
          <span className={`status-dot ${state === 'open' ? 'is-online' : 'is-offline'}`} />
          {state === 'open' ? '已连接' : state === 'exited' ? '已退出' : '未连接'}
        </span>
        <span className="ml-auto text-xs text-subtle">Agent 本机 shell · 全程审计留痕</span>
      </div>

      <pre ref={outRef} className="rg-term">
        {output || '点击“打开终端”启动 Agent 本机 shell\n'}
      </pre>

      <div className="mt-3 flex items-center gap-2">
        <input
          className="input h-9 flex-1 font-mono text-xs"
          disabled={!shellId}
          value={input}
          onChange={event => setInput(event.target.value)}
          onKeyDown={event => {
            if (event.key === 'Enter') {
              event.preventDefault()
              void send(`${input}\n`)
              setInput('')
            }
          }}
          placeholder={shellId ? '输入命令后回车，例如 ls -la' : '请先打开终端'}
        />
        <button
          type="button"
          className="btn btn-sm"
          disabled={!shellId}
          onClick={() => {
            void send(`${input}\n`)
            setInput('')
          }}
        >
          发送
        </button>
        <button type="button" className="btn btn-sm" disabled={!shellId} onClick={() => void send('\u0003')}>
          Ctrl+C
        </button>
      </div>
    </div>
  )
}

/* ---------------- Camera & Microphone ---------------- */

interface MediaHandle {
  camera: boolean
  mic: boolean
  stop: (kind: 'camera' | 'mic') => Promise<void>
}

function MediaTab({
  session,
  kind,
  mediaRef,
}: {
  session: RemoteSession
  kind: 'camera' | 'mic'
  mediaRef: React.MutableRefObject<MediaHandle>
}) {
  const [running, setRunning] = useState(false)
  const [starting, setStarting] = useState(false)
  const [hint, setHint] = useState(kind === 'camera' ? '等待画面…' : '等待音频数据…')
  const [stats, setStats] = useState({ seq: 0, bytes: 0, width: 0, height: 0, rms: 0 })
  const seqRef = useRef(0)
  const bytesRef = useRef(0)
  const audioCtxRef = useRef<AudioContext | null>(null)
  const nextPlayRef = useRef(0)
  const imgRef = useRef<HTMLImageElement>(null)
  const runningRef = useRef(false)
  runningRef.current = running

  const stop = useCallback(async () => {
    try {
      await api.stopMedia(session.sessionId, kind)
    } catch {
      /* 停止失败不阻塞 */
    }
    setRunning(false)
    runningRef.current = false
    if (kind === 'mic') {
      try {
        await audioCtxRef.current?.close()
      } catch {
        /* ignore */
      }
      audioCtxRef.current = null
    }
  }, [kind, session.sessionId])

  useEffect(() => {
    if (kind === 'camera') mediaRef.current.camera = running
    else mediaRef.current.mic = running
    mediaRef.current.stop = async (target: 'camera' | 'mic') => {
      if (target === kind) await stop()
    }
  }, [kind, running, stop, mediaRef])

  useEffect(() => {
    if (!running) return
    let alive = true
    let inFlight = false
    const poll = async () => {
      if (!alive || inFlight) return
      inFlight = true
      try {
        const chunk = await api.getMedia(session.sessionId, kind, seqRef.current)
        if (!alive) return
        if (chunk.error) {
          setHint(chunk.error)
          return
        }
        const seq = toNumber(chunk.seq)
        if (seq > seqRef.current && chunk.data) {
          seqRef.current = seq
          if (kind === 'camera') {
            if (imgRef.current) imgRef.current.src = `data:${chunk.mime || 'image/png'};base64,${chunk.data}`
            setHint(`帧 ${seq} · ${chunk.width || 0}×${chunk.height || 0}`)
            setStats(prev => ({ ...prev, seq, width: chunk.width || 0, height: chunk.height || 0 }))
          } else {
            const bytes = b64ToBytes(chunk.data)
            bytesRef.current += bytes.length
            playPcm(audioCtxRef, nextPlayRef, bytes)
            let sum = 0
            const samples = Math.floor(bytes.length / 2)
            for (let i = 0; i < samples; i += 1) {
              const sample = (((bytes[i * 2] | (bytes[i * 2 + 1] << 8)) << 16) >> 16) / 32768
              sum += sample * sample
            }
            const rms = Math.sqrt(sum / Math.max(1, samples))
            setHint('实时播放中 · 16kHz 单声道 PCM')
            setStats(prev => ({ ...prev, seq, bytes: bytesRef.current, rms }))
          }
        }
      } catch (error) {
        if (alive) setHint(error instanceof Error ? error.message : '媒体读取失败')
      } finally {
        inFlight = false
      }
    }
    void poll()
    const timer = setInterval(poll, kind === 'camera' ? 180 : 220)
    return () => {
      alive = false
      clearInterval(timer)
    }
  }, [kind, running, session.sessionId])

  useEffect(() => {
    return () => {
      if (runningRef.current) void api.stopMedia(session.sessionId, kind).catch(() => {})
      if (kind === 'mic') void audioCtxRef.current?.close().catch(() => {})
    }
  }, [kind, session.sessionId])

  const start = async () => {
    setStarting(true)
    try {
      const result = await api.startMedia(session.sessionId, kind, kind === 'camera' ? 2 : 0)
      if (!result.success) {
        toast.error(result.error || '媒体启动失败')
        setHint(result.error || '启动失败')
        return
      }
      seqRef.current = 0
      bytesRef.current = 0
      setStats({ seq: 0, bytes: 0, width: result.width || 0, height: result.height || 0, rms: 0 })
      setRunning(true)
      setHint(kind === 'camera' ? '采集中…' : '采集中…')
      toast.success(kind === 'camera' ? '摄像头已启动' : '麦克风已启动')
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '媒体启动失败')
    } finally {
      setStarting(false)
    }
  }

  const stopAndReset = async () => {
    await stop()
    setHint('已停止')
  }

  const wave = ['▁▃▅▇', '▃▅▇▅', '▅▇▅▃', '▇▅▃▁'][stats.seq % 4]

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <button type="button" className="btn btn-sm btn-primary" disabled={starting || running} onClick={start}>
          <IconPlayerPlay size={14} /> {starting ? '启动中…' : running ? '采集中' : kind === 'camera' ? '开始摄像头' : '开始麦克风'}
        </button>
        <button type="button" className="btn btn-sm btn-danger" disabled={!running} onClick={stopAndReset}>
          <IconPlayerStop size={14} /> 停止
        </button>
        <span className="badge badge-muted">
          <span className={`status-dot ${running ? 'is-online' : 'is-offline'}`} />
          {running ? '采集中' : '未开始'}
        </span>
        <span className="ml-auto text-xs text-subtle">
          {kind === 'camera'
            ? 'Agent 摄像头经 ffmpeg 采集 PNG 帧回传，演示模式生成合成画面'
            : 'Agent 麦克风经 ffmpeg 采集 16kHz PCM 并由浏览器实时播放'}
        </span>
      </div>

      {kind === 'camera' ? (
        <div className="rg-media-stage">
          <img ref={imgRef} alt="摄像头画面" />
          <div className="rg-screen-hint">{hint}</div>
        </div>
      ) : (
        <>
          <div className="rg-media-stage flex-col gap-4">
            <div className="text-5xl tracking-[6px] text-primary">{wave}</div>
            <div className="text-xs text-muted-fg">{hint}</div>
          </div>
          <div className="rg-meter mt-3">
            <i style={{ width: `${Math.min(100, stats.rms * 180)}%` }} />
          </div>
          <div className="mt-2 flex items-center justify-between text-xs text-muted-fg">
            <span>已接收 {formatBytes(stats.bytes)} · 块 {stats.seq}</span>
            <span>WebAudio 实时播放</span>
          </div>
        </>
      )}
    </div>
  )
}

function playPcm(
  ctxRef: React.MutableRefObject<AudioContext | null>,
  nextPlayRef: React.MutableRefObject<number>,
  bytes: Uint8Array,
) {
  try {
    if (!ctxRef.current) {
      const Ctor = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
      if (!Ctor) return
      ctxRef.current = new Ctor()
    }
    const ctx = ctxRef.current
    const samples = Math.floor(bytes.length / 2)
    if (!samples) return
    const buffer = ctx.createBuffer(1, samples, 16000)
    const channel = buffer.getChannelData(0)
    for (let i = 0; i < samples; i += 1) {
      channel[i] = ((bytes[i * 2] | (bytes[i * 2 + 1] << 8)) << 16 >> 16) / 32768
    }
    const source = ctx.createBufferSource()
    source.buffer = buffer
    source.connect(ctx.destination)
    const startAt = Math.max(ctx.currentTime, nextPlayRef.current || 0)
    source.start(startAt)
    nextPlayRef.current = startAt + buffer.duration
  } catch {
    /* 音频播放失败不影响采集 */
  }
}

export { b64ToText }
