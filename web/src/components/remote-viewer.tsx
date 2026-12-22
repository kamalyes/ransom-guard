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
  IconArrowLeft,
  IconArrowRight,
  IconCamera,
  IconChevronDown,
  IconChevronUp,
  IconClearAll,
  IconClipboard,
  IconCopy,
  IconDeviceDesktop,
  IconDownload,
  IconEye,
  IconEyeOff,
  IconFile,
  IconFolder,
  IconFolderUp,
  IconHome,
  IconMicrophone,
  IconPlayerPlay,
  IconPlayerStop,
  IconRefresh,
  IconTerminal2,
  IconUpload,
  IconX,
} from '@tabler/icons-react'
import { FitAddon } from '@xterm/addon-fit'
import { Terminal } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'
import { toast } from 'sonner'
import {
  api,
  b64ToBytes,
  b64ToText,
  bytesToB64,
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
  const urlRef = useRef<string | null>(null)
  const lastInfoAtRef = useRef(0)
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
    let timer: number | undefined
    let idleDelay = 33
    const controller = new AbortController()

    const schedule = (delay: number) => {
      if (!alive) return
      timer = window.setTimeout(poll, delay)
    }

    const poll = async () => {
      if (!alive) return
      try {
        const frame = await api.frameBinary(session.sessionId, seqRef.current, controller.signal)
        if (!alive) return
        if (frame && frame.blob.size > 0 && imgRef.current) {
          idleDelay = 33
          seqRef.current = frame.seq
          const width = frame.width || dimsRef.current.width
          const height = frame.height || dimsRef.current.height
          dimsRef.current = { width, height }
          const nextUrl = URL.createObjectURL(frame.blob)
          const prevUrl = urlRef.current
          urlRef.current = nextUrl
          imgRef.current.src = nextUrl
          if (prevUrl) {
            window.setTimeout(() => URL.revokeObjectURL(prevUrl), 1000)
          }
          const now = performance.now()
          if (now - lastInfoAtRef.current > 400) {
            lastInfoAtRef.current = now
            setInfo({ seq: frame.seq, width, height, hint: `画面 ${width}×${height}` })
          }
        } else {
          // 无新帧时逐步退避，降低空闲期请求压力，有新帧立即恢复 30fps 轮询
          idleDelay = Math.min(120, idleDelay + 12)
        }
        schedule(idleDelay)
      } catch (error) {
        if (!alive || (error instanceof DOMException && error.name === 'AbortError')) return
        setInfo(prev => ({ ...prev, hint: error instanceof Error ? error.message : '画面获取失败' }))
        schedule(400)
      }
    }

    void poll()
    return () => {
      alive = false
      controller.abort()
      if (timer) window.clearTimeout(timer)
      if (urlRef.current) {
        URL.revokeObjectURL(urlRef.current)
        urlRef.current = null
      }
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

type FileSortKey = 'name' | 'size' | 'modified'

function formatTransferSpeed(bytes: number, total: number, startedAt: number) {
  const elapsed = Math.max(0.001, (performance.now() - startedAt) / 1000)
  const speed = bytes / elapsed
  const remain = total > 0 ? Math.max(0, total - bytes) : 0
  const eta = speed > 0 ? remain / speed : 0
  const speedText = speed > 0 ? `${formatBytes(speed)}/s` : '—'
  const etaText = eta > 0 && eta < 86400 ? ` · 剩余 ${Math.ceil(eta)}s` : ''
  return `${speedText}${etaText}`
}

function FilesTab({ session }: { session: RemoteSession }) {
  const [path, setPath] = useState('')
  const [inputPath, setInputPath] = useState('')
  const [entries, setEntries] = useState<RemoteFileEntry[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [progress, setProgress] = useState<{ label: string; percent: number; tone: 'info' | 'ok' | 'bad' } | null>(null)
  const [busy, setBusy] = useState(false)
  const [showHidden, setShowHidden] = useState(false)
  const [sort, setSort] = useState<{ key: FileSortKey; dir: 'asc' | 'desc' }>({ key: 'name', dir: 'asc' })
  const [backStack, setBackStack] = useState<string[]>([])
  const [forwardStack, setForwardStack] = useState<string[]>([])
  const [dragging, setDragging] = useState(false)
  const uploadRef = useRef<HTMLInputElement>(null)
  const cancelRef = useRef(false)
  const pathRef = useRef('')
  pathRef.current = path

  useEffect(
    () => () => {
      cancelRef.current = true
    },
    [],
  )

  const load = useCallback(
    async (target: string): Promise<string | null> => {
      setLoading(true)
      setError('')
      try {
        const result = await api.listFiles(session.sessionId, target)
        if (result.error) throw new Error(result.error)
        const resolved = result.path || target
        setPath(resolved)
        setInputPath(resolved)
        setEntries(result.entries || [])
        return resolved
      } catch (err) {
        setError(err instanceof Error ? err.message : '读取目录失败')
        setEntries([])
        return null
      } finally {
        setLoading(false)
      }
    },
    [session.sessionId],
  )

  const navigate = useCallback(
    async (target: string) => {
      const current = pathRef.current
      const resolved = await load(target)
      if (resolved && resolved !== current) {
        if (current) setBackStack(prev => [...prev, current].slice(-30))
        setForwardStack([])
      }
    },
    [load],
  )

  const goBack = async () => {
    const target = backStack[backStack.length - 1]
    if (!target) return
    const current = pathRef.current
    const resolved = await load(target)
    if (resolved) {
      setBackStack(prev => prev.slice(0, -1))
      if (current) setForwardStack(prev => [...prev, current].slice(-30))
    }
  }

  const goForward = async () => {
    const target = forwardStack[forwardStack.length - 1]
    if (!target) return
    const current = pathRef.current
    const resolved = await load(target)
    if (resolved) {
      setForwardStack(prev => prev.slice(0, -1))
      if (current) setBackStack(prev => [...prev, current].slice(-30))
    }
  }

  useEffect(() => {
    void load('')
  }, [load])

  const crumbs = useMemo(() => {
    if (!path) return [] as Array<{ label: string; path: string }>
    const isWindows = /^[A-Za-z]:[\\/]/.test(path)
    const parts = path.split(/[\\/]+/).filter(Boolean)
    const items: Array<{ label: string; path: string }> = []
    if (!isWindows) items.push({ label: '/', path: '/' })
    let acc = ''
    parts.forEach((part, index) => {
      if (isWindows && index === 0) acc = `${part}\\`
      else if (isWindows) acc = `${acc.replace(/\\$/, '')}\\${part}`
      else acc = `${acc}/${part}`
      items.push({ label: part, path: acc })
    })
    return items
  }, [path])

  const visibleEntries = useMemo(() => {
    const list = entries.filter(entry => showHidden || !entry.name.startsWith('.'))
    const direction = sort.dir === 'asc' ? 1 : -1
    return [...list].sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1
      if (sort.key === 'name') {
        return a.name.localeCompare(b.name, 'zh-CN', { numeric: true }) * direction
      }
      if (sort.key === 'size') return (toNumber(a.size) - toNumber(b.size)) * direction
      return (toNumber(a.modifiedAtUnix) - toNumber(b.modifiedAtUnix)) * direction
    })
  }, [entries, showHidden, sort])

  const stats = useMemo(() => {
    let files = 0
    let dirs = 0
    let total = 0
    for (const entry of visibleEntries) {
      if (entry.isDir) {
        dirs += 1
      } else {
        files += 1
        total += toNumber(entry.size)
      }
    }
    return { files, dirs, total }
  }, [visibleEntries])

  const toggleSort = (key: FileSortKey) => {
    setSort(prev =>
      prev.key === key
        ? { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' }
        : { key, dir: key === 'modified' ? 'desc' : 'asc' },
    )
  }

  const sortMark = (key: FileSortKey) => {
    if (sort.key !== key) return null
    return sort.dir === 'asc' ? <IconChevronUp size={12} /> : <IconChevronDown size={12} />
  }

  const sizeLabel = (entry: RemoteFileEntry) => {
    if (entry.isDir) return '—'
    const bytes = toNumber(entry.size)
    return bytes <= 0 ? '0 B' : formatBytes(bytes)
  }

  const parent = parentRemote(path)
  const atRoot = !parent || parent === path

  const download = async (remotePath: string) => {
    const name = remotePath.split(/[\\/]/).pop() || 'download.bin'
    cancelRef.current = false
    setBusy(true)
    let offset = 0
    let total = 0
    let retries = 0
    const parts: Uint8Array[] = []
    const startedAt = performance.now()
    try {
      toast.info(`开始下载 ${name}`)
      for (;;) {
        if (cancelRef.current) {
          setProgress({ label: `已取消下载 ${name} · 已接收 ${offset ? formatBytes(offset) : '0 B'}`, percent: 0, tone: 'bad' })
          toast.info(`已取消下载 ${name}`)
          return
        }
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
            label: `下载 ${name} · ${offset > 0 ? formatBytes(offset) : '0 B'} / ${total > 0 ? formatBytes(total) : '—'} · ${formatTransferSpeed(offset, total, startedAt)}`,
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
      setProgress({ label: `下载完成 ${name} · ${offset ? formatBytes(offset) : '0 B'} · 用时 ${Math.max(0.1, (performance.now() - startedAt) / 1000).toFixed(1)}s`, percent: 100, tone: 'ok' })
      toast.success(`已下载 ${name}`)
    } catch (err) {
      const message = err instanceof Error ? err.message : '下载失败'
      setProgress({ label: `下载失败：${message} · 已确认偏移 ${offset}`, percent: 0, tone: 'bad' })
      toast.error(message)
    } finally {
      setBusy(false)
      cancelRef.current = false
    }
  }

  const uploadFiles = async (files: File[]) => {
    if (!files.length) return
    cancelRef.current = false
    setBusy(true)
    const targetDir = pathRef.current
    let totalDone = 0
    let totalBytes = 0
    try {
      for (let index = 0; index < files.length; index += 1) {
        const file = files[index]
        const remotePath = joinRemote(targetDir, file.name)
        const chunkSize = 1024 * 1024
        let offset = 0
        let retries = 0
        const startedAt = performance.now()
        const prefix = files.length > 1 ? `[${index + 1}/${files.length}] ` : ''
        toast.info(`开始上传 ${file.name}`)
        for (;;) {
          if (cancelRef.current) {
            setProgress({ label: `已取消上传 · 已完成 ${totalDone ? formatBytes(totalDone) : '0 B'}`, percent: 0, tone: 'bad' })
            toast.info('已取消上传')
            return
          }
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
            const done = totalDone + offset
            const all = totalBytes + file.size
            setProgress({
              label: `${prefix}上传 ${file.name} · ${offset > 0 ? formatBytes(offset) : '0 B'} / ${file.size > 0 ? formatBytes(file.size) : '0 B'} · ${formatTransferSpeed(done, all, startedAt)}`,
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
        totalDone += file.size
        totalBytes += file.size
      }
      setProgress({ label: `上传完成 · 共 ${files.length} 个文件 · ${totalDone ? formatBytes(totalDone) : '0 B'}`, percent: 100, tone: 'ok' })
      toast.success(files.length > 1 ? `已上传 ${files.length} 个文件` : `已上传 ${files[0].name}`)
      await load(targetDir)
    } catch (err) {
      const message = err instanceof Error ? err.message : '上传失败'
      setProgress({ label: `上传失败：${message}`, percent: 0, tone: 'bad' })
      toast.error(message)
    } finally {
      setBusy(false)
      cancelRef.current = false
      if (uploadRef.current) uploadRef.current.value = ''
    }
  }

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="flex items-center gap-1">
          <button type="button" className="btn btn-sm" disabled={backStack.length === 0} onClick={() => void goBack()} title="后退">
            <IconArrowLeft size={14} stroke={1.7} />
          </button>
          <button type="button" className="btn btn-sm" disabled={forwardStack.length === 0} onClick={() => void goForward()} title="前进">
            <IconArrowRight size={14} stroke={1.7} />
          </button>
          <button type="button" className="btn btn-sm" disabled={atRoot} onClick={() => void navigate(parent)} title="上级目录">
            <IconFolderUp size={14} stroke={1.7} /> 上级
          </button>
          <button type="button" className="btn btn-sm" onClick={() => void navigate('')} title="主目录">
            <IconHome size={14} stroke={1.7} />
          </button>
          <button type="button" className="btn btn-sm" onClick={() => void navigate(path)} title="刷新当前目录">
            <IconRefresh size={14} stroke={1.7} />
          </button>
        </div>
        <input
          className="input h-9 min-w-[220px] flex-1 font-mono text-xs"
          value={inputPath}
          onChange={event => setInputPath(event.target.value)}
          onKeyDown={event => {
            if (event.key === 'Enter') void navigate(inputPath.trim())
            if (event.key === 'Escape') setInputPath(path)
          }}
          placeholder="输入绝对路径或 ~/子目录，回车跳转"
        />
        <button type="button" className="btn btn-sm" onClick={() => void navigate(inputPath.trim())}>
          跳转
        </button>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => setShowHidden(prev => !prev)}
          title={showHidden ? '隐藏以 . 开头的条目' : '显示以 . 开头的条目'}
        >
          {showHidden ? <IconEye size={14} stroke={1.7} /> : <IconEyeOff size={14} stroke={1.7} />}
          {showHidden ? '含隐藏' : '隐藏文件'}
        </button>
        <button
          type="button"
          className="btn btn-sm btn-primary"
          disabled={busy}
          onClick={() => uploadRef.current?.click()}
        >
          <IconUpload size={14} stroke={1.7} /> 上传
        </button>
        <input
          ref={uploadRef}
          type="file"
          multiple
          className="hidden"
          onChange={event => {
            const files = Array.from(event.target.files || [])
            if (files.length) void uploadFiles(files)
          }}
        />
      </div>

      {progress ? (
        <div className="mb-3 rounded-xl border border-border bg-muted/30 p-3">
          <div className="rg-progress">
            <i style={{ width: `${progress.percent}%` }} />
          </div>
          <div className={`mt-2 flex items-center gap-2 text-xs ${progress.tone === 'bad' ? 'text-danger' : progress.tone === 'ok' ? 'text-success' : 'text-muted-fg'}`}>
            <span className="min-w-0 flex-1 truncate">{progress.label}</span>
            {busy ? (
              <button
                type="button"
                className="btn btn-xs shrink-0"
                onClick={() => {
                  cancelRef.current = true
                }}
              >
                取消
              </button>
            ) : null}
          </div>
        </div>
      ) : null}

      <div
        className={`relative overflow-hidden rounded-xl border transition-colors ${dragging ? 'border-primary bg-primary/5' : 'border-border'}`}
        onDragOver={event => {
          event.preventDefault()
          if (!dragging) setDragging(true)
        }}
        onDragLeave={event => {
          if (event.currentTarget.contains(event.relatedTarget as Node | null)) return
          setDragging(false)
        }}
        onDrop={event => {
          event.preventDefault()
          setDragging(false)
          const files = Array.from(event.dataTransfer.files || [])
          if (files.length) void uploadFiles(files)
        }}
      >
        <div className="flex flex-wrap items-center gap-2 border-b border-border bg-muted/25 px-3 py-2 text-xs text-muted-fg">
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-0.5">
            {crumbs.length === 0 ? (
              <span className="font-mono">~</span>
            ) : (
              crumbs.map((crumb, index) => (
                <span key={crumb.path} className="inline-flex items-center gap-0.5">
                  {index > 0 ? <span className="text-subtle">/</span> : null}
                  <button
                    type="button"
                    className="max-w-[180px] truncate rounded px-1 py-0.5 font-mono hover:bg-muted"
                    onClick={() => void navigate(crumb.path)}
                    title={crumb.path}
                  >
                    {crumb.label}
                  </button>
                </span>
              ))
            )}
          </div>
          <span className="ml-auto whitespace-nowrap">
            {loading
              ? '读取中…'
              : `${visibleEntries.length} 项 · ${stats.files} 文件 · ${stats.dirs} 目录 · 合计 ${stats.total ? formatBytes(stats.total) : '0 B'}`}
          </span>
        </div>
        <div className="rg-file-head">
          <button type="button" onClick={() => toggleSort('name')}>
            名称 {sortMark('name')}
          </button>
          <button type="button" className="justify-end" onClick={() => toggleSort('size')}>
            大小 {sortMark('size')}
          </button>
          <button type="button" onClick={() => toggleSort('modified')}>
            修改时间 {sortMark('modified')}
          </button>
          <span />
        </div>
        {error ? (
          <div className="flex items-center gap-2 p-6 text-sm text-danger">
            <IconAlertTriangle size={16} /> {error}
          </div>
        ) : visibleEntries.length === 0 ? (
          <div className="p-8 text-center text-sm text-muted-fg">
            {loading ? '正在读取目录…' : showHidden ? '空目录' : '空目录（可开启“隐藏文件”查看以 . 开头的条目）'}
          </div>
        ) : (
          <div className="max-h-[360px] overflow-auto">
            {visibleEntries.map(entry => (
              <div key={entry.path} className="rg-file-row">
                <button
                  type="button"
                  className={`flex min-w-0 items-center gap-2 text-left ${entry.isDir ? 'text-primary' : ''}`}
                  onClick={() => {
                    if (entry.isDir) void navigate(entry.path)
                    else void download(entry.path)
                  }}
                >
                  {entry.isDir ? <IconFolder size={16} className="shrink-0" /> : <IconFile size={16} className="shrink-0 text-muted-fg" />}
                  <span className="truncate" title={entry.name}>
                    {entry.name}
                  </span>
                </button>
                <span className="text-right font-mono text-xs tabular-nums text-muted-fg">{sizeLabel(entry)}</span>
                <span className="text-xs text-subtle">{fmtUnix(entry.modifiedAtUnix)}</span>
                <div className="flex justify-end">
                  {entry.isDir ? (
                    <button type="button" className="btn btn-xs" onClick={() => void navigate(entry.path)}>
                      打开
                    </button>
                  ) : (
                    <button type="button" className="btn btn-xs" disabled={busy} onClick={() => void download(entry.path)}>
                      <IconDownload size={13} /> 下载
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
        {dragging ? (
          <div className="pointer-events-none absolute inset-0 z-10 flex items-center justify-center gap-2 bg-primary/10 text-sm font-medium text-primary">
            <IconUpload size={18} /> 释放文件上传到当前目录
          </div>
        ) : null}
      </div>
      <p className="mt-3 text-xs text-subtle">
        支持断点续传与拖拽上传：大文件按 1 MiB 分块下载与上传，中断后从已确认偏移继续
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
  const [opening, setOpening] = useState(false)
  const [state, setState] = useState<'idle' | 'open' | 'exited'>('idle')
  const offsetRef = useRef(0)
  const containerRef = useRef<HTMLDivElement>(null)
  const termRef = useRef<Terminal | null>(null)
  const fitRef = useRef<FitAddon | null>(null)
  const shellIdRef = useRef<string | null>(null)
  const sendChainRef = useRef<Promise<void>>(Promise.resolve())
  shellIdRef.current = shellId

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
    termRef.current?.writeln('\r\n\x1b[2m[终端已关闭]\x1b[0m')
  }, [session.sessionId])

  useEffect(() => {
    shellRef.current = { shellId, stop: closeShell }
  }, [shellId, closeShell, shellRef])

  // 初始化 xterm：点击终端即可直接键入，支持 Cmd/Ctrl+V 粘贴、Tab 补全、历史命令与彩色输出
  useEffect(() => {
    const container = containerRef.current
    if (!container) return
    const term = new Terminal({
      cursorBlink: true,
      fontSize: 12.5,
      fontFamily: "'JetBrains Mono', 'SFMono-Regular', Menlo, Consolas, monospace",
      lineHeight: 1.35,
      scrollback: 6000,
      convertEol: false,
      theme: {
        background: '#03070e',
        foreground: '#cfe6ff',
        cursor: '#5eead4',
        selectionBackground: 'rgba(94, 234, 212, 0.28)',
      },
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(container)
    try {
      fit.fit()
    } catch {
      /* 容器尚未完成布局时忽略 */
    }
    const dataDisposable = term.onData(data => {
      const id = shellIdRef.current
      if (!id) return
      const bytes = new TextEncoder().encode(data)
      // 串行发送并分块，保证粘贴长文本顺序且不超过后端单次 64 KiB 限制
      sendChainRef.current = sendChainRef.current.then(async () => {
        const chunkSize = 32 * 1024
        for (let offset = 0; offset < bytes.length; offset += chunkSize) {
          const slice = bytes.subarray(offset, offset + chunkSize)
          await api.shellInput(session.sessionId, id, bytesToB64(slice)).catch(() => {})
        }
      })
    })
    const resizeDisposable = term.onResize(({ cols, rows }) => {
      const id = shellIdRef.current
      if (!id) return
      void api.resizeShell(session.sessionId, id, cols, rows).catch(() => {})
    })
    const observer = new ResizeObserver(() => {
      try {
        fit.fit()
      } catch {
        /* 容器隐藏时忽略 */
      }
    })
    observer.observe(container)
    termRef.current = term
    fitRef.current = fit
    return () => {
      observer.disconnect()
      dataDisposable.dispose()
      resizeDisposable.dispose()
      term.dispose()
      termRef.current = null
      fitRef.current = null
    }
  }, [session.sessionId])

  useEffect(() => {
    if (!shellId) return
    let alive = true
    let timer: number | undefined
    let delay = 40
    const schedule = (ms: number) => {
      if (alive) timer = window.setTimeout(poll, ms)
    }
    const poll = async () => {
      if (!alive) return
      try {
        const result = await api.shellOutput(session.sessionId, shellId, offsetRef.current)
        if (!alive) return
        if (result.data) {
          const bytes = b64ToBytes(result.data)
          offsetRef.current = toNumber(result.offset) + bytes.length
          termRef.current?.write(bytes)
          delay = 40
        } else {
          delay = Math.min(140, delay + 15)
        }
        if (result.error) {
          termRef.current?.writeln(`\r\n\x1b[31m[错误] ${result.error}\x1b[0m`)
        }
        if (result.eof) {
          termRef.current?.writeln('\r\n\x1b[33m[终端已退出]\x1b[0m')
          setState('exited')
          setShellId(null)
          return
        }
        schedule(delay)
      } catch {
        schedule(300)
      }
    }
    void poll()
    return () => {
      alive = false
      if (timer) window.clearTimeout(timer)
    }
  }, [shellId, session.sessionId])

  const openShell = async () => {
    setOpening(true)
    try {
      const term = termRef.current
      const fit = fitRef.current
      if (fit) {
        try {
          fit.fit()
        } catch {
          /* 忽略未布局状态 */
        }
      }
      const cols = term?.cols || 120
      const rows = term?.rows || 40
      const opened = await api.openShell(session.sessionId, cols, rows)
      if (!opened.success) {
        toast.error(opened.error || '终端启动失败')
        return
      }
      offsetRef.current = 0
      term?.reset()
      term?.writeln(`\x1b[2m# ${opened.shell || 'shell'} · ${opened.cwd || ''} · 点击终端直接输入，支持 Ctrl/Cmd+V 粘贴\x1b[0m`)
      shellIdRef.current = opened.requestId
      setShellId(opened.requestId)
      setState('open')
      term?.focus()
      toast.success('远程终端已连接')
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '终端启动失败')
    } finally {
      setOpening(false)
    }
  }

  const copySelection = async () => {
    const selection = termRef.current?.getSelection()
    if (!selection) {
      toast.info('请先在终端中选中要复制的文本')
      return
    }
    try {
      await navigator.clipboard.writeText(selection)
      toast.success('已复制选中内容')
    } catch {
      toast.error('剪贴板写入失败')
    }
  }

  const pasteFromClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText()
      if (!text) return
      termRef.current?.paste(text)
      termRef.current?.focus()
    } catch {
      toast.error('浏览器未授权读取剪贴板，请直接在终端中按 Ctrl/Cmd+V 粘贴')
    }
  }

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <button type="button" className="btn btn-sm btn-primary" disabled={opening || !!shellId} onClick={() => void openShell()}>
          <IconPlayerPlay size={14} /> {opening ? '启动中…' : '打开终端'}
        </button>
        <button type="button" className="btn btn-sm" disabled={!shellId} onClick={() => void closeShell()}>
          <IconPlayerStop size={14} /> 关闭终端
        </button>
        <button type="button" className="btn btn-sm" disabled={!shellId} onClick={() => termRef.current?.clear()}>
          <IconClearAll size={14} /> 清屏
        </button>
        <button type="button" className="btn btn-sm" disabled={!shellId} onClick={() => void copySelection()}>
          <IconCopy size={14} /> 复制
        </button>
        <button type="button" className="btn btn-sm" disabled={!shellId} onClick={() => void pasteFromClipboard()}>
          <IconClipboard size={14} /> 粘贴
        </button>
        <span className="badge badge-muted">
          <span className={`status-dot ${state === 'open' ? 'is-online' : 'is-offline'}`} />
          {state === 'open' ? '已连接' : state === 'exited' ? '已退出' : '未连接'}
        </span>
        <span className="ml-auto text-xs text-subtle">PTY 真终端 · 全程审计留痕</span>
      </div>

      <div
        ref={containerRef}
        className={`rg-term-wrap ${shellId ? '' : 'is-idle'}`}
        onClick={() => termRef.current?.focus()}
      >
        {state === 'idle' && !shellId ? (
          <div className="rg-term-empty">点击“打开终端”连接 Agent 本机 PTY，支持直接输入、粘贴、Tab 补全与彩色输出</div>
        ) : null}
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-muted-fg">
        <span>点击终端直接输入</span>
        <span>·</span>
        <span>Ctrl/Cmd+V 粘贴</span>
        <span>·</span>
        <span>Tab 补全 / ↑↓ 历史命令 / Ctrl+C 中断</span>
        <span className="ml-auto">窗口自适应行列数</span>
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
