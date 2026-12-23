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
  IconClock,
  IconClipboard,
  IconCopy,
  IconDeviceDesktop,
  IconDownload,
  IconEye,
  IconEyeOff,
  IconFile,
  IconFolder,
  IconFolderUp,
  IconHandFinger,
  IconHome,
  IconKeyboard,
  IconMaximize,
  IconMicrophone,
  IconMinimize,
  IconPlayerPlay,
  IconPlayerStop,
  IconRefresh,
  IconTerminal2,
  IconUpload,
  IconX,
  IconZoomIn,
  IconZoomOut,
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
import { copyText, formatBytes, toNumber } from '@/lib/format'

export type ViewerTab = 'desktop' | 'files' | 'terminal' | 'camera' | 'mic'

interface ViewerContextValue {
  open: (session: RemoteSession, initialTab?: ViewerTab) => void
  current: RemoteSession | null
}

const ViewerContext = createContext<ViewerContextValue | null>(null)

export function useViewer() {
  const value = useContext(ViewerContext)
  if (!value) throw new Error('useViewer must be used within ViewerProvider')
  return value
}

export function ViewerProvider({ children }: { children: ReactNode }) {
  const [view, setView] = useState<{ session: RemoteSession; tab?: ViewerTab } | null>(null)
  const open = useCallback(
    (next: RemoteSession, initialTab?: ViewerTab) => setView({ session: next, tab: initialTab }),
    [],
  )
  const value = useMemo(() => ({ open, current: view?.session ?? null }), [open, view])
  return (
    <ViewerContext.Provider value={value}>
      {children}
      {view ? (
        <RemoteViewer
          key={view.session.sessionId}
          session={view.session}
          initialTab={view.tab}
          onClose={() => setView(null)}
        />
      ) : null}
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

function SessionCountdown({ expiresAt }: { expiresAt?: string | number }) {
  const target = toNumber(expiresAt)
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000))
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000)
    return () => window.clearInterval(timer)
  }, [])
  if (!target) return null
  const remain = target - now
  if (remain <= 0) return <span className="badge badge-warn">会话已过期</span>
  const minutes = String(Math.floor(remain / 60)).padStart(2, '0')
  const seconds = String(remain % 60).padStart(2, '0')
  const urgent = remain <= 300
  return (
    <span
      className={`badge ${urgent ? 'badge-warn' : 'badge-muted'}`}
      title="会话剩余有效时间"
    >
      <IconClock size={12} stroke={1.8} /> 剩余 {minutes}:{seconds}
    </span>
  )
}

function RemoteViewer({
  session,
  onClose,
  initialTab,
}: {
  session: RemoteSession
  onClose: () => void
  initialTab?: ViewerTab
}) {
  const [tab, setTab] = useState<ViewerTab>(initialTab ?? 'desktop')
  const [closing, setClosing] = useState(false)
  const [leaving, setLeaving] = useState(false)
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
    if (closing) return
    setClosing(true)
    setLeaving(true)
    try {
      await shellRef.current.stop()
      if (mediaRef.current.camera) await mediaRef.current.stop('camera')
      if (mediaRef.current.mic) await mediaRef.current.stop('mic')
      await api.closeSession(session.sessionId)
      toast.success('远程会话已结束')
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '关闭会话失败')
    } finally {
      // 等待退场动画播放完再卸载，避免弹窗瞬间消失
      window.setTimeout(() => {
        setClosing(false)
        onClose()
      }, 180)
    }
  }

  return (
    <div
      className={`rg-viewer-mask fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm ${leaving ? 'is-leaving' : ''}`}
    >
      <div className="rg-viewer-shell flex h-[92vh] w-[min(1240px,97vw)] flex-col overflow-hidden rounded-2xl border border-border bg-card shadow-2xl">
        <div className="rg-viewer-head flex shrink-0 items-center gap-3 border-b border-border px-5 py-3.5">
          <div className="grid h-9 w-9 place-items-center rounded-xl bg-primary/12 text-primary">
            <IconDeviceDesktop size={18} />
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold">远程控制 · {session.agentId}</div>
            <div className="flex min-w-0 items-center gap-1 font-mono text-[11px] text-muted-fg">
              <span className="truncate">
                操作员 {session.requestedBy || 'unknown'} · {session.sessionId} · {session.reason || '远程协助'}
              </span>
              <button
                type="button"
                className="rg-copy-btn shrink-0"
                title="复制会话 ID"
                onClick={() => {
                  void copyText(session.sessionId).then(ok =>
                    ok ? toast.success('已复制会话 ID') : toast.error('复制失败'),
                  )
                }}
              >
                <IconCopy size={12} />
              </button>
            </div>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <SessionCountdown expiresAt={session.expiresAtUnix} />
            <span className="badge badge-good">
              <span className="status-dot is-online" /> 会话活跃
            </span>
            <button type="button" className="btn btn-sm btn-danger" disabled={closing} onClick={closeViewer}>
              <IconX size={15} stroke={1.8} />
              {closing ? '关闭中…' : '结束会话'}
            </button>
          </div>
        </div>

        <div className="rg-viewer-body min-h-0 flex-1 overflow-y-auto px-5 py-4">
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

          <div key={tab} className="rg-tab-panel">
            {tab === 'desktop' ? <DesktopTab session={session} /> : null}
            {tab === 'files' ? <FilesTab session={session} /> : null}
            {tab === 'terminal' ? <TerminalTab session={session} shellRef={shellRef} /> : null}
            {tab === 'camera' ? <MediaTab session={session} kind="camera" mediaRef={mediaRef} /> : null}
            {tab === 'mic' ? <MediaTab session={session} kind="mic" mediaRef={mediaRef} /> : null}
          </div>
        </div>
      </div>
    </div>
  )
}

/* ---------------- Desktop ---------------- */

type VirtualKeyDef =
  | { kind: 'key'; label: string; key: string; wide?: boolean }
  | { kind: 'text'; label: string; text: string; wide?: boolean }
  | { kind: 'mod'; label: string; bit: number; wide?: boolean }

const VK_ROWS: VirtualKeyDef[][] = [
  [
    { kind: 'key', label: 'Esc', key: 'Escape' },
    { kind: 'key', label: 'F1', key: 'F1' },
    { kind: 'key', label: 'F2', key: 'F2' },
    { kind: 'key', label: 'F3', key: 'F3' },
    { kind: 'key', label: 'F4', key: 'F4' },
    { kind: 'key', label: 'F5', key: 'F5' },
    { kind: 'key', label: 'F6', key: 'F6' },
    { kind: 'key', label: 'F7', key: 'F7' },
    { kind: 'key', label: 'F8', key: 'F8' },
    { kind: 'key', label: 'F9', key: 'F9' },
    { kind: 'key', label: 'F10', key: 'F10' },
    { kind: 'key', label: 'F11', key: 'F11' },
    { kind: 'key', label: 'F12', key: 'F12' },
    { kind: 'key', label: 'Del', key: 'Delete' },
  ],
  [
    { kind: 'text', label: '`', text: '`' },
    { kind: 'text', label: '1', text: '1' },
    { kind: 'text', label: '2', text: '2' },
    { kind: 'text', label: '3', text: '3' },
    { kind: 'text', label: '4', text: '4' },
    { kind: 'text', label: '5', text: '5' },
    { kind: 'text', label: '6', text: '6' },
    { kind: 'text', label: '7', text: '7' },
    { kind: 'text', label: '8', text: '8' },
    { kind: 'text', label: '9', text: '9' },
    { kind: 'text', label: '0', text: '0' },
    { kind: 'text', label: '-', text: '-' },
    { kind: 'text', label: '=', text: '=' },
    { kind: 'key', label: '⌫', key: 'Backspace', wide: true },
  ],
  [
    { kind: 'key', label: 'Tab', key: 'Tab', wide: true },
    { kind: 'text', label: 'q', text: 'q' },
    { kind: 'text', label: 'w', text: 'w' },
    { kind: 'text', label: 'e', text: 'e' },
    { kind: 'text', label: 'r', text: 'r' },
    { kind: 'text', label: 't', text: 't' },
    { kind: 'text', label: 'y', text: 'y' },
    { kind: 'text', label: 'u', text: 'u' },
    { kind: 'text', label: 'i', text: 'i' },
    { kind: 'text', label: 'o', text: 'o' },
    { kind: 'text', label: 'p', text: 'p' },
    { kind: 'text', label: '[', text: '[' },
    { kind: 'text', label: ']', text: ']' },
    { kind: 'text', label: '\\', text: '\\' },
  ],
  [
    { kind: 'text', label: 'a', text: 'a' },
    { kind: 'text', label: 's', text: 's' },
    { kind: 'text', label: 'd', text: 'd' },
    { kind: 'text', label: 'f', text: 'f' },
    { kind: 'text', label: 'g', text: 'g' },
    { kind: 'text', label: 'h', text: 'h' },
    { kind: 'text', label: 'j', text: 'j' },
    { kind: 'text', label: 'k', text: 'k' },
    { kind: 'text', label: 'l', text: 'l' },
    { kind: 'text', label: ';', text: ';' },
    { kind: 'text', label: "'", text: "'" },
    { kind: 'key', label: 'Enter', key: 'Enter', wide: true },
  ],
  [
    { kind: 'mod', label: 'Shift', bit: 1, wide: true },
    { kind: 'text', label: 'z', text: 'z' },
    { kind: 'text', label: 'x', text: 'x' },
    { kind: 'text', label: 'c', text: 'c' },
    { kind: 'text', label: 'v', text: 'v' },
    { kind: 'text', label: 'b', text: 'b' },
    { kind: 'text', label: 'n', text: 'n' },
    { kind: 'text', label: 'm', text: 'm' },
    { kind: 'text', label: ',', text: ',' },
    { kind: 'text', label: '.', text: '.' },
    { kind: 'text', label: '/', text: '/' },
    { kind: 'mod', label: 'Shift', bit: 1, wide: true },
  ],
  [
    { kind: 'mod', label: 'Ctrl', bit: 2 },
    { kind: 'mod', label: 'Alt', bit: 4 },
    { kind: 'mod', label: 'Cmd', bit: 8 },
    { kind: 'text', label: 'Space', text: ' ', wide: true },
    { kind: 'mod', label: 'Cmd', bit: 8 },
    { kind: 'mod', label: 'Alt', bit: 4 },
    { kind: 'mod', label: 'Ctrl', bit: 2 },
    { kind: 'key', label: '←', key: 'ArrowLeft' },
    { kind: 'key', label: '↑', key: 'ArrowUp' },
    { kind: 'key', label: '↓', key: 'ArrowDown' },
    { kind: 'key', label: '→', key: 'ArrowRight' },
  ],
]

const VK_COMBOS: Array<{ label: string; key: string; mods: number }> = [
  { label: 'Ctrl+C', key: 'c', mods: 2 },
  { label: 'Ctrl+V', key: 'v', mods: 2 },
  { label: 'Ctrl+A', key: 'a', mods: 2 },
  { label: 'Ctrl+Z', key: 'z', mods: 2 },
  { label: 'Ctrl+X', key: 'x', mods: 2 },
  { label: 'Alt+Tab', key: 'Tab', mods: 4 },
  { label: 'Cmd+Tab', key: 'Tab', mods: 8 },
  { label: 'Cmd+Space', key: 'Space', mods: 8 },
  { label: 'Cmd+Q', key: 'q', mods: 8 },
]

function DesktopTab({ session }: { session: RemoteSession }) {
  const imgRef = useRef<HTMLImageElement>(null)
  const wrapRef = useRef<HTMLDivElement>(null)
  const seqRef = useRef(0)
  const dimsRef = useRef({ width: session.width || 0, height: session.height || 0 })
  const urlRef = useRef<string | null>(null)
  const lastInfoAtRef = useRef(0)
  const movePendingRef = useRef<{ x: number; y: number } | null>(null)
  const moveRafRef = useRef<number | null>(null)
  const tpMoveRef = useRef<{ dx: number; dy: number; width: number; height: number } | null>(null)
  const tpRafRef = useRef<number | null>(null)
  const wheelAccRef = useRef({ x: 0, y: 0 })
  const [info, setInfo] = useState({ seq: 0, width: session.width || 0, height: session.height || 0, hint: '等待画面…' })
  const [telemetry, setTelemetry] = useState({ fps: 0, kbps: 0 })
  const [stalled, setStalled] = useState(false)
  const stalledRef = useRef(false)
  const lastFrameAtRef = useRef(0)
  const statRef = useRef({ frames: 0, bytes: 0, since: performance.now() })
  const recorderRef = useRef<MediaRecorder | null>(null)
  const recCanvasRef = useRef<HTMLCanvasElement | null>(null)
  const recTimerRef = useRef<number | null>(null)
  const recStartedAtRef = useRef(0)
  const recLastSecRef = useRef(0)
  const recChunksRef = useRef<Blob[]>([])
  const recMimeRef = useRef('video/webm')
  const recUnmountedRef = useRef(false)
  const [recording, setRecording] = useState(false)
  const [recInfo, setRecInfo] = useState({ seconds: 0, bytes: 0 })
  const [showKeyboard, setShowKeyboard] = useState(false)
  const [stickyMods, setStickyMods] = useState(0)
  const [touchpad, setTouchpad] = useState(false)
  const [fullscreen, setFullscreen] = useState(false)
  const [zoom, setZoom] = useState(1)
  const [virtualCursor, setVirtualCursor] = useState({ x: 0, y: 0 })
  const vcRef = useRef({ x: 0, y: 0, init: false })
  const tpRef = useRef<{
    id: number
    x: number
    y: number
    startX: number
    startY: number
    startAt: number
    moved: boolean
  } | null>(null)

  const sendInput = useCallback(
    (event: Record<string, unknown>) => {
      void api.sendInput(session.sessionId, event).catch(() => {})
    },
    [session.sessionId],
  )

  const ensureVirtualCursor = useCallback(() => {
    const width = Math.max(1, dimsRef.current.width || 1280)
    const height = Math.max(1, dimsRef.current.height || 720)
    if (!vcRef.current.init) {
      vcRef.current = { x: Math.round(width / 2), y: Math.round(height / 2), init: true }
    }
    vcRef.current.x = Math.max(0, Math.min(width - 1, vcRef.current.x))
    vcRef.current.y = Math.max(0, Math.min(height - 1, vcRef.current.y))
    return vcRef.current
  }, [])

  // 鼠标移动按帧合并，每帧只发送最新坐标，避免高频事件抖动并保证末位置不丢
  // [EN] Coalesce mouse moves per animation frame so only the latest position is sent and nothing is dropped
  const flushMove = useCallback(() => {
    moveRafRef.current = null
    const point = movePendingRef.current
    movePendingRef.current = null
    if (point) sendInput({ kind: 'REMOTE_INPUT_KIND_MOUSE_MOVE', x: point.x, y: point.y })
  }, [sendInput])

  const flushTpMove = useCallback(() => {
    tpRafRef.current = null
    const move = tpMoveRef.current
    tpMoveRef.current = null
    if (!move) return
    const width = Math.max(1, dimsRef.current.width || 1280)
    const height = Math.max(1, dimsRef.current.height || 720)
    const vc = ensureVirtualCursor()
    const sensitivity = 1.6
    vc.x = Math.max(
      0,
      Math.min(width - 1, Math.round(vc.x + (move.dx / Math.max(1, move.width)) * width * sensitivity)),
    )
    vc.y = Math.max(
      0,
      Math.min(height - 1, Math.round(vc.y + (move.dy / Math.max(1, move.height)) * height * sensitivity)),
    )
    setVirtualCursor({ x: vc.x, y: vc.y })
    sendInput({ kind: 'REMOTE_INPUT_KIND_MOUSE_MOVE', x: vc.x, y: vc.y })
  }, [ensureVirtualCursor, sendInput])

  useEffect(() => {
    return () => {
      if (moveRafRef.current !== null) cancelAnimationFrame(moveRafRef.current)
      if (tpRafRef.current !== null) cancelAnimationFrame(tpRafRef.current)
    }
  }, [])

  const sendVirtualKey = useCallback(
    (key: string, text?: string, mods?: number) => {
      if (!session.inputEnabled) return
      const modifiers = mods ?? stickyMods
      if (modifiers === 0 && text !== undefined) {
        sendInput({ kind: 'REMOTE_INPUT_KIND_TEXT', text })
        return
      }
      const keyName = key === ' ' ? 'Space' : key
      sendInput({ kind: 'REMOTE_INPUT_KIND_KEY_DOWN', key: keyName, modifiers })
      sendInput({ kind: 'REMOTE_INPUT_KIND_KEY_UP', key: keyName, modifiers })
      wrapRef.current?.focus()
    },
    [session.inputEnabled, stickyMods, sendInput],
  )

  const toggleStickyMod = (bit: number) => {
    setStickyMods(prev => prev ^ bit)
    wrapRef.current?.focus()
  }

  const toggleTouchpad = () => {
    setTouchpad(prev => {
      const next = !prev
      if (next) {
        const width = Math.max(1, dimsRef.current.width || 1280)
        const height = Math.max(1, dimsRef.current.height || 720)
        vcRef.current = { x: Math.round(width / 2), y: Math.round(height / 2), init: true }
        setVirtualCursor({ x: vcRef.current.x, y: vcRef.current.y })
      }
      return next
    })
  }

  useEffect(() => {
    const onChange = () => setFullscreen(Boolean(document.fullscreenElement))
    document.addEventListener('fullscreenchange', onChange)
    return () => document.removeEventListener('fullscreenchange', onChange)
  }, [])

  // Ctrl / ⌘ + 滚轮或触控板捏合缩放远程画面，需非被动监听才能阻止页面缩放
  // [EN] Ctrl/Cmd + wheel or trackpad pinch zooms the remote screen; needs a non-passive listener
  useEffect(() => {
    const node = wrapRef.current
    if (!node) return
    const onNativeWheel = (event: WheelEvent) => {
      if (!event.ctrlKey && !event.metaKey) return
      event.preventDefault()
      const step = event.deltaY < 0 ? 0.25 : -0.25
      setZoom(current => Math.min(3, Math.max(1, Number((current + step).toFixed(2)))))
    }
    node.addEventListener('wheel', onNativeWheel, { passive: false })
    return () => node.removeEventListener('wheel', onNativeWheel)
  }, [])

  // 放大后把滚动位置居中，避免只看到左上角
  // [EN] Center the scroll position after zooming in so the view is not stuck at the top-left
  useEffect(() => {
    if (zoom <= 1) return
    const screen = wrapRef.current
    if (!screen) return
    const frame = requestAnimationFrame(() => {
      screen.scrollLeft = (screen.scrollWidth - screen.clientWidth) / 2
      screen.scrollTop = (screen.scrollHeight - screen.clientHeight) / 2
    })
    return () => cancelAnimationFrame(frame)
  }, [zoom])

  const toggleFullscreen = () => {
    const node = wrapRef.current
    if (!node) return
    if (document.fullscreenElement) {
      void document.exitFullscreen()
    } else {
      void node.requestFullscreen().catch(() => {})
    }
  }

  const sendAtVirtualCursor = (kind: string, extra: Record<string, unknown> = {}) => {
    const vc = ensureVirtualCursor()
    sendInput({ kind, x: vc.x, y: vc.y, ...extra })
  }

  const onTpPointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    if (!session.inputEnabled) return
    wrapRef.current?.focus()
    try {
      event.currentTarget.setPointerCapture(event.pointerId)
    } catch {
      /* ignore */
    }
    ensureVirtualCursor()
    tpRef.current = {
      id: event.pointerId,
      x: event.clientX,
      y: event.clientY,
      startX: event.clientX,
      startY: event.clientY,
      startAt: Date.now(),
      moved: false,
    }
  }

  const onTpPointerMove = (event: React.PointerEvent<HTMLDivElement>) => {
    if (!session.inputEnabled) return
    const tp = tpRef.current
    if (!tp || tp.id !== event.pointerId) return
    const img = imgRef.current
    if (!img) return
    const rect = img.getBoundingClientRect()
    const dx = event.clientX - tp.x
    const dy = event.clientY - tp.y
    tp.x = event.clientX
    tp.y = event.clientY
    if (Math.abs(event.clientX - tp.startX) > 4 || Math.abs(event.clientY - tp.startY) > 4) {
      tp.moved = true
    }
    if (dx === 0 && dy === 0) return
    const move = tpMoveRef.current ?? { dx: 0, dy: 0, width: rect.width, height: rect.height }
    move.dx += dx
    move.dy += dy
    move.width = rect.width
    move.height = rect.height
    tpMoveRef.current = move
    if (tpRafRef.current === null) tpRafRef.current = requestAnimationFrame(flushTpMove)
  }

  const onTpPointerUp = (event: React.PointerEvent<HTMLDivElement>) => {
    const tp = tpRef.current
    tpRef.current = null
    try {
      event.currentTarget.releasePointerCapture(event.pointerId)
    } catch {
      /* ignore */
    }
    if (!session.inputEnabled) return
    if (tp && tp.id === event.pointerId && !tp.moved && Date.now() - tp.startAt < 400) {
      sendAtVirtualCursor('REMOTE_INPUT_KIND_MOUSE_DOWN', { button: 0 })
      sendAtVirtualCursor('REMOTE_INPUT_KIND_MOUSE_UP', { button: 0 })
    }
  }

  const onTpPointerCancel = () => {
    tpRef.current = null
  }

  // 滚轮增量累积到整步再发送，触控板小增量也能平滑滚动
  // [EN] Accumulate wheel deltas into whole steps so small trackpad deltas still scroll smoothly
  const sendWheelSteps = (deltaX: number, deltaY: number, point?: { x: number; y: number }) => {
    const acc = wheelAccRef.current
    acc.x += deltaX
    acc.y += deltaY
    const stepsX = Math.trunc(acc.x / 50)
    const stepsY = Math.trunc(acc.y / 50)
    if (stepsX === 0 && stepsY === 0) return
    acc.x -= stepsX * 50
    acc.y -= stepsY * 50
    if (!point) {
      sendAtVirtualCursor('REMOTE_INPUT_KIND_MOUSE_WHEEL', { deltaX: stepsX, deltaY: stepsY })
      return
    }
    sendInput({
      kind: 'REMOTE_INPUT_KIND_MOUSE_WHEEL',
      ...point,
      deltaX: stepsX,
      deltaY: stepsY,
    })
  }

  const onTpWheel = (event: React.WheelEvent<HTMLDivElement>) => {
    if (!session.inputEnabled) return
    sendWheelSteps(event.deltaX, event.deltaY)
  }

  const onTpContextMenu = (event: React.MouseEvent<HTMLDivElement>) => {
    event.preventDefault()
    if (!session.inputEnabled) return
    sendAtVirtualCursor('REMOTE_INPUT_KIND_MOUSE_DOWN', { button: 2 })
    sendAtVirtualCursor('REMOTE_INPUT_KIND_MOUSE_UP', { button: 2 })
  }

  useEffect(() => {
    let alive = true
    let timer: number | undefined
    let idleDelay = 16
    const controller = new AbortController()

    const schedule = (delay: number) => {
      if (!alive) return
      timer = window.setTimeout(poll, delay)
    }

    // 超过 2.5 秒没有新帧则提示画面同步中，收到新帧自动恢复
    const checkStalled = () => {
      if (lastFrameAtRef.current === 0 || stalledRef.current) return
      if (performance.now() - lastFrameAtRef.current > 2500) {
        stalledRef.current = true
        setStalled(true)
      }
    }

    const poll = async () => {
      if (!alive) return
      try {
        const frame = await api.frameBinary(session.sessionId, seqRef.current, controller.signal)
        if (!alive) return
        if (frame && frame.blob.size > 0 && imgRef.current) {
          idleDelay = 16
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
          lastFrameAtRef.current = now
          if (stalledRef.current) {
            stalledRef.current = false
            setStalled(false)
          }
          const stat = statRef.current
          stat.frames += 1
          stat.bytes += frame.blob.size
          if (now - stat.since >= 1000) {
            const elapsed = Math.max(0.001, (now - stat.since) / 1000)
            setTelemetry({
              fps: Math.round(stat.frames / elapsed),
              kbps: Math.round(stat.bytes / 1024 / elapsed),
            })
            stat.frames = 0
            stat.bytes = 0
            stat.since = now
          }
          if (now - lastInfoAtRef.current > 400) {
            lastInfoAtRef.current = now
            setInfo({ seq: frame.seq, width, height, hint: `画面 ${width}×${height}` })
          }
        } else {
          // 刚有画面时保持 60fps 低延迟轮询，持续空闲后再逐步退避，有新帧立即恢复
          // [EN] Keep 60fps low-latency polling right after activity, then back off when idle
          const active = performance.now() - lastFrameAtRef.current < 1200
          idleDelay = active ? 16 : Math.min(120, idleDelay + 16)
          checkStalled()
        }
        schedule(idleDelay)
      } catch (error) {
        if (!alive || (error instanceof DOMException && error.name === 'AbortError')) return
        checkStalled()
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

  useEffect(() => {
    recUnmountedRef.current = false
    return () => {
      recUnmountedRef.current = true
      if (recTimerRef.current !== null) {
        window.clearInterval(recTimerRef.current)
        recTimerRef.current = null
      }
      const recorder = recorderRef.current
      if (recorder && recorder.state !== 'inactive') {
        try {
          recorder.stop()
        } catch {
          /* ignore */
        }
      }
    }
  }, [])

  const startRecording = () => {
    if (typeof MediaRecorder === 'undefined') {
      toast.error('当前浏览器不支持屏幕录制')
      return
    }
    if (recorderRef.current && recorderRef.current.state !== 'inactive') return
    const width = imgRef.current?.naturalWidth || dimsRef.current.width || 1280
    const height = imgRef.current?.naturalHeight || dimsRef.current.height || 720
    const canvas = recCanvasRef.current ?? document.createElement('canvas')
    recCanvasRef.current = canvas
    canvas.width = width
    canvas.height = height
    const ctx = canvas.getContext('2d')
    if (!ctx) {
      toast.error('无法初始化录制画布')
      return
    }
    const draw = () => {
      const img = imgRef.current
      if (img && img.complete && img.naturalWidth > 0) {
        ctx.drawImage(img, 0, 0, width, height)
      }
    }
    draw()
    const stream = canvas.captureStream(15)
    const candidates = ['video/webm;codecs=vp9', 'video/webm;codecs=vp8', 'video/webm', 'video/mp4']
    const mimeType = candidates.find(type => MediaRecorder.isTypeSupported(type)) || ''
    let recorder: MediaRecorder
    try {
      recorder = mimeType
        ? new MediaRecorder(stream, { mimeType, videoBitsPerSecond: 2_500_000 })
        : new MediaRecorder(stream, { videoBitsPerSecond: 2_500_000 })
    } catch (error) {
      stream.getTracks().forEach(track => track.stop())
      toast.error(error instanceof Error ? error.message : '创建录制器失败')
      return
    }
    recMimeRef.current = recorder.mimeType || mimeType || 'video/webm'
    recChunksRef.current = []
    recStartedAtRef.current = Date.now()
    recLastSecRef.current = 0
    setRecInfo({ seconds: 0, bytes: 0 })
    recorder.ondataavailable = event => {
      if (event.data && event.data.size > 0) {
        recChunksRef.current.push(event.data)
        if (!recUnmountedRef.current) {
          setRecInfo(prev => ({ ...prev, bytes: prev.bytes + event.data.size }))
        }
      }
    }
    recorder.onstop = () => {
      if (recTimerRef.current !== null) {
        window.clearInterval(recTimerRef.current)
        recTimerRef.current = null
      }
      stream.getTracks().forEach(track => track.stop())
      recorderRef.current = null
      const chunks = recChunksRef.current
      recChunksRef.current = []
      const shouldToast = !recUnmountedRef.current
      if (shouldToast) setRecording(false)
      if (chunks.length === 0) {
        if (shouldToast) toast.error('未录制到画面')
        return
      }
      const mime = recMimeRef.current || 'video/webm'
      const blob = new Blob(chunks, { type: mime })
      const ext = mime.includes('mp4') ? 'mp4' : 'webm'
      const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `ransom-guard-remote-${session.agentId}-${stamp}.${ext}`
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 5000)
      if (shouldToast) toast.success(`录屏已保存 · ${formatBytes(blob.size)}`)
    }
    recorder.start(1000)
    recorderRef.current = recorder
    setRecording(true)
    recTimerRef.current = window.setInterval(() => {
      draw()
      const seconds = Math.floor((Date.now() - recStartedAtRef.current) / 1000)
      if (seconds !== recLastSecRef.current) {
        recLastSecRef.current = seconds
        setRecInfo(prev => ({ ...prev, seconds }))
      }
    }, 66)
  }

  const stopRecording = () => {
    const recorder = recorderRef.current
    if (!recorder || recorder.state === 'inactive') return
    try {
      recorder.stop()
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '停止录制失败')
    }
  }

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
    <div className={`rg-desktop ${showKeyboard ? 'has-keyboard' : ''}`}>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <button
          type="button"
          className={`btn btn-sm ${recording ? 'btn-danger' : ''}`}
          onClick={recording ? stopRecording : startRecording}
        >
          {recording ? <IconPlayerStop size={14} /> : <IconPlayerPlay size={14} />}
          {recording ? '停止录制' : '开始录制'}
        </button>
        <button
          type="button"
          className={`btn btn-sm ${showKeyboard ? 'btn-primary' : ''}`}
          onClick={() => setShowKeyboard(prev => !prev)}
        >
          <IconKeyboard size={14} stroke={1.8} />
          虚拟键盘
        </button>
        <button
          type="button"
          className={`btn btn-sm ${touchpad ? 'btn-primary' : ''}`}
          onClick={toggleTouchpad}
        >
          <IconHandFinger size={14} stroke={1.8} />
          触控板
        </button>
        <button
          type="button"
          className={`btn btn-sm ${fullscreen ? 'btn-primary' : ''}`}
          onClick={toggleFullscreen}
        >
          {fullscreen ? <IconMinimize size={14} stroke={1.8} /> : <IconMaximize size={14} stroke={1.8} />}
          {fullscreen ? '退出全屏' : '全屏'}
        </button>
        <div className="rg-zoom-group" role="group" aria-label="画面缩放" title="支持 Ctrl / ⌘ + 滚轮缩放">
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            title="缩小画面"
            disabled={zoom <= 1}
            onClick={() => setZoom(current => Math.max(1, Number((current - 0.25).toFixed(2))))}
          >
            <IconZoomOut size={15} stroke={1.8} />
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost font-mono text-xs"
            title="点击重置为适应窗口"
            onClick={() => setZoom(1)}
          >
            {Math.round(zoom * 100)}%
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            title="放大画面"
            disabled={zoom >= 3}
            onClick={() => setZoom(current => Math.min(3, Number((current + 0.25).toFixed(2))))}
          >
            <IconZoomIn size={15} stroke={1.8} />
          </button>
        </div>
        {recording ? (
          <span className="badge badge-muted">
            <span className="inline-block h-2 w-2 animate-pulse rounded-full bg-red-500" />
            录制中 {String(Math.floor(recInfo.seconds / 60)).padStart(2, '0')}:
            {String(recInfo.seconds % 60).padStart(2, '0')} · {formatBytes(recInfo.bytes)}
          </span>
        ) : touchpad ? (
          <span className="badge badge-muted">触控板模式</span>
        ) : (
          <span className="text-xs text-subtle">录制当前远程桌面画面为视频文件</span>
        )}
        {recording ? (
          <span className="ml-auto text-xs text-subtle">录制中请勿切换标签页</span>
        ) : touchpad ? (
          <span className="ml-auto text-xs text-subtle">移动鼠标控制远端光标 · 单击左键 · 右键菜单 · 滚轮滚动</span>
        ) : null}
      </div>
      <div
        ref={wrapRef}
        tabIndex={0}
        className={`rg-screen ${zoom > 1 ? 'is-zoomed' : ''}`}
        style={touchpad ? { touchAction: 'none' } : undefined}
        onKeyDown={onKeyDown}
        onKeyUp={onKeyUp}
        onMouseDown={event => {
          if (!session.inputEnabled || touchpad) return
          wrapRef.current?.focus()
          const button = event.button === 2 ? 2 : event.button === 1 ? 1 : 0
          const point = toRemote(event)
          sendInput({ kind: 'REMOTE_INPUT_KIND_MOUSE_DOWN', ...point, button })
          // 在窗口级别监听抬起，拖拽移出画面后也能可靠释放按键，避免远端按键卡住
          // [EN] Listen for release on window so dragging outside the screen still sends mouse up
          const onRelease = (upEvent: MouseEvent) => {
            window.removeEventListener('mouseup', onRelease)
            const upPoint = toRemote(upEvent)
            sendInput({ kind: 'REMOTE_INPUT_KIND_MOUSE_UP', ...upPoint, button })
          }
          window.addEventListener('mouseup', onRelease)
        }}
        onMouseMove={event => {
          if (!session.inputEnabled || touchpad) return
          movePendingRef.current = toRemote(event)
          if (moveRafRef.current === null) moveRafRef.current = requestAnimationFrame(flushMove)
        }}
        onWheel={event => {
          if (event.ctrlKey || event.metaKey) return
          // 放大状态下滚轮用于平移本地画面，不再转发给远端
          // [EN] While zoomed, wheel pans the local view instead of scrolling the remote side
          if (zoom > 1 && !touchpad) return
          if (!session.inputEnabled) return
          if (touchpad) {
            onTpWheel(event)
            return
          }
          sendWheelSteps(event.deltaX, event.deltaY, toRemote(event))
        }}
        onContextMenu={event => {
          event.preventDefault()
          if (touchpad) onTpContextMenu(event)
        }}
        onPointerDown={event => {
          if (touchpad) onTpPointerDown(event)
        }}
        onPointerMove={event => {
          if (touchpad) onTpPointerMove(event)
        }}
        onPointerUp={event => {
          if (touchpad) onTpPointerUp(event)
        }}
        onPointerCancel={() => {
          if (touchpad) onTpPointerCancel()
        }}
      >
        <div
          className="relative inline-flex max-w-full"
          style={zoom > 1 ? { width: `${zoom * 100}%`, maxWidth: 'none', flexShrink: 0 } : undefined}
        >
          <img
            ref={imgRef}
            alt="远程桌面"
            decoding="async"
            draggable={false}
            style={zoom > 1 ? { width: '100%', maxWidth: 'none', maxHeight: 'none' } : undefined}
            onError={() => setInfo(prev => ({ ...prev, hint: '画面解码失败，请强制刷新页面（Cmd/Ctrl+Shift+R）' }))}
          />
          {touchpad ? (
            <div
              className="rg-virtual-cursor pointer-events-none absolute z-10 h-4 w-4 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-primary bg-primary/30 shadow-[0_0_0_2px_rgba(0,0,0,0.45)]"
              style={{
                left: `${(virtualCursor.x / Math.max(1, dimsRef.current.width)) * 100}%`,
                top: `${(virtualCursor.y / Math.max(1, dimsRef.current.height)) * 100}%`,
              }}
            />
          ) : null}
        </div>
        {info.seq > 0 ? (
          <div className={`rg-screen-stats ${stalled ? 'is-stalled' : ''}`}>
            <span className="rg-live-dot" />
            <span>{stalled ? 'SYNC' : 'LIVE'}</span>
            <span>
              {info.width}×{info.height}
            </span>
            {zoom > 1 ? <span>{Math.round(zoom * 100)}%</span> : null}
            {stalled ? (
              <span className="rg-stall-text">画面同步中</span>
            ) : (
              <>
                {telemetry.fps > 0 ? <span>{telemetry.fps} FPS</span> : null}
                {telemetry.kbps > 0 ? <span>{telemetry.kbps} KB/s</span> : null}
              </>
            )}
          </div>
        ) : null}
        {info.seq === 0 && info.hint === '等待画面…' ? (
          <div className="rg-screen-loading">
            <span className="rg-spinner" />
            <span>正在连接远程画面…</span>
          </div>
        ) : null}
        <div className="rg-screen-watermark">
          <span className="rg-live-dot" />
          {session.requestedBy || '操作员'} 正在远控
        </div>
        <div className="rg-screen-hint">{info.hint}</div>
      </div>
      {showKeyboard ? (
        <div className="rg-vkeyboard mt-3 rounded-xl border border-border bg-card p-3">
          <div className="mb-2 flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-[11px] font-medium text-muted-fg">组合键</span>
            {VK_COMBOS.map(combo => (
              <button
                key={combo.label}
                type="button"
                className="rounded-md border border-border bg-muted/30 px-2 py-1 text-[11px] text-muted-fg transition hover:bg-muted/60 hover:text-foreground"
                onClick={() => sendVirtualKey(combo.key, undefined, combo.mods)}
              >
                {combo.label}
              </button>
            ))}
            <span className="ml-auto text-[11px] text-subtle">
              修饰键：
              {stickyMods === 0
                ? '无'
                : [
                    stickyMods & 1 ? 'Shift' : '',
                    stickyMods & 2 ? 'Ctrl' : '',
                    stickyMods & 4 ? 'Alt' : '',
                    stickyMods & 8 ? 'Cmd' : '',
                  ]
                    .filter(Boolean)
                    .join(' + ')}
            </span>
          </div>
          {VK_ROWS.map((row, rowIndex) => (
            <div key={rowIndex} className="mb-1.5 flex gap-1.5 last:mb-0">
              {row.map((keyDef, keyIndex) => {
                const active = keyDef.kind === 'mod' && (stickyMods & keyDef.bit) !== 0
                const tone = active
                  ? 'border-primary bg-primary/20 text-primary'
                  : 'border-border bg-muted/30 text-foreground hover:bg-muted/60'
                return (
                  <button
                    key={`${rowIndex}-${keyIndex}`}
                    type="button"
                    className={`rg-vkey h-8 min-w-0 rounded-md border px-1 text-xs transition active:scale-95 ${tone}`}
                    style={{ flexGrow: keyDef.wide ? 2 : 1, flexBasis: 0 }}
                    onClick={() => {
                      if (keyDef.kind === 'mod') toggleStickyMod(keyDef.bit)
                      else if (keyDef.kind === 'key') sendVirtualKey(keyDef.key)
                      else sendVirtualKey(keyDef.text, keyDef.text)
                    }}
                  >
                    {keyDef.label}
                  </button>
                )
              })}
            </div>
          ))}
        </div>
      ) : null}
      <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-muted-fg">
        <span>
          {touchpad
            ? '触控板模式：移动鼠标控制远端光标，单击左键，右键菜单，滚轮滚动'
            : '点击画面获取键盘焦点'}
        </span>
        <span>·</span>
        <span>{session.inputEnabled ? '键鼠可用' : '只读模式'}</span>
        {showKeyboard ? (
          <>
            <span>·</span>
            <span>虚拟键盘已展开</span>
          </>
        ) : null}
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
  const [remoteRunning, setRemoteRunning] = useState(false)
  const [remoteStarting, setRemoteStarting] = useState(false)
  const [localRunning, setLocalRunning] = useState(false)
  const [localStarting, setLocalStarting] = useState(false)
  const [hint, setHint] = useState(kind === 'camera' ? '等待远端画面…' : '等待远端音频…')
  const [localHint, setLocalHint] = useState(kind === 'camera' ? '未发送本机画面' : '未开启对讲')
  const [stats, setStats] = useState({ seq: 0, bytes: 0, width: 0, height: 0, rms: 0 })
  const [localStats, setLocalStats] = useState({ frames: 0, bytes: 0, rms: 0 })
  const seqRef = useRef(0)
  const bytesRef = useRef(0)
  const audioCtxRef = useRef<AudioContext | null>(null)
  const nextPlayRef = useRef(0)
  const imgRef = useRef<HTMLImageElement>(null)
  const videoRef = useRef<HTMLVideoElement>(null)
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const remoteRunningRef = useRef(false)
  const localRunningRef = useRef(false)
  const localStreamRef = useRef<MediaStream | null>(null)
  const localTimerRef = useRef<number | null>(null)
  const localAudioCtxRef = useRef<AudioContext | null>(null)
  const localProcessorRef = useRef<ScriptProcessorNode | null>(null)
  const localBufferRef = useRef<number[]>([])
  const localPhaseRef = useRef(0)
  const localRmsRef = useRef(0)
  const localSendingRef = useRef(false)
  const localBytesRef = useRef(0)
  const localFramesRef = useRef(0)
  remoteRunningRef.current = remoteRunning
  localRunningRef.current = localRunning

  const stopRemote = useCallback(async () => {
    try {
      await api.stopMedia(session.sessionId, kind)
    } catch {
      /* 停止失败不阻塞 */
    }
    setRemoteRunning(false)
    remoteRunningRef.current = false
    if (kind === 'mic') {
      try {
        await audioCtxRef.current?.close()
      } catch {
        /* ignore */
      }
      audioCtxRef.current = null
    }
  }, [kind, session.sessionId])

  const stopLocal = useCallback(async () => {
    if (localTimerRef.current !== null) {
      window.clearInterval(localTimerRef.current)
      localTimerRef.current = null
    }
    try {
      localProcessorRef.current?.disconnect()
    } catch {
      /* ignore */
    }
    localProcessorRef.current = null
    try {
      await localAudioCtxRef.current?.close()
    } catch {
      /* ignore */
    }
    localAudioCtxRef.current = null
    localBufferRef.current = []
    localPhaseRef.current = 0
    localRmsRef.current = 0
    localSendingRef.current = false
    localStreamRef.current?.getTracks().forEach(track => track.stop())
    localStreamRef.current = null
    if (videoRef.current) videoRef.current.srcObject = null
    try {
      await api.stopMedia(session.sessionId, kind === 'camera' ? 'operator_camera' : 'operator_mic')
    } catch {
      /* 停止失败不阻塞 */
    }
    setLocalRunning(false)
    localRunningRef.current = false
    setLocalHint(kind === 'camera' ? '未发送本机画面' : '未开启对讲')
  }, [kind, session.sessionId])

  useEffect(() => {
    if (kind === 'camera') mediaRef.current.camera = remoteRunning || localRunning
    else mediaRef.current.mic = remoteRunning || localRunning
    mediaRef.current.stop = async (target: 'camera' | 'mic') => {
      if (target !== kind) return
      await Promise.all([stopRemote(), stopLocal()])
    }
  }, [kind, remoteRunning, localRunning, stopRemote, stopLocal, mediaRef])

  useEffect(() => {
    if (!remoteRunning) return
    let alive = true
    let inFlight = false
    const poll = async () => {
      if (!alive || inFlight) return
      inFlight = true
      try {
        // 音频队列可能积压多块，逐块排空保证连续播放；摄像头只取最新帧
        // [EN] Drain queued audio chunks for continuous playback; camera only needs the latest frame
        for (let round = 0; round < 40; round += 1) {
          const chunk = await api.getMedia(session.sessionId, kind, seqRef.current)
          if (!alive) return
          if (chunk.error) {
            setHint(chunk.error)
            break
          }
          const seq = toNumber(chunk.seq)
          if (!(seq > seqRef.current && chunk.data)) break
          seqRef.current = seq
          if (kind === 'camera') {
            if (imgRef.current) imgRef.current.src = `data:${chunk.mime || 'image/jpeg'};base64,${chunk.data}`
            setHint(`帧 ${seq} · ${chunk.width || 0}×${chunk.height || 0}`)
            setStats(prev => ({ ...prev, seq, width: chunk.width || 0, height: chunk.height || 0 }))
            break
          }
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
      } catch (error) {
        if (alive) setHint(error instanceof Error ? error.message : '媒体读取失败')
      } finally {
        inFlight = false
      }
    }
    void poll()
    const timer = setInterval(poll, kind === 'camera' ? 180 : 150)
    return () => {
      alive = false
      clearInterval(timer)
    }
  }, [kind, remoteRunning, session.sessionId])

  useEffect(() => {
    return () => {
      if (remoteRunningRef.current) void api.stopMedia(session.sessionId, kind).catch(() => {})
      if (kind === 'mic') void audioCtxRef.current?.close().catch(() => {})
      if (localTimerRef.current !== null) window.clearInterval(localTimerRef.current)
      try {
        localProcessorRef.current?.disconnect()
      } catch {
        /* ignore */
      }
      void localAudioCtxRef.current?.close().catch(() => {})
      localStreamRef.current?.getTracks().forEach(track => track.stop())
      if (localRunningRef.current) {
        void api
          .stopMedia(session.sessionId, kind === 'camera' ? 'operator_camera' : 'operator_mic')
          .catch(() => {})
      }
    }
  }, [kind, session.sessionId])

  const startRemote = async () => {
    setRemoteStarting(true)
    // 在用户手势内创建并恢复 AudioContext，避免浏览器自动播放策略挂起音频
    // [EN] Create and resume AudioContext inside the user gesture to bypass autoplay suspension
    if (kind === 'mic') {
      const Ctor =
        window.AudioContext ||
        (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
      if (Ctor) {
        if (!audioCtxRef.current) audioCtxRef.current = new Ctor()
        void audioCtxRef.current.resume().catch(() => {})
      }
    }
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
      setRemoteRunning(true)
      remoteRunningRef.current = true
      setHint('采集中…')
      toast.success(kind === 'camera' ? '远端摄像头已启动' : '远端麦克风已启动')
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '媒体启动失败')
    } finally {
      setRemoteStarting(false)
    }
  }

  const stopRemoteAndReset = async () => {
    await stopRemote()
    setHint('已停止')
  }

  const sendCameraFrame = useCallback(async () => {
    if (!localRunningRef.current || kind !== 'camera' || localSendingRef.current) return
    const video = videoRef.current
    if (!video || video.videoWidth === 0) return
    const scale = Math.min(1, 640 / video.videoWidth)
    const width = Math.max(1, Math.round(video.videoWidth * scale))
    const height = Math.max(1, Math.round(video.videoHeight * scale))
    if (!canvasRef.current) canvasRef.current = document.createElement('canvas')
    const canvas = canvasRef.current
    canvas.width = width
    canvas.height = height
    const ctx = canvas.getContext('2d')
    if (!ctx) return
    ctx.drawImage(video, 0, 0, width, height)
    const base64 = canvas.toDataURL('image/jpeg', 0.7).split(',')[1] || ''
    if (!base64) return
    localSendingRef.current = true
    try {
      await api.sendMedia(session.sessionId, 'operator_camera', base64, width, height, 'image/jpeg')
      localFramesRef.current += 1
      localBytesRef.current += Math.floor((base64.length * 3) / 4)
      setLocalStats({ frames: localFramesRef.current, bytes: localBytesRef.current, rms: 0 })
      setLocalHint(`发送中 · ${width}×${height} · 已发 ${localFramesRef.current} 帧`)
    } catch (error) {
      setLocalHint(error instanceof Error ? error.message : '画面发送失败')
    } finally {
      localSendingRef.current = false
    }
  }, [kind, session.sessionId])

  const flushMicChunk = useCallback(async () => {
    if (!localRunningRef.current || kind !== 'mic' || localSendingRef.current) return
    const samples = localBufferRef.current
    if (samples.length < 800) return
    const chunk = samples.splice(0, samples.length)
    const pcm = new Uint8Array(chunk.length * 2)
    for (let i = 0; i < chunk.length; i += 1) {
      const sample = Math.max(-1, Math.min(1, chunk[i]))
      const value = Math.round(sample < 0 ? sample * 32768 : sample * 32767)
      pcm[i * 2] = value & 0xff
      pcm[i * 2 + 1] = (value >> 8) & 0xff
    }
    localSendingRef.current = true
    try {
      await api.sendMedia(session.sessionId, 'operator_mic', bytesToB64(pcm), 0, 0, 'audio/pcm')
      localBytesRef.current += pcm.length
      localFramesRef.current += 1
      setLocalStats({
        frames: localFramesRef.current,
        bytes: localBytesRef.current,
        rms: localRmsRef.current,
      })
      setLocalHint(`对讲中 · 已发送 ${formatBytes(localBytesRef.current)}`)
    } catch (error) {
      setLocalHint(error instanceof Error ? error.message : '音频发送失败')
    } finally {
      localSendingRef.current = false
    }
  }, [kind, session.sessionId])

  const startLocal = async () => {
    if (!navigator.mediaDevices?.getUserMedia) {
      toast.error('当前浏览器不支持本地音视频采集，请使用 HTTPS 或 localhost')
      return
    }
    setLocalStarting(true)
    const localKind = kind === 'camera' ? 'operator_camera' : 'operator_mic'
    try {
      const result = await api.startMedia(session.sessionId, localKind, kind === 'camera' ? 2 : 0)
      if (!result.success) {
        toast.error(result.error || '远端未准备好接收媒体')
        setLocalHint(result.error || '启动失败')
        return
      }
      const stream = await navigator.mediaDevices.getUserMedia(
        kind === 'camera'
          ? { video: { width: { ideal: 640 }, height: { ideal: 480 }, facingMode: 'user' }, audio: false }
          : {
              audio: {
                channelCount: 1,
                echoCancellation: true,
                noiseSuppression: true,
                autoGainControl: true,
              },
              video: false,
            },
      )
      localStreamRef.current = stream
      localFramesRef.current = 0
      localBytesRef.current = 0
      localRmsRef.current = 0
      localBufferRef.current = []
      localPhaseRef.current = 0
      setLocalStats({ frames: 0, bytes: 0, rms: 0 })
      if (kind === 'camera') {
        const video = videoRef.current
        if (video) {
          video.srcObject = stream
          video.muted = true
          await video.play().catch(() => {})
        }
        localRunningRef.current = true
        setLocalRunning(true)
        setLocalHint('发送本机画面中…')
        localTimerRef.current = window.setInterval(() => {
          void sendCameraFrame()
        }, 500)
        void sendCameraFrame()
      } else {
        const Ctor =
          window.AudioContext ||
          (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
        if (!Ctor) throw new Error('当前浏览器不支持音频采集')
        const ctx = new Ctor()
        localAudioCtxRef.current = ctx
        const source = ctx.createMediaStreamSource(stream)
        const processor = ctx.createScriptProcessor(4096, 1, 1)
        localProcessorRef.current = processor
        const ratio = ctx.sampleRate / 16000
        processor.onaudioprocess = event => {
          if (!localRunningRef.current) return
          const input = event.inputBuffer.getChannelData(0)
          let sum = 0
          for (let i = 0; i < input.length; i += 1) sum += input[i] * input[i]
          localRmsRef.current = Math.sqrt(sum / Math.max(1, input.length))
          const out = localBufferRef.current
          let phase = localPhaseRef.current
          while (phase < input.length) {
            const index = Math.floor(phase)
            const frac = phase - index
            const next = input[Math.min(input.length - 1, index + 1)]
            out.push(input[index] * (1 - frac) + next * frac)
            phase += ratio
          }
          localPhaseRef.current = phase - input.length
          if (out.length > 32000) out.splice(0, out.length - 32000)
        }
        source.connect(processor)
        processor.connect(ctx.destination)
        localRunningRef.current = true
        setLocalRunning(true)
        setLocalHint('对讲中 · 16kHz 单声道 PCM')
        localTimerRef.current = window.setInterval(() => {
          void flushMicChunk()
        }, 200)
      }
      toast.success(kind === 'camera' ? '本机摄像头已开始发送' : '麦克风对讲已开启')
    } catch (error) {
      if (localTimerRef.current !== null) {
        window.clearInterval(localTimerRef.current)
        localTimerRef.current = null
      }
      try {
        localProcessorRef.current?.disconnect()
      } catch {
        /* ignore */
      }
      localProcessorRef.current = null
      void localAudioCtxRef.current?.close().catch(() => {})
      localAudioCtxRef.current = null
      localStreamRef.current?.getTracks().forEach(track => track.stop())
      localStreamRef.current = null
      if (videoRef.current) videoRef.current.srcObject = null
      localRunningRef.current = false
      setLocalRunning(false)
      void api.stopMedia(session.sessionId, localKind).catch(() => {})
      toast.error(error instanceof Error ? error.message : '本地采集启动失败')
    } finally {
      setLocalStarting(false)
    }
  }

  const wave = ['▁▃▅▇', '▃▅▇▅', '▅▇▅▃', '▇▅▃▁'][stats.seq % 4]
  const localWave = ['▁▃▅▇', '▃▅▇▅', '▅▇▅▃', '▇▅▃▁'][localStats.frames % 4]

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <section className="rounded-xl border border-border bg-card p-4">
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <div className="mr-auto">
            <div className="text-sm font-semibold">远端{kind === 'camera' ? '摄像头' : '麦克风'}</div>
            <div className="text-xs text-subtle">
              {kind === 'camera' ? 'Agent → 操作端 · 画面回传' : 'Agent → 操作端 · 实时收听'}
            </div>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={remoteStarting || remoteRunning}
            onClick={() => void startRemote()}
          >
            <IconPlayerPlay size={14} />
            {remoteStarting ? '启动中…' : remoteRunning ? '采集中' : '开始'}
          </button>
          <button
            type="button"
            className="btn btn-sm btn-danger"
            disabled={!remoteRunning}
            onClick={() => void stopRemoteAndReset()}
          >
            <IconPlayerStop size={14} /> 停止
          </button>
        </div>
        <div className="mb-3 flex items-center gap-2">
          <span className="badge badge-muted">
            <span className={`status-dot ${remoteRunning ? 'is-online' : 'is-offline'}`} />
            {remoteRunning ? '接收中' : '未开始'}
          </span>
          <span className="text-xs text-subtle">{hint}</span>
        </div>
        {kind === 'camera' ? (
          <div className="rg-media-stage">
            <img ref={imgRef} alt="远端摄像头画面" />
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
      </section>

      <section className="rounded-xl border border-border bg-card p-4">
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <div className="mr-auto">
            <div className="text-sm font-semibold">操作端{kind === 'camera' ? '摄像头' : '麦克风'}</div>
            <div className="text-xs text-subtle">
              {kind === 'camera' ? '操作端 → Agent · 发送本机画面' : '操作端 → Agent · 语音对讲'}
            </div>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={localStarting || localRunning}
            onClick={() => void startLocal()}
          >
            <IconPlayerPlay size={14} />
            {localStarting ? '启动中…' : localRunning ? '发送中' : kind === 'camera' ? '发送画面' : '开始对讲'}
          </button>
          <button
            type="button"
            className="btn btn-sm btn-danger"
            disabled={!localRunning}
            onClick={() => void stopLocal()}
          >
            <IconPlayerStop size={14} /> 停止
          </button>
        </div>
        <div className="mb-3 flex items-center gap-2">
          <span className="badge badge-muted">
            <span className={`status-dot ${localRunning ? 'is-online' : 'is-offline'}`} />
            {localRunning ? '发送中' : '未开始'}
          </span>
          <span className="text-xs text-subtle">{localHint}</span>
        </div>
        {kind === 'camera' ? (
          <div className="rg-media-stage">
            <video
              ref={videoRef}
              muted
              playsInline
              className="max-h-full max-w-full rounded-lg object-contain"
            />
            <div className="rg-screen-hint">{localHint}</div>
          </div>
        ) : (
          <>
            <div className="rg-media-stage flex-col gap-4">
              <div className="text-5xl tracking-[6px] text-primary">{localWave}</div>
              <div className="text-xs text-muted-fg">{localHint}</div>
            </div>
            <div className="rg-meter mt-3">
              <i style={{ width: `${Math.min(100, localStats.rms * 180)}%` }} />
            </div>
            <div className="mt-2 flex items-center justify-between text-xs text-muted-fg">
              <span>
                已发送 {formatBytes(localStats.bytes)} · 分片 {localStats.frames}
              </span>
              <span>本机麦克风 → 远端扬声器</span>
            </div>
          </>
        )}
        {kind === 'mic' ? (
          <div className="mt-2 text-[11px] text-subtle">
            建议佩戴耳机，避免远端扬声器声音被本机麦克风再次采集产生回声
          </div>
        ) : null}
      </section>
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
    if (ctx.state === 'suspended') void ctx.resume().catch(() => {})
    const source = ctx.createBufferSource()
    source.buffer = buffer
    source.connect(ctx.destination)
    const startAt = Math.max(ctx.currentTime + 0.02, nextPlayRef.current || 0)
    source.start(startAt)
    nextPlayRef.current = startAt + buffer.duration
  } catch {
    /* 音频播放失败不影响采集 */
  }
}

export { b64ToText }
