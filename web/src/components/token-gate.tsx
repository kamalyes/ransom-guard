import { useEffect, useState, type ReactNode } from 'react'
import { IconKey, IconLock, IconShieldCheck } from '@tabler/icons-react'
import { toast } from 'sonner'
import { ApiError, api, tokenStore } from '@/lib/api'

/**
 * 访问令牌门：兼容 Control 的 Open / LegacyToken / RBAC 三种鉴权模式
 * 未登录时先展示令牌输入，校验通过后写入 localStorage 并由后续请求自动携带
 */
export function TokenGate({ children }: { children: ReactNode }) {
  const [checking, setChecking] = useState(true)
  const [required, setRequired] = useState(false)
  const [token, setToken] = useState(tokenStore.get())
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')

  const verify = async (candidate?: string) => {
    if (candidate !== undefined) tokenStore.set(candidate)
    try {
      await api.overview()
      setRequired(false)
      setError('')
      return true
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setRequired(true)
      } else {
        setError(err instanceof Error ? err.message : '无法连接 Control 服务')
        setRequired(true)
      }
      return false
    }
  }

  useEffect(() => {
    let alive = true
    void verify().finally(() => {
      if (alive) setChecking(false)
    })
    const onUnauthorized = () => setRequired(true)
    window.addEventListener('rg:unauthorized', onUnauthorized)
    return () => {
      alive = false
      window.removeEventListener('rg:unauthorized', onUnauthorized)
    }
  }, [])

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    const value = token.trim()
    if (!value) {
      setError('请输入访问令牌')
      return
    }
    setSubmitting(true)
    setError('')
    const ok = await verify(value)
    setSubmitting(false)
    if (ok) {
      toast.success('验证通过，正在进入控制台')
      window.location.reload()
    } else {
      setError('令牌无效或服务不可达')
    }
  }

  if (checking) {
    return (
      <div className="flex h-screen items-center justify-center bg-app text-sm text-muted-fg">
        正在连接 Control 控制台…
      </div>
    )
  }

  if (!required) return <>{children}</>

  return (
    <div className="fixed inset-0 z-[999] flex items-center justify-center bg-app p-4">
      <form
        onSubmit={submit}
        className="w-[min(440px,94vw)] rounded-2xl border border-border bg-card p-7 shadow-xl"
      >
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-primary/12 text-primary">
            <IconShieldCheck size={22} />
          </div>
          <div>
            <h2 className="text-base font-semibold tracking-tight">Ransom Guard 云控制台</h2>
            <p className="text-xs text-muted-fg">Master · Control · Agent 统一远程运维</p>
          </div>
        </div>
        <label className="mt-6 block text-xs font-medium text-muted-fg">访问令牌</label>
        <div className="mt-1.5 flex items-center gap-2 rounded-xl border border-border bg-background px-3 focus-within:border-primary">
          <IconKey size={16} className="shrink-0 text-muted-fg" />
          <input
            type="password"
            autoFocus
            value={token}
            onChange={event => setToken(event.target.value)}
            placeholder="粘贴 Bearer Token，开放模式可留空"
            className="h-10 w-full bg-transparent text-sm outline-none"
          />
        </div>
        {error ? (
          <p className="mt-2 flex items-center gap-1.5 text-xs text-danger">
            <IconLock size={13} /> {error}
          </p>
        ) : null}
        <button
          type="submit"
          disabled={submitting}
          className="mt-5 h-10 w-full rounded-xl bg-primary text-sm font-medium text-primary-fg transition hover:opacity-90 disabled:opacity-60"
        >
          {submitting ? '验证中…' : '进入控制台'}
        </button>
        <p className="mt-3 text-center text-[11px] text-subtle">
          令牌仅保存在当前浏览器 localStorage，不会离开本机
        </p>
      </form>
    </div>
  )
}
