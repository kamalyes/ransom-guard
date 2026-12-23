import { useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { IconCopy, IconKey, IconRefresh, IconShieldLock } from '@tabler/icons-react'
import { toast } from 'sonner'
import { Drawer } from '@/components/drawer'
import { Select } from '@/components/select'
import { api, type RemoteAccessCredential } from '@/lib/api'
import { fmtUnix } from '@/lib/display'
import { toNumber } from '@/lib/format'

export function AccessDrawer({
  open,
  agentId,
  hostname,
  onClose,
}: {
  open: boolean
  agentId: string
  hostname: string
  onClose: () => void
}) {
  const queryClient = useQueryClient()
  const [credential, setCredential] = useState<RemoteAccessCredential | null>(null)
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [enabled, setEnabled] = useState('true')
  const [password, setPassword] = useState('')
  const [ttl, setTtl] = useState('86400')
  const [oneTime, setOneTime] = useState('false')
  const [plain, setPlain] = useState('')

  useEffect(() => {
    if (!open || !agentId) return
    let alive = true
    setLoading(true)
    setPlain('')
    setPassword('')
    void api
      .getAccess(agentId)
      .then(result => {
        if (!alive) return
        setCredential(result)
        setEnabled(result.enabled ? 'true' : 'false')
        setOneTime(result.oneTime ? 'true' : 'false')
        const remaining = toNumber(result.expiresAtUnix) - Math.floor(Date.now() / 1000)
        setTtl(remaining <= 0 ? '0' : remaining <= 3600 ? '3600' : remaining <= 86400 ? '86400' : '604800')
      })
      .catch(error => {
        if (alive) toast.error(error instanceof Error ? error.message : '读取访问密钥失败')
      })
      .finally(() => {
        if (alive) setLoading(false)
      })
    return () => {
      alive = false
    }
  }, [open, agentId])

  const save = async () => {
    setSaving(true)
    try {
      const value = password.trim()
      const result = await api.setAccess(agentId, {
        enabled: enabled === 'true',
        password: value,
        rotate: !value,
        ttlSecs: Number(ttl),
        oneTime: oneTime === 'true',
      })
      setCredential(result)
      setPlain(result.plainPassword || '')
      setPassword('')
      toast.success('访问密钥已保存')
      void queryClient.invalidateQueries({ queryKey: ['devices'] })
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '保存访问密钥失败')
    } finally {
      setSaving(false)
    }
  }

  const copy = (value: string) => {
    void navigator.clipboard?.writeText(value).then(
      () => toast.success(`已复制 ${value}`),
      () => toast.error('复制失败'),
    )
  }

  const rotatePassword = async () => {
    setSaving(true)
    try {
      const result = await api.setAccess(agentId, {
        enabled: true,
        password: '',
        rotate: true,
        ttlSecs: Number(ttl),
        oneTime: oneTime === 'true',
      })
      setCredential(result)
      setPlain(result.plainPassword || '')
      setEnabled('true')
      toast.success('已刷新临时密码')
      void queryClient.invalidateQueries({ queryKey: ['devices'] })
    } catch (error) {
      toast.error(error instanceof Error ? error.message : '刷新临时密码失败')
    } finally {
      setSaving(false)
    }
  }

  const copyInvite = () => {
    const code = credential?.deviceCode || deviceCode
    if (!code || !plain) return
    const text = [
      'RansomGuard 远程协助',
      `设备代码：${code}`,
      `临时密码：${plain}`,
      `有效期至：${fmtUnix(credential?.expiresAtUnix)}`,
    ].join('\n')
    void navigator.clipboard?.writeText(text).then(
      () => toast.success('已复制邀请信息'),
      () => toast.error('复制失败'),
    )
  }

  const deviceCode = credential?.deviceCode || ''
  const expired = toNumber(credential?.expiresAtUnix) > 0 && Date.now() / 1000 >= toNumber(credential?.expiresAtUnix)

  return (
    <Drawer
      open={open}
      title={`访问密钥 · ${hostname || agentId}`}
      subtitle="设备代码加访问密码可直接发起远程会话，等价 ToDesk 临时密码体验，所有连接写入审计"
      width={620}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            关闭
          </button>
          <button type="button" className="btn btn-sm btn-primary" disabled={saving || loading} onClick={() => void save()}>
            <IconKey size={14} stroke={1.8} />
            {saving ? '保存中…' : '保存并生成密钥'}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <div className="rounded-xl border border-border bg-muted/25 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-xs text-muted-fg">设备代码</div>
              <button
                type="button"
                className="rg-code mt-1.5 inline-block text-base"
                title="点击复制"
                onClick={() => copy(deviceCode)}
              >
                {deviceCode || '—'} <IconCopy size={12} className="inline" />
              </button>
            </div>
            <div className="text-right">
              <div className="text-xs text-muted-fg">当前状态</div>
              <div className="mt-2">
                {loading ? (
                  <span className="badge badge-muted">读取中…</span>
                ) : !credential?.enabled || !credential?.passwordSet ? (
                  <span className="badge badge-muted">未启用</span>
                ) : expired ? (
                  <span className="badge badge-warn">已过期</span>
                ) : (
                  <span className="badge badge-good">已启用{credential?.oneTime ? ' · 一次性' : ''}</span>
                )}
              </div>
            </div>
          </div>
          {toNumber(credential?.expiresAtUnix) ? (
            <div className="mt-3 text-xs text-muted-fg">
              密码过期时间：{fmtUnix(credential?.expiresAtUnix)}
              {credential?.updatedBy ? ` · 最近设置人 ${credential.updatedBy}` : ''}
            </div>
          ) : null}
          {toNumber(credential?.lastUsedAtUnix) ? (
            <div className="mt-1 text-xs text-subtle">最近使用：{fmtUnix(credential?.lastUsedAtUnix)}</div>
          ) : null}
        </div>

        <div className="grid grid-cols-2 gap-4 max-sm:grid-cols-1">
          <label className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-muted-fg">启用访问密钥直连</span>
            <Select value={enabled} onChange={event => setEnabled(event.target.value)}>
              <option value="true">启用</option>
              <option value="false">停用</option>
            </Select>
          </label>
          <label className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-muted-fg">有效期</span>
            <Select value={ttl} onChange={event => setTtl(event.target.value)}>
              <option value="3600">1 小时</option>
              <option value="86400">24 小时</option>
              <option value="604800">7 天</option>
              <option value="0">永久有效</option>
            </Select>
          </label>
        </div>

        <label className="flex flex-col gap-1.5">
          <span className="text-xs font-medium text-muted-fg">访问密码</span>
          <div className="flex items-center gap-2">
            <input
              className="input h-10 flex-1 font-mono"
              value={password}
              onChange={event => setPassword(event.target.value)}
              placeholder="留空自动生成 8 位临时密码，填写则使用自定义密码"
            />
            <button
              type="button"
              className="btn btn-sm"
              disabled={saving || loading}
              title="重新生成一个临时密码并立即生效"
              onClick={() => void rotatePassword()}
            >
              <IconRefresh size={13} stroke={1.8} className={saving ? 'rg-spin' : undefined} />
              刷新
            </button>
          </div>
          <span className="text-[11px] text-subtle">密码至少 4 位，服务端仅保存加盐哈希，明文只在保存时返回一次</span>
        </label>

        <label className="flex flex-col gap-1.5">
          <span className="text-xs font-medium text-muted-fg">一次性使用</span>
          <Select value={oneTime} onChange={event => setOneTime(event.target.value)}>
            <option value="false">否，可重复使用</option>
            <option value="true">是，使用一次后自动失效</option>
          </Select>
        </label>

        {plain ? (
          <div className="rounded-xl border border-success/35 bg-success/8 p-4">
            <div className="mb-2 flex items-center gap-1.5 text-xs text-success">
              <IconShieldLock size={14} /> 请立即保存访问密码，关闭后不再展示
            </div>
            <button type="button" className="rg-secret w-full" onClick={() => copy(plain)}>
              {plain}
            </button>
            <div className="mt-2 flex items-center justify-center gap-3 text-[11px] text-muted-fg">
              <span>点击密码即可复制</span>
              <button type="button" className="btn btn-xs" onClick={copyInvite}>
                <IconCopy size={12} /> 复制邀请信息
              </button>
            </div>
          </div>
        ) : null}
      </div>
    </Drawer>
  )
}
