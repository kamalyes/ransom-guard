import { IconAlertTriangle, IconCopy, IconTerminal2 } from '@tabler/icons-react'
import { toast } from 'sonner'
import { Drawer } from '@/components/drawer'
import { DeviceInfoView, parseDeviceInfo } from '@/components/device-info'
import type { CommandTask, ScriptDebugPayload } from '@/lib/api'
import { COMMAND_KIND, COMMAND_STATUS, fmtUnix } from '@/lib/display'

/** 解析脚本执行结果，兼容调试与普通执行两种载荷 */
export function parseScriptPayload(raw?: string): ScriptDebugPayload | null {
  if (!raw) return null
  try {
    const data = JSON.parse(raw) as ScriptDebugPayload
    if (data && typeof data === 'object' && (data.kind === 'run_script' || data.language)) return data
  } catch {
    /* 非脚本结果忽略 */
  }
  return null
}

function Stat({ label, value, tone }: { label: string; value: string; tone?: 'good' | 'bad' }) {
  return (
    <div className="rounded-lg border border-border/70 bg-muted/20 px-3 py-2">
      <div className="text-[11px] text-muted-fg">{label}</div>
      <div
        className={`mt-0.5 font-mono text-[13px] font-semibold ${
          tone === 'good' ? 'text-success' : tone === 'bad' ? 'text-danger' : ''
        }`}
      >
        {value}
      </div>
    </div>
  )
}

function OutputBlock({
  title,
  text,
  tone,
}: {
  title: string
  text: string
  tone?: 'bad'
}) {
  const copy = () => {
    void navigator.clipboard?.writeText(text).then(
      () => toast.success(`已复制 ${title}`),
      () => toast.error('复制失败'),
    )
  }
  return (
    <div>
      <div className="mb-1.5 flex items-center justify-between">
        <span className="text-xs font-semibold text-muted-fg">{title}</span>
        <button type="button" className="btn btn-xs btn-ghost" onClick={copy}>
          <IconCopy size={12} /> 复制
        </button>
      </div>
      <pre
        className={`max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-lg border px-3 py-2.5 font-mono text-[11.5px] leading-relaxed ${
          tone === 'bad'
            ? 'border-danger/30 bg-danger/5 text-danger'
            : 'border-border/70 bg-muted/20 text-foreground'
        }`}
      >
        {text || '（无输出）'}
      </pre>
    </div>
  )
}

export function CommandResultDrawer({
  command,
  open,
  onClose,
}: {
  command: CommandTask | null
  open: boolean
  onClose: () => void
}) {
  const status = command ? COMMAND_STATUS[command.status] || { label: '未知', tone: 'muted' as const } : null
  const payload = parseScriptPayload(command?.result)
  const deviceInfo = payload?.device || parseDeviceInfo(command?.result)
  const kindLabel = command ? COMMAND_KIND[command.kind] || command.kind : ''

  return (
    <Drawer
      open={open}
      title={`执行结果 · ${kindLabel}`}
      subtitle={command ? `${command.commandId} · ${command.agentId}` : ''}
      width={820}
      onClose={onClose}
      footer={
        <button type="button" className="btn btn-sm ml-auto" onClick={onClose}>
          关闭
        </button>
      }
    >
      {command ? (
        <div className="flex flex-col gap-4">
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <Stat label="状态" value={status?.label || '未知'} />
            <Stat label="申请 / 审批" value={`${command.requestedBy || '—'} / ${command.approvedBy || '—'}`} />
            <Stat label="创建时间" value={command.createdAtUnix ? fmtUnix(command.createdAtUnix) : '—'} />
            <Stat
              label="完成时间"
              value={command.completedAtUnix ? fmtUnix(command.completedAtUnix) : '—'}
            />
          </div>

          {command.reason ? (
            <div className="rounded-lg border border-border/70 bg-muted/20 px-3 py-2 text-xs text-muted-fg">
              理由：{command.reason}
            </div>
          ) : null}

          {command.error ? (
            <div className="flex items-start gap-2 rounded-lg border border-danger/30 bg-danger/[0.06] px-3 py-2.5 text-xs text-danger">
              <IconAlertTriangle size={14} className="mt-0.5 shrink-0" />
              <span className="break-words">{command.error}</span>
            </div>
          ) : null}

          {payload ? (
            <>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                <Stat
                  label="退出码"
                  value={payload.exit_code === null || payload.exit_code === undefined ? '—' : String(payload.exit_code)}
                  tone={payload.exit_code === 0 && !payload.timed_out ? 'good' : 'bad'}
                />
                <Stat
                  label="耗时"
                  value={payload.duration_ms !== undefined ? `${payload.duration_ms} ms` : '—'}
                />
                <Stat
                  label="运行时"
                  value={payload.runtime_version || payload.runtime || payload.language || '—'}
                />
                <Stat
                  label="模式"
                  value={payload.timed_out ? '超时终止' : payload.debug ? '调试模式' : '普通执行'}
                  tone={payload.timed_out ? 'bad' : undefined}
                />
              </div>
              {payload.args && payload.args.length > 0 ? (
                <div className="text-xs text-muted-fg">
                  参数：<span className="font-mono">{payload.args.join(' ')}</span>
                </div>
              ) : null}
              <OutputBlock title="标准输出 stdout" text={payload.stdout || ''} />
              <OutputBlock title="标准错误 stderr" text={payload.stderr || ''} tone={payload.stderr ? 'bad' : undefined} />
            </>
          ) : command.result ? (
            <div>
              <div className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold text-muted-fg">
                <IconTerminal2 size={13} /> 原始输出
              </div>
              <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-border/70 bg-muted/20 px-3 py-2.5 font-mono text-[11.5px] leading-relaxed">
                {command.result}
              </pre>
            </div>
          ) : null}

          {deviceInfo ? (
            <div className="rounded-xl border border-border/80 bg-card p-3.5">
              <div className="mb-3 text-[13px] font-semibold">设备信息</div>
              <DeviceInfoView info={deviceInfo} />
            </div>
          ) : null}
        </div>
      ) : null}
    </Drawer>
  )
}
