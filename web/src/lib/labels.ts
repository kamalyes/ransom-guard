export type BadgeTone = 'good' | 'info' | 'warn' | 'bad' | 'muted'

const TONE_CLASS: Record<BadgeTone, string> = {
  good: 'badge badge-good',
  info: 'badge badge-info',
  warn: 'badge badge-warn',
  bad: 'badge badge-bad',
  muted: 'badge badge-muted',
}

export function badgeClass(tone: BadgeTone): string {
  return TONE_CLASS[tone] ?? TONE_CLASS.muted
}

export function toneOf(value: string | undefined | null): BadgeTone {
  const match = /badge-(good|info|warn|bad|muted)/.exec(value || '')
  return (match?.[1] as BadgeTone) ?? 'muted'
}
