import type { ComponentProps } from 'react'
import clsx from 'clsx'

export function Table({
  className,
  containerClassName,
  ...props
}: ComponentProps<'table'> & { containerClassName?: string }) {
  return (
    <div className={clsx('relative w-full overflow-x-auto rounded-xl border border-border', containerClassName)}>
      <table className={clsx('w-full caption-bottom text-sm', className)} {...props} />
    </div>
  )
}

export function TableHeader({ className, ...props }: ComponentProps<'thead'>) {
  return <thead className={clsx('[&_tr]:border-b [&_tr]:border-border', className)} {...props} />
}

export function TableBody({ className, ...props }: ComponentProps<'tbody'>) {
  return <tbody className={clsx('[&_tr:last-child]:border-0', className)} {...props} />
}

export function TableRow({ className, ...props }: ComponentProps<'tr'>) {
  return (
    <tr
      className={clsx('border-b border-border/60 transition-colors hover:bg-primary/4', className)}
      {...props}
    />
  )
}

export function TableHead({ className, ...props }: ComponentProps<'th'>) {
  return (
    <th
      className={clsx('h-10 px-3 text-left align-middle text-xs font-medium whitespace-nowrap text-muted-fg', className)}
      {...props}
    />
  )
}

export function TableCell({ className, ...props }: ComponentProps<'td'>) {
  return <td className={clsx('px-3 py-3 align-middle', className)} {...props} />
}
