import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react'

/** 异步确认弹窗：替代原生 confirm，返回 Promise<boolean> */

export interface ConfirmOptions {
  title?: string
  message: ReactNode
  confirmText?: string
  cancelText?: string
  danger?: boolean
}

type ConfirmFn = (options: ConfirmOptions) => Promise<boolean>

const ConfirmContext = createContext<ConfirmFn>(() => Promise.resolve(false))

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [options, setOptions] = useState<ConfirmOptions | null>(null)
  const resolver = useRef<((result: boolean) => void) | null>(null)
  const focusRef = useRef<HTMLButtonElement>(null)

  const confirm = useCallback<ConfirmFn>(next => {
    setOptions(next)
    return new Promise<boolean>(resolve => {
      resolver.current = resolve
    })
  }, [])

  const settle = useCallback((result: boolean) => {
    resolver.current?.(result)
    resolver.current = null
    setOptions(null)
  }, [])

  useEffect(() => {
    if (!options) return
    const previousFocus = document.activeElement as HTMLElement | null
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') settle(false)
    }
    document.addEventListener('keydown', onKeyDown)
    // 危险操作默认聚焦取消按钮，其余默认聚焦确认按钮，回车即可确认
    const frame = requestAnimationFrame(() => focusRef.current?.focus())
    return () => {
      cancelAnimationFrame(frame)
      document.removeEventListener('keydown', onKeyDown)
      if (previousFocus && typeof previousFocus.focus === 'function') {
        previousFocus.focus({ preventScroll: true })
      }
    }
  }, [options, settle])

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      {options ? (
        <div
          className="modal-mask"
          onClick={event => {
            if (event.target === event.currentTarget) settle(false)
          }}
        >
          <div className="modal" role="dialog" aria-modal="true">
            <div className="modal-head">
              <h3>{options.title ?? '确认操作'}</h3>
              <button type="button" className="btn-remove" onClick={() => settle(false)}>
                ×
              </button>
            </div>
            <div className="modal-body">{options.message}</div>
            <div className="modal-foot">
              <button
                ref={options.danger ? focusRef : undefined}
                type="button"
                className="btn btn-sm"
                onClick={() => settle(false)}
              >
                {options.cancelText ?? '取消'}
              </button>
              <button
                ref={options.danger ? undefined : focusRef}
                type="button"
                className={options.danger ? 'btn btn-sm btn-danger' : 'btn btn-sm btn-primary'}
                onClick={() => settle(true)}
              >
                {options.confirmText ?? '确定'}
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </ConfirmContext.Provider>
  )
}

export function useConfirm(): ConfirmFn {
  return useContext(ConfirmContext)
}
