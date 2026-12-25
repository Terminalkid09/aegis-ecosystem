/**
 * Shared SOC page states (UI-E2): loading, empty, error/retry,
 * permission-denied and stale/offline must look and sound different.
 * An empty state must never mask an outage.
 */

export function LoadingState({ label = 'Loading…' }: { label?: string }) {
  return (
    <div role="status" aria-live="polite" data-testid="state-loading" className="p-8 text-center text-muted-foreground">
      {label}
    </div>
  )
}

export function EmptyState({
  title,
  hint,
  testId = 'state-empty',
}: {
  title: string
  hint?: string
  testId?: string
}) {
  return (
    <div data-testid={testId} className="p-10 text-center">
      <p className="text-muted-foreground font-semibold">{title}</p>
      {hint ? <p className="mt-1 text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  )
}

export function ErrorState({
  message,
  onRetry,
  testId = 'state-error',
}: {
  message: string
  onRetry?: () => void
  testId?: string
}) {
  return (
    <div
      role="alert"
      data-testid={testId}
      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-500/20 bg-red-500/5 px-3 py-2 text-xs text-red-300"
    >
      <span>{message}</span>
      {onRetry ? (
        <button type="button" onClick={onRetry} className="text-foreground underline underline-offset-2">
          Retry
        </button>
      ) : null}
    </div>
  )
}

export function PermissionDeniedState({ required }: { required: string }) {
  return (
    <div role="alert" data-testid="state-permission-denied" className="rounded-lg border border-amber-500/25 bg-amber-500/5 px-4 py-3 text-sm text-amber-200">
      <p className="font-semibold">Permission denied</p>
      <p className="mt-0.5 text-xs text-amber-200/80">
        This action requires the <code className="font-mono">{required}</code> permission. Your role does not have it.
        The backend enforces the same rule; this message is not a workaround.
      </p>
    </div>
  )
}

export function StaleBanner({ detail }: { detail: string }) {
  return (
    <div role="status" aria-live="polite" data-testid="state-stale" className="rounded-lg border border-[hsl(var(--severity-medium)/0.35)] bg-[hsl(var(--severity-medium)/0.07)] px-3 py-2 text-xs text-[hsl(var(--severity-medium))]">
      {detail}
    </div>
  )
}
