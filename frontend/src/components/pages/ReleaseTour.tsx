import { useEffect, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  ArrowUpRight,
  Clapperboard,
  Loader2,
  Pause,
  Play,
  SkipBack,
  SkipForward,
} from 'lucide-react'
import { demoAPI } from '@/services/api'
import { useAppStore, type Page } from '@/store/appStore'
import { cn } from '@/lib/utils'

interface Measured {
  stored?: number
  sigma?: number
  correlation?: number
  alerts?: number
  duplicates?: number
}

interface TourStep {
  id: string
  title: string
  page: string
  note: string
  sources?: string[]
  measured: Measured
}

interface ReleaseTour {
  schema: string
  // `false` quando la build non contiene un tour (nessun file nell'immagine).
  available?: boolean
  release: { tag: string; version: string; commit: string; generated_at: string }
  run: {
    service?: string
    stack_version?: string
    base_url?: string
    started_at?: string
    duration_s?: number
  }
  summary: Measured
  steps: TourStep[]
}

// Un passo ogni 9 secondi: il tempo di leggere i numeri e aprire la vista
// indicata. La presentazione non registra nulla, si rigenera a ogni tag.
const STEP_MS = 9000

function metrics(measured: Measured | undefined) {
  return [
    { label: 'events stored', value: measured?.stored ?? 0 },
    { label: 'Sigma matches', value: measured?.sigma ?? 0 },
    { label: 'correlation', value: measured?.correlation ?? 0 },
    { label: 'alerts', value: measured?.alerts ?? 0 },
  ]
}

export default function ReleaseTour() {
  const setCurrentPage = useAppStore((state) => state.setCurrentPage)
  const { data, isLoading, isError, error } = useQuery<ReleaseTour>({
    queryKey: ['release-tour'],
    queryFn: () => demoAPI.tour().then((response) => response.data),
    retry: false,
    staleTime: 5 * 60_000,
  })
  const [index, setIndex] = useState(0)
  const [playing, setPlaying] = useState(true)

  const steps = data?.steps ?? []
  const step = steps[index]
  const summary = useMemo(() => metrics(data?.summary), [data])

  useEffect(() => {
    // L'ultimo passo resta a schermo: il tour si ferma da solo, senza loop che
    // nasconde i numeri appena misurati.
    if (!playing || index >= steps.length - 1) return
    const timer = setTimeout(() => {
      if (index === steps.length - 2) setPlaying(false)
      setIndex(index + 1)
    }, STEP_MS)
    return () => clearTimeout(timer)
  }, [playing, index, steps.length])

  function jump(next: number) {
    setIndex(Math.max(0, Math.min(next, steps.length - 1)))
    setPlaying(false)
  }

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64 gap-2 text-[hsl(var(--muted-foreground))]">
        <Loader2 className="animate-spin" size={18} /> Loading release tour…
      </div>
    )
  }

  if (isError || data?.available === false) {
    const status = (error as { response?: { status?: number } })?.response?.status
    return (
      <div className="space-y-6 animate-slide-in">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-white">
            <Clapperboard className="text-cyan-400" /> Release Tour
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            A self-playing walkthrough of the console, generated from a release tag.
          </p>
        </div>
        <div className="card p-6 space-y-4">
          <p className="text-sm text-white">
            {isError && status !== 404
              ? 'The release tour could not be read.'
              : 'This build has no release tour.'}
          </p>
          <p className="text-sm text-[hsl(var(--muted-foreground))]">
            The tour is a release artifact, not a development fixture: it is produced only
            on a tag, contains the numbers the API actually returned for that release, and
            ships inside the brain image. A working tree build therefore shows nothing here.
          </p>
          <pre className="text-xs bg-[hsl(var(--secondary))] border border-[hsl(var(--border))] rounded p-3 overflow-x-auto">
{`git tag vX.Y.Z
python scripts/demo.py --tag vX.Y.Z   # stack attivo + AEGIS_API_KEY`}
          </pre>
          <p className="text-xs text-[hsl(var(--muted-foreground))]">
            Full setup: <span className="font-mono">docs/DEMO.md</span>.
          </p>
        </div>
      </div>
    )
  }

  if (!data || !step) return null

  const progress = steps.length > 0 ? ((index + 1) / steps.length) * 100 : 0

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-white">
            <Clapperboard className="text-cyan-400" /> Release Tour
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Measured on the running stack, not recorded: every number below is the API
            answer to the SIEM corpus for this release.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="badge border border-cyan-500/30 bg-cyan-500/10 text-cyan-300 font-mono">
            {data.release.tag}
          </span>
          <span className="font-mono text-[hsl(var(--muted-foreground))]">{data.release.commit}</span>
          <span className="text-[hsl(var(--muted-foreground))]">
            {new Date(data.release.generated_at).toLocaleString()} · {data.run.duration_s ?? 0}s
          </span>
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {summary.map((item) => (
          <div className="card p-4" key={item.label}>
            <p className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
              {item.label}
            </p>
            <p className="text-3xl font-bold text-white mt-1">{item.value}</p>
          </div>
        ))}
      </div>

      <div className="card overflow-hidden">
        <div className="h-1 bg-[hsl(var(--secondary))]">
          <div
            className="h-1 bg-cyan-400 transition-all duration-500"
            style={{ width: `${progress}%` }}
          />
        </div>
        <div className="p-6 space-y-5">
          <div className="flex items-center gap-2 text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
            Step {index + 1} / {steps.length}
            <span className="font-mono text-cyan-300">{step.page}</span>
          </div>
          <h2 className="text-xl font-semibold text-white">{step.title}</h2>
          <p className="text-sm text-[hsl(var(--muted-foreground))] max-w-3xl">{step.note}</p>

          <div className="flex flex-wrap gap-2">
            {metrics(step.measured).map((item) => (
              <span
                key={item.label}
                className="inline-flex items-center gap-1.5 rounded border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] px-2 py-1 text-xs"
              >
                <span className="text-white font-semibold">{item.value}</span>
                <span className="text-[hsl(var(--muted-foreground))]">{item.label}</span>
              </span>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              className="btn btn-ghost px-3 py-1.5 border border-[hsl(var(--border))]"
              onClick={() => jump(index - 1)}
              disabled={index === 0}
            >
              <SkipBack size={14} /> Prev
            </button>
            <button
              className={cn(
                'btn px-3 py-1.5',
                playing ? 'btn-ghost border border-[hsl(var(--border))]' : 'btn-primary',
              )}
              onClick={() => setPlaying((value) => !value)}
            >
              {playing ? <Pause size={14} /> : <Play size={14} />}
              {playing ? 'Pause' : 'Play'}
            </button>
            <button
              className="btn btn-ghost px-3 py-1.5 border border-[hsl(var(--border))]"
              onClick={() => jump(index + 1)}
              disabled={index === steps.length - 1}
            >
              Next <SkipForward size={14} />
            </button>
            <button
              className="btn btn-primary px-3 py-1.5 ml-auto"
              onClick={() => setCurrentPage(step.page as Page)}
            >
              Open view <ArrowUpRight size={14} />
            </button>
          </div>
        </div>
      </div>

      <div className="grid md:grid-cols-2 gap-2">
        {steps.map((item, position) => (
          <button
            key={item.id}
            onClick={() => jump(position)}
            className={cn(
              'card p-3 text-left transition-colors hover:border-cyan-500/40',
              position === index && 'border-cyan-500/50 bg-cyan-500/5',
            )}
          >
            <p className="text-xs font-mono text-[hsl(var(--muted-foreground))]">
              {position + 1}. {item.page}
            </p>
            <p className="text-sm text-white truncate">{item.title}</p>
            <p className="text-[11px] text-[hsl(var(--muted-foreground))] mt-0.5">
              {item.measured.stored ?? 0} events · {item.measured.alerts ?? 0} alerts
            </p>
          </button>
        ))}
      </div>
    </div>
  )
}
