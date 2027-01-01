import { useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Rocket, KeyRound, Package, ClipboardCopy, RefreshCcw, Play, Ban, CheckCircle2, XCircle, Clock, Server, HelpCircle } from 'lucide-react'
import { deployAPI } from '@/services/api'
import { useAppStore } from '@/store/appStore'
import { PermissionGate } from '@/components/common/PermissionGate'
import { cn } from '@/lib/utils'
import { useRovingList } from '@/hooks/useRovingList'

function copyText(t: string, done?: () => void) {
  navigator.clipboard.writeText(t).then(() => done?.()).catch(() => {
    const ta = document.createElement('textarea')
    ta.value = t
    document.body.appendChild(ta)
    ta.select()
    try { document.execCommand('copy') } catch {}
    document.body.removeChild(ta)
    done?.()
  })
}

export default function DeployManager() {
  const qc = useQueryClient()
  const { setCurrentPage } = useAppStore()

  // Token Form
  const [tokenLabel, setTokenLabel] = useState('')
  const [tokenMode, setTokenMode] = useState('full')
  const [tokenTargetHost, setTokenTargetHost] = useState('')
  const [lastToken, setLastToken] = useState<any>(null)
  const [copied, setCopied] = useState('')

  // Job Form
  const [agentMode, setAgentMode] = useState('full')
  const [ipText, setIpText] = useState('')

  // OTA Form
  const [otaAgent, setOtaAgent] = useState('')
  const [otaVersion, setOtaVersion] = useState('latest')
  const [otaResult, setOtaResult] = useState<any>(null)

  const [msg, setMsg] = useState('')
  const [confirmRevokeId, setConfirmRevokeId] = useState<number | null>(null)
  const [selectedJobId, setSelectedJobId] = useState<number | null>(null)

  // Queries
  const { data: tokens = [] } = useQuery({ queryKey: ['deploy-tokens'], queryFn: () => deployAPI.listTokens().then(r => r.data.items || []), refetchInterval: 10000 })
  const { data: artifacts = [] } = useQuery({ queryKey: ['deploy-artifacts'], queryFn: () => deployAPI.listArtifacts().then(r => r.data.items || []) })
  const { data: jobs = [] } = useQuery({ queryKey: ['deploy-jobs'], queryFn: () => deployAPI.listJobs().then(r => r.data.items || []), refetchInterval: 5000 })

  // Mutations
  const createTokenMut = useMutation({
    mutationFn: () => deployAPI.createToken({
      label: tokenLabel || undefined,
      agent_type: 'unified',
      agent_mode: tokenMode,
      target_hostname: tokenTargetHost.trim() || undefined,
      dashboard_remote: true,
    }),
    onSuccess: (res) => {
      setLastToken(res.data)
      setTokenLabel('')
      setTokenTargetHost('')
      setMsg('Single-use token created (expires in 15m). Do not commit this.')
      qc.invalidateQueries({ queryKey: ['deploy-tokens'] })
    },
    onError: (e: any) => setMsg(e?.response?.data?.detail || 'Token creation failed.')
  })

  const revokeTokenMut = useMutation({
    mutationFn: (id: number) => deployAPI.revokeToken(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['deploy-tokens'] })
  })

  const createJobMut = useMutation({
    mutationFn: (ips: string[]) => deployAPI.createJob({
      agent_type: 'unified',
      agent_mode: agentMode,
      agent_version: 'latest',
      method_default: 'oneline',
      targets: ips.map(ip => ({ ip_address: ip, method: 'oneline' })),
    }),
    onSuccess: (res, ips) => {
      setMsg(`Job #${res.data.job_id} recorded for ${ips.length} hosts in mode=${agentMode}. Now copy the token one-liner to each target.`)
      qc.invalidateQueries({ queryKey: ['deploy-jobs'] })
    },
    onError: (e: any) => setMsg(e?.response?.data?.detail || 'Job creation failed.')
  })

  const otaMut = useMutation({
    mutationFn: () => deployAPI.pushUpdate(otaAgent.trim(), otaVersion.trim() || 'latest'),
    onSuccess: (r) => {
      setOtaResult(r.data)
      setMsg(r.data.queued
        ? `UPDATE_AGENT accepted by the delivery queue — NOT executed yet (sha ${r.data.command.sha256.slice(0, 12)}…). Waiting for the agent ack.`
        : 'Queue offline — payload signed and ready for manual delivery. Nothing was executed.')
    },
    onError: (e: any) => setMsg(e?.response?.data?.detail || 'OTA Push failed.')
  })

  useEffect(() => {
    try {
      const sel = JSON.parse(localStorage.getItem('aegis-deploy-targets') || '[]')
      if (Array.isArray(sel) && sel.length) {
        // eslint-disable-next-line react-hooks/set-state-in-effect
        setIpText(sel.join('\n'))
        // eslint-disable-next-line react-hooks/set-state-in-effect
        setMsg(`${sel.length} hosts imported from Discovery. Complete form and start rollout.`)
        localStorage.removeItem('aegis-deploy-targets')
      }
    } catch {}
  }, [])

  const handleCreateJob = () => {
    const ips = ipText.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean)
    if (!ips.length) { setMsg('Please enter at least one target IP.'); return }
    setMsg('')
    createJobMut.mutate(ips)
  }

  const { containerRef: jobsRef, getItemProps: jobItemProps } = useRovingList<HTMLTableSectionElement>({
    count: jobs.length,
    onActivate: (index) => {
      const job = jobs[index] as { id?: number } | undefined
      const id = job?.id
      if (typeof id === 'number') setSelectedJobId(current => current === id ? null : id)
    },
    onEscape: () => setSelectedJobId(null),
  })
  const selectedJob = jobs.find((job: { id: number }) => job.id === selectedJobId) as { id: number; status?: string; agent_type?: string; agent_version?: string; results?: Record<string, { status?: string }> } | undefined

  const StatusIcon = ({ s }: { s: string }) => {
    if (s === 'ok') return <CheckCircle2 size={14} className="text-emerald-400" />
    if (s === 'failed') return <XCircle size={14} className="text-red-400" />
    if (s === 'running') return <Clock size={14} className="text-yellow-400 animate-pulse" />
    if (s === 'waiting_approval') return <HelpCircle size={14} className="text-purple-400 animate-pulse" />
    return <Clock size={14} className="text-[hsl(var(--muted-foreground))]" />
  }

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex justify-between items-end">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2"><Rocket className="text-cyan-400" /> Deployment Manager</h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">Manual token-based rollout — one unified agent, no SSH/WinRM credentials</p>
        </div>
      </div>

      {msg && (
        <div role="status" className="rounded-lg border border-cyan-500/20 bg-cyan-500/10 px-4 py-3 text-sm text-cyan-400 animate-fade-in">
          {msg}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Enroll tokens */}
        <div className="card p-5 space-y-4">
          <h3 className="text-xs font-bold uppercase tracking-widest text-[hsl(var(--muted-foreground))] flex items-center gap-2"><KeyRound size={14} /> One-time Enrollment Token</h3>
          <div className="flex gap-2">
            <input value={tokenLabel} onChange={e => setTokenLabel(e.target.value)} placeholder="Label (e.g. office-rollout)" className="input flex-1" aria-label="Enrollment token label" />
            <select value={tokenMode} onChange={e => setTokenMode(e.target.value)} className="input" aria-label="Agent capabilities">
              <option value="full">Unified — sensor + endpoint</option>
              <option value="sensor">Unified — sensor only</option>
              <option value="endpoint">Unified — endpoint only</option>
            </select>
          </div>
          <p className="text-[10px] text-[hsl(var(--muted-foreground))]">One agent and one enrollment. The mode only selects which capabilities start on the host; it does not create a second agent.</p>
          <div className="space-y-1">
            <input value={tokenTargetHost} onChange={e => setTokenTargetHost(e.target.value)} placeholder="Target hostname (re-enrollment only)" className="input w-full" aria-label="Target hostname for re-enrollment" />
            <p className="text-[10px] text-[hsl(var(--muted-foreground))]">Leave empty for a first install. Set it to the existing hostname when replacing an already-enrolled device.</p>
          </div>
          <div className="rounded-lg border border-cyan-500/20 bg-cyan-500/10 p-3 text-xs text-cyan-300">
            The target must reach this Aegis URL to download the signed artifact, enroll and heartbeat. Offline staging is not a deployment.
          </div>
          <PermissionGate perms={['deploy']}>
            <button onClick={() => createTokenMut.mutate()} disabled={createTokenMut.isPending} className="btn btn-primary w-full">
              {createTokenMut.isPending ? 'Generating...' : 'Generate 15m Token'}
            </button>
          </PermissionGate>
          
          {lastToken && (
            <div className="space-y-3 text-xs bg-[hsl(var(--secondary))] p-3 rounded-lg border border-[hsl(var(--border))] animate-fade-in">
              <div className="font-mono text-emerald-400 break-all bg-[hsl(var(--background))] p-2 rounded border border-[hsl(var(--border))]">{lastToken.token}</div>
              <div className="text-[hsl(var(--muted-foreground))]">Mode: <span className="text-foreground font-semibold">{lastToken.agent_mode}</span> · single agent, single use</div>
              <div>
                <p className="text-[hsl(var(--muted-foreground))] uppercase font-semibold mb-1 text-[10px]">Windows PowerShell</p>
                <code className="block rounded bg-[hsl(var(--background))] p-2 font-mono text-cyan-400 break-all border border-[hsl(var(--border))]">{lastToken.oneline_windows}</code>
                <button onClick={() => copyText(lastToken.oneline_windows, () => setCopied('win'))} className="mt-2 text-cyan-400 hover:text-foreground flex items-center gap-1 transition-colors"><ClipboardCopy size={12} /> {copied === 'win' ? 'Copied!' : 'Copy Command'}</button>
              </div>
              <div>
                <p className="text-[hsl(var(--muted-foreground))] uppercase font-semibold mb-1 text-[10px]">Linux Bash</p>
                <code className="block rounded bg-[hsl(var(--background))] p-2 font-mono text-cyan-400 break-all border border-[hsl(var(--border))]">{lastToken.oneline_linux}</code>
                <button onClick={() => copyText(lastToken.oneline_linux, () => setCopied('lin'))} className="mt-2 text-cyan-400 hover:text-foreground flex items-center gap-1 transition-colors"><ClipboardCopy size={12} /> {copied === 'lin' ? 'Copied!' : 'Copy Command'}</button>
              </div>
            </div>
          )}

          <div className="space-y-2 max-h-48 overflow-y-auto pt-2">
            {tokens.map((t: any) => (
              <div key={t.id} className="flex flex-col gap-1 rounded bg-[hsl(var(--secondary))] border border-[hsl(var(--border))] px-3 py-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-foreground">#{t.id} {t.label || '(no label)'}</span>
                  {!t.revoked && !t.used_at && (
                    <PermissionGate perms={['deploy']}>
                      {confirmRevokeId === t.id ? (
                        <span className="flex items-center gap-2">
                          <button onClick={() => { revokeTokenMut.mutate(t.id); setConfirmRevokeId(null) }} className="text-red-400 hover:text-red-300 font-semibold transition-colors">Confirm revoke</button>
                          <button onClick={() => setConfirmRevokeId(null)} className="text-[hsl(var(--muted-foreground))] hover:text-foreground transition-colors">Cancel</button>
                        </span>
                      ) : (
                        <button onClick={() => setConfirmRevokeId(t.id)} className="text-red-400 hover:text-red-300 flex items-center gap-1 transition-colors"><Ban size={12} /> Revoke</button>
                      )}
                    </PermissionGate>
                  )}
                </div>
                <div className="flex items-center justify-between text-[10px] text-[hsl(var(--muted-foreground))]">
                  <span className="uppercase">{t.agent_type} · {t.agent_mode || 'full'}{t.target_hostname ? ` · ${t.target_hostname}` : ''}</span>
                  <span className={cn('px-1.5 py-0.5 rounded font-bold uppercase', t.revoked ? 'bg-red-500/10 text-red-400' : t.used_at ? 'bg-blue-500/10 text-blue-400' : 'bg-emerald-500/10 text-emerald-400')}>
                    {t.revoked ? 'Revoked' : t.used_at ? 'Used' : 'Active'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Manual rollout tracking */}
        <div className="card p-5 space-y-4">
          <h3 className="text-xs font-bold uppercase tracking-widest text-[hsl(var(--muted-foreground))] flex items-center gap-2"><Play size={14} /> Manual Rollout Tracking</h3>
          <div className="flex gap-2">
            <select value={agentMode} onChange={e => setAgentMode(e.target.value)} className="input flex-1" aria-label="Rollout capabilities">
              <option value="full">Unified — sensor + endpoint</option>
              <option value="sensor">Unified — sensor only</option>
              <option value="endpoint">Unified — endpoint only</option>
            </select>
            <div className="input flex items-center text-xs text-[hsl(var(--muted-foreground))]">One-liner only</div>
          </div>
          
          <textarea 
            value={ipText} 
            onChange={e => setIpText(e.target.value)} 
            rows={4} 
            placeholder={"192.168.1.20\n192.168.1.21"} 
            className="input font-mono text-sm resize-none" 
            aria-label="Target IP addresses, one per line"
          />
          
          <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-3 text-[11px] leading-relaxed text-[hsl(var(--muted-foreground))]">
            <p className="text-foreground font-semibold mb-1">No remote shell is used.</p>
            <p>1. Generate a 15-minute token above. 2. Copy its one-liner to the target. 3. The target downloads the signed artifact from Aegis, enrolls and heartbeats back. 4. Track it here.</p>
          </div>
          
          <PermissionGate perms={['deploy']}>
            <button onClick={handleCreateJob} disabled={createJobMut.isPending} className="btn btn-primary w-full">
              {createJobMut.isPending ? 'Recording...' : 'Record Rollout'}
            </button>
          </PermissionGate>
          
          <button onClick={() => setCurrentPage('discovery')} className="w-full text-xs text-[hsl(var(--muted-foreground))] hover:text-foreground transition-colors flex items-center justify-center gap-1">
            <Server size={12} /> Select hosts from Discovery instead
          </button>
        </div>

        {/* Artifacts */}
        <div className="card p-5 space-y-4">
          <h3 className="text-xs font-bold uppercase tracking-widest text-[hsl(var(--muted-foreground))] flex items-center gap-2"><Package size={14} /> Artifacts & OTA</h3>
          <button onClick={() => qc.invalidateQueries({ queryKey: ['deploy-artifacts'] })} className="btn btn-ghost text-xs py-1.5 w-full">
            <RefreshCcw size={14} /> Refresh Artifacts
          </button>
          
          <div className="space-y-2 max-h-40 overflow-y-auto">
            {artifacts.length === 0 ? (
              <p className="text-xs text-[hsl(var(--muted-foreground))] p-2 text-center border border-dashed border-[hsl(var(--border))] rounded">No bundles in ARTIFACT_DIR.</p>
            ) : (
              artifacts.map((a: any) => (
                <div key={a.name} className="flex justify-between items-center rounded bg-[hsl(var(--secondary))] border border-[hsl(var(--border))] px-3 py-2 text-xs font-mono">
                  <span className="text-foreground truncate" title={a.name}>{a.name}</span>
                  <span className="text-[hsl(var(--muted-foreground))] shrink-0 pl-2">{(a.size / 1024 / 1024).toFixed(1)} MB</span>
                </div>
              ))
            )}
          </div>
          
          <div className="border-t border-[hsl(var(--border))] pt-4 space-y-2">
            <p className="text-[10px] font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))] mb-2">Signed OTA Update Push</p>
            <input value={otaAgent} onChange={e => setOtaAgent(e.target.value)} placeholder="Target Agent ID (UUID)" className="input font-mono text-xs" aria-label="OTA target agent ID" />
            <div className="flex gap-2">
              <input value={otaVersion} onChange={e => setOtaVersion(e.target.value)} placeholder="Version (e.g. latest)" className="input font-mono text-xs flex-1" aria-label="OTA version" />
              <button onClick={() => otaMut.mutate()} disabled={otaMut.isPending} className="btn btn-primary px-3 py-1.5 text-xs">Push</button>
            </div>
            
            {otaResult && (
              <div className="rounded bg-[hsl(var(--secondary))] p-2 border border-[hsl(var(--border))] font-mono text-[10px] text-[hsl(var(--muted-foreground))] break-all">
                <span className="text-emerald-400">sha256:</span> {otaResult.command?.sha256?.slice(0, 32)}…<br/>
                <span className="text-purple-400">sig:</span> {otaResult.command?.signature?.slice(0, 16)}…<br/>
                <span className="text-cyan-400">delivery:</span>{' '}
                <span className={otaResult.queued ? 'text-yellow-400' : 'text-red-400'}>
                  {otaResult.queued ? 'queued — not executed' : 'not queued — manual delivery'}
                </span>
              </div>
            )}
            {otaResult && (
              <p className="text-[10px] leading-snug text-[hsl(var(--muted-foreground))]">
                {otaResult.queued
                  ? 'Queued is not executed. The agent confirms execution with an ack; a crash before the ack can replay the same command once (at-least-once).'
                  : 'The command was not queued. Use the signed payload for manual delivery; no action has run on the agent.'}
              </p>
            )}
          </div>
        </div>
      </div>

      {/* Jobs Table */}
      <div className="card overflow-hidden">
        <div className="px-5 py-4 border-b border-[hsl(var(--border))] flex items-center justify-between">
          <h3 className="text-sm font-bold text-foreground flex items-center gap-2"><Clock size={16} className="text-cyan-400"/> Rollout Jobs</h3>
          <span className="text-[10px] uppercase font-bold text-[hsl(var(--muted-foreground))] bg-[hsl(var(--secondary))] px-2 py-1 rounded">Polling: 5s</span>
        </div>
        <p className="px-5 pt-3 text-[11px] text-[hsl(var(--muted-foreground))]">↑/↓ select a job · Enter reads its targets · Esc closes</p>
        {selectedJob && (
          <div key="detail" data-testid="deploy-job-detail" className="mx-5 mt-3 rounded-lg border border-cyan-500/30 bg-cyan-500/5 p-3 text-xs space-y-1">
            <div className="font-mono font-bold text-foreground">Job #{selectedJob.id} · {selectedJob.status || 'unknown'} · {selectedJob.agent_type || 'unified'} {selectedJob.agent_version || ''}</div>
            <div className="text-[hsl(var(--muted-foreground))]">
              Targets: {Object.entries(selectedJob.results || {}).map(([ip, result]) => `${ip} (${result?.status || 'pending'})`).join(', ') || 'none yet'}
            </div>
          </div>
        )}
        
        <table key="list" className="w-full text-left text-sm" data-testid="deploy-jobs-table">
          <thead className="bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider">
            <tr>
              <th className="p-4 font-medium">Job ID</th>
              <th className="p-4 font-medium">Agent</th>
              <th className="p-4 font-medium">Status</th>
              <th className="p-4 font-medium">Target IPs</th>
            </tr>
          </thead>
          <tbody ref={jobsRef} className="divide-y divide-[hsl(var(--border))]">
            {jobs.map((j: any, index: number) => (
              <tr
                key={j.id}
                {...jobItemProps(index)}
                onClick={() => setSelectedJobId(current => current === j.id ? null : j.id)}
                aria-selected={selectedJobId === j.id}
                className={cn('hover:bg-[hsl(var(--secondary))/50] transition-colors align-top cursor-pointer', selectedJobId === j.id && 'bg-[hsl(var(--primary)/0.08)]')}
              >
                <td className="p-4">
                  <div className="font-mono font-medium text-foreground">#{j.id}</div>
                  <div className="text-[10px] text-[hsl(var(--muted-foreground))] mt-1">{j.created_at?.slice(0, 19).replace('T', ' ')}</div>
                </td>
                <td className="p-4 text-xs">
                  <span className="font-semibold text-cyan-400">{j.agent_type}</span>
                  <span className="text-[hsl(var(--muted-foreground))] ml-1">· {(Object.values(j.results || {})[0] as any)?.agent_mode || 'full'} · {j.agent_version}</span>
                </td>
                <td className="p-4 text-xs">
                  <span className={cn('px-2 py-1 rounded font-bold uppercase tracking-wider border', 
                    j.status === 'completed' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                    j.status === 'failed' ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                    j.status === 'running' ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20 animate-pulse' :
                    'bg-slate-500/10 text-slate-400 border-slate-500/20'
                  )}>
                    {j.status}
                  </span>
                </td>
                <td className="p-4">
                  <div className="space-y-1.5 max-h-32 overflow-y-auto pr-2">
                    {Object.entries(j.results || {}).map(([ip, r]: [string, any]) => (
                      <div key={ip} className="flex items-center gap-2 text-xs font-mono bg-[hsl(var(--background))] p-1.5 rounded border border-[hsl(var(--border))]">
                        <StatusIcon s={r.status} />
                        <span className="font-mono">{ip}</span>
                        <div className="flex items-center gap-1">
                          <span className={cn('uppercase font-bold tracking-widest',
                            r.status === 'ok' ? 'text-emerald-400' : 
                            r.status === 'failed' ? 'text-red-400' :
                            r.status === 'waiting_approval' ? 'text-purple-400' :
                            'text-yellow-400'
                          )}>{r.status}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </td>
              </tr>
            ))}
            {jobs.length === 0 && (
              <tr><td colSpan={4} className="p-8 text-center text-[hsl(var(--muted-foreground))] italic">No deployment jobs found.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
