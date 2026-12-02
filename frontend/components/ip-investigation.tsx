'use client'
import { useCallback, useEffect, useState } from 'react'
import { gql } from '@/lib/graphql'
import { formatIp } from '@/lib/format-ip'
import { relativeTime } from '@/lib/format'
import { X, ShieldX, ShieldAlert, ShieldCheck, LoaderCircle } from 'lucide-react'

type Activity = {
  ip: string; status: 'BLOCKED' | 'WATCHED' | 'SAFE'; totalRequests: number; violations: number; flagged: number; maxRisk: number; strikes: number
  blockedUntil: string | null; reason: string | null; firstSeen: string | null; lastSeen: string | null; device: string | null
  byAttackType: { attackType: string; count: number }[]
  timeline: { step: number; title: string; detail: string; at: string }[]
  events: { id: string; attackType: string; riskScore: number; decision: string; snippet: string; createdAt: string }[]
}

const QUERY = 'query IpActivity($ip:String!){ipActivity(ip:$ip){ip status totalRequests violations flagged maxRisk strikes blockedUntil reason firstSeen lastSeen device byAttackType{attackType count} timeline{step title detail at} events{id attackType riskScore decision snippet createdAt}}}'
const pretty = (t: string) => t.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase())
const clock = (iso: string) => new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })

export function IpInvestigation({ ip, onClose, onChanged }: { ip: string; onClose: () => void; onChanged: () => void }) {
  const [data, setData] = useState<Activity | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [now, setNow] = useState(Date.now())

  const load = useCallback(async () => {
    try { const d = await gql<{ ipActivity: Activity }>(QUERY, { ip }); setData(d.ipActivity); setError('') }
    catch { setError('Could not load this IP. Is the backend running and are you signed in as admin?') }
  }, [ip])

  useEffect(() => { load(); const t = setInterval(() => { load(); setNow(Date.now()) }, 2000); return () => clearInterval(t) }, [load])
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t) }, [])

  async function unblock() {
    setBusy(true)
    try { await gql('mutation UnblockIp($ip:String!){unblockIp(ip:$ip)}', { ip }); await load(); onChanged() }
    catch { setError('Unblock failed.') } finally { setBusy(false) }
  }

  const left = data?.blockedUntil ? Math.max(0, Math.floor((new Date(data.blockedUntil).getTime() - now) / 1000)) : 0
  const tone = data?.status === 'BLOCKED' ? 'border-rose-500/30 bg-rose-500/10 text-rose-300' : data?.status === 'WATCHED' ? 'border-amber-500/30 bg-amber-500/10 text-amber-300' : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/55" onClick={onClose}>
      <section role="dialog" aria-modal="true" aria-label="IP investigation" onClick={(e) => e.stopPropagation()} className="h-full w-full max-w-[460px] overflow-y-auto border-l border-[#293644] bg-[#10171f] p-6 shadow-2xl sm:p-8">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">IP Investigation</h2>
          <button onClick={onClose} aria-label="Close" className="rounded-md p-1 text-[#8b98a5] hover:bg-[#1a2430] hover:text-white"><X size={18} /></button>
        </div>

        <div className="mt-4 flex items-center justify-between gap-3">
          <code className="rounded-md bg-[#0c1319] px-2.5 py-1.5 font-mono text-sm text-[#d7dee5]">{formatIp(ip)}</code>
          {data && <span className={`rounded-md border px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider ${tone}`}>{data.status === 'BLOCKED' ? 'Blocked' : data.status === 'WATCHED' ? 'Watched' : 'Safe'}</span>}
        </div>
        {data?.device && <p className="mt-2 text-xs text-[#8b98a5]">Device: {data.device}</p>}
        {error && <p className="mt-4 rounded-lg border border-rose-500/25 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</p>}
        {!data && !error && <div className="mt-10 flex justify-center text-[#8b98a5]"><LoaderCircle className="animate-spin" size={22} /></div>}

        {data && (
          <>
            {data.status === 'BLOCKED' && (
              <div className="mt-4 flex items-center gap-3 rounded-xl border border-rose-500/25 bg-rose-500/[.07] p-3">
                <ShieldX size={18} className="shrink-0 text-rose-300" />
                <p className="text-xs text-rose-200">Blocked. Automatic unblock in <b>{Math.floor(left / 60)}:{String(left % 60).padStart(2, '0')}</b>. {data.reason}</p>
              </div>
            )}
            {data.status === 'WATCHED' && (
              <div className="mt-4 flex items-center gap-3 rounded-xl border border-amber-500/25 bg-amber-500/[.07] p-3">
                <ShieldAlert size={18} className="shrink-0 text-amber-300" />
                <p className="text-xs text-amber-200">Not blocked. {data.strikes}/5 strikes in the last ten minutes.</p>
              </div>
            )}
            {data.status === 'SAFE' && (
              <div className="mt-4 flex items-center gap-3 rounded-xl border border-emerald-500/25 bg-emerald-500/[.07] p-3">
                <ShieldCheck size={18} className="shrink-0 text-emerald-300" />
                <p className="text-xs text-emerald-200">No violations from this address.</p>
              </div>
            )}

            <div className="mt-6 grid grid-cols-2 gap-x-6 gap-y-5">
              <div><p className="text-2xl font-semibold text-white">{data.violations}</p><p className="mt-1 text-xs text-[#8b98a5]">Total violations</p></div>
              <div><p className="text-2xl font-semibold text-white">{data.maxRisk}{data.maxRisk >= 71 ? '+' : ''}</p><p className="mt-1 text-xs text-[#8b98a5]">{data.maxRisk >= 71 ? 'Risk threshold crossed' : 'Highest risk score'}</p></div>
              <div><p className="text-lg font-semibold text-white">{data.totalRequests}</p><p className="mt-1 text-xs text-[#8b98a5]">Requests seen</p></div>
              <div><p className="text-lg font-semibold text-white">{data.flagged}</p><p className="mt-1 text-xs text-[#8b98a5]">Flagged, still allowed</p></div>
            </div>

            <h3 className="mt-8 text-xs font-semibold uppercase tracking-wider text-[#8b98a5]">Activity timeline</h3>
            {data.timeline.length === 0 && <p className="mt-3 text-xs text-[#748292]">No activity recorded yet.</p>}
            <ol className="mt-4 space-y-0">
              {data.timeline.map((s, i) => {
                const red = s.title === 'IP blocked', green = s.title === 'Unblocked by admin'
                return (
                  <li key={s.step} className="relative flex gap-3 pb-5">
                    {i < data.timeline.length - 1 && <span className="absolute left-[11px] top-6 h-full w-px bg-[#26323f]" />}
                    <span className={`z-10 grid size-6 shrink-0 place-items-center rounded-full text-[11px] font-semibold ${red ? 'bg-rose-500/20 text-rose-300' : green ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/15 text-amber-300'}`}>{s.step}</span>
                    <div className="min-w-0">
                      <p className={`text-sm font-semibold ${red ? 'text-rose-200' : green ? 'text-emerald-200' : 'text-white'}`}>{s.title} <span className="ml-1 text-[10px] font-normal text-[#748292]">{clock(s.at)}</span></p>
                      <p className="mt-0.5 text-xs text-[#8b98a5]">{s.detail}</p>
                    </div>
                  </li>
                )
              })}
            </ol>

            {data.byAttackType.length > 0 && (
              <>
                <h3 className="mt-4 text-xs font-semibold uppercase tracking-wider text-[#8b98a5]">Attack types seen</h3>
                <div className="mt-3 flex flex-wrap gap-2">
                  {data.byAttackType.map((a) => <span key={a.attackType} className="rounded-md border border-[#34414d] bg-[#19232d] px-2 py-1 text-[11px] text-[#c3ced8]">{pretty(a.attackType)} · {a.count}</span>)}
                </div>
              </>
            )}

            <h3 className="mt-8 text-xs font-semibold uppercase tracking-wider text-[#8b98a5]">Recent requests</h3>
            <div className="mt-3 overflow-hidden rounded-lg border border-[#1e2a38]">
              {data.events.map((e) => (
                <div key={e.id} className="flex items-center gap-3 border-b border-[#1b2631] px-3 py-2 text-[11px] last:border-0">
                  <span className={`w-12 shrink-0 font-semibold ${e.decision === 'BLOCK' ? 'text-rose-300' : e.decision === 'FLAG' ? 'text-amber-300' : 'text-emerald-300'}`}>{e.decision}</span>
                  <span className="min-w-0 flex-1 truncate text-[#b5c0ca]">{e.attackType === 'unblocked' ? 'Unblocked by admin' : pretty(e.attackType)}</span>
                  <span className="shrink-0 text-[#748292]">{e.riskScore}</span>
                  <span className="w-14 shrink-0 text-right text-[#748292]">{relativeTime(e.createdAt)}</span>
                </div>
              ))}
            </div>

            {data.status === 'BLOCKED' && (
              <button onClick={unblock} disabled={busy} className="mt-6 flex h-11 w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 text-sm font-semibold text-[#06120e] hover:bg-emerald-400 disabled:opacity-60">
                {busy && <LoaderCircle size={16} className="animate-spin" />}Unblock this IP
              </button>
            )}
          </>
        )}
      </section>
    </div>
  )
}
