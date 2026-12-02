'use client'
import { useEffect, useState } from 'react'
import { ShieldAlert, ShieldX } from 'lucide-react'
import { formatIp } from '@/lib/format-ip'

type Notice = { id: number; at: number; kind: 'ip' | 'rate' | 'block' | 'flag'; ip?: string; score?: number; retry?: number; reasons: string[]; type?: string; ipBlocked?: boolean }

const LABEL: Record<string, string> = {
  sqli: 'SQL injection', nosqli: 'NoSQL injection', xss: 'Cross-site scripting', ssrf: 'Server-side request forgery',
  command_injection: 'Command injection', depth_limit: 'Query nested too deeply', complexity_limit: 'Query too expensive',
  query_bomb: 'Query bomb', batching: 'Batched request', oversized_query: 'Oversized query', alias_abuse: 'Alias abuse',
  rate_limit: 'Request rate limit', auth_rate_limit: 'Login attempt limit', introspection_attempt: 'Schema probing',
}

export function AegisNoticeHost() {
  const [items, setItems] = useState<Notice[]>([])
  const [now, setNow] = useState(Date.now())

  useEffect(() => {
    let n = 0
    const on = (e: Event) => {
      const d = (e as CustomEvent).detail as Omit<Notice, 'id' | 'at'>
      setItems((x) => [...x.filter((i) => !(i.kind === d.kind && i.kind === 'ip')).slice(-2), { ...d, id: ++n, at: Date.now() }])
    }
    window.addEventListener('aegis-notice', on)
    return () => window.removeEventListener('aegis-notice', on)
  }, [])

  useEffect(() => {
    if (!items.length) return
    const t = setInterval(() => {
      setNow(Date.now())
      // flags and one-off blocks disappear after 10 s; timed blocks stay until their countdown ends
      setItems((x) => x.filter((i) => (i.retry ? Date.now() - i.at < i.retry * 1000 + 1500 : Date.now() - i.at < 10000)))
    }, 1000)
    return () => clearInterval(t)
  }, [items.length])

  if (!items.length) return null
  return (
    <div className="pointer-events-none fixed right-4 top-20 z-50 flex w-[min(92vw,390px)] flex-col gap-3" aria-live="assertive">
      {items.map((i) => {
        const left = i.retry ? Math.max(0, i.retry - Math.floor((now - i.at) / 1000)) : 0
        const mmss = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`
        const flag = i.kind === 'flag'
        const title = i.kind === 'ip' ? 'Your IP address is blocked' : i.kind === 'rate' ? (i.type === 'auth_rate_limit' ? 'Too many login attempts' : 'Too many requests') : i.kind === 'block' ? 'Request blocked by Aegis' : 'Request flagged by Aegis'
        const detail =
          i.kind === 'ip' ? `${formatIp(i.ip)} is blocked after repeated violations. Try again in ${mmss}.`
          : i.kind === 'rate' ? `Aegis rate limit reached for ${formatIp(i.ip)}. Try again in ${mmss}.${i.ipBlocked ? ' Repeated violations: this IP is now blocked.' : ''}`
          : i.kind === 'block' ? `${i.type ? LABEL[i.type] || i.type : 'Malicious pattern'} detected. Risk score ${i.score ?? '-'}/100.${i.ipBlocked ? ' Repeated violations: this IP is now blocked.' : ''}`
          : `Suspicious input. Risk score ${i.score}/100. The request was allowed and logged for review.`
        return (
          <div key={i.id} className={`pointer-events-auto rounded-xl border p-4 shadow-2xl backdrop-blur ${flag ? 'border-amber-500/40 bg-[#2a2210]/95' : 'border-rose-500/40 bg-[#2a1015]/95'}`} role="alert">
            <div className="flex items-start gap-3">
              {flag ? <ShieldAlert size={20} className="mt-0.5 shrink-0 text-amber-300" /> : <ShieldX size={20} className="mt-0.5 shrink-0 text-rose-300" />}
              <div className="min-w-0 flex-1">
                <p className={`text-sm font-semibold ${flag ? 'text-amber-200' : 'text-rose-200'}`}>{title}</p>
                <p className="mt-1 text-xs leading-relaxed text-[#c3ced8]">{detail}</p>
                {i.reasons.length > 0 && <p className="mt-2 break-words font-mono text-[10px] text-[#8b98a5]">{i.reasons.join(' | ')}</p>}
                <p className="mt-2 text-[10px] uppercase tracking-wider text-[#748292]">Aegis security gateway</p>
              </div>
              <button onClick={() => setItems((x) => x.filter((n) => n.id !== i.id))} className="text-[#8b98a5] hover:text-white" aria-label="Dismiss">×</button>
            </div>
          </div>
        )
      })}
    </div>
  )
}