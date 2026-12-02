import SecurityEvent from '../models/SecurityEvent.js';
import BlockedIp from '../models/BlockedIp.js';
import { config } from './config.js';
import { getStrikes } from './blocklist.js';

const DECISIONS = ['ALLOW', 'FLAG', 'BLOCK'];

export async function getStats(hours = 24) {
  const since = new Date(Date.now() - hours * 3600_000);
  const match = { createdAt: { $gte: since } };

  const [byDecision, byType, byHour, activeBlockedIps] = await Promise.all([
    SecurityEvent.aggregate([{ $match: match }, { $group: { _id: '$decision', n: { $sum: 1 } } }]),
    SecurityEvent.aggregate([
      { $match: { ...match, attackType: { $nin: ['none', 'unblocked'] } } },
      { $group: { _id: '$attackType', n: { $sum: 1 } } },
      { $sort: { n: -1 } },
    ]),
    SecurityEvent.aggregate([
      { $match: match },
      {
        $group: {
          _id: { hour: { $dateToString: { format: '%Y-%m-%dT%H:00', date: '$createdAt' } }, decision: '$decision' },
          n: { $sum: 1 },
        },
      },
    ]),
    BlockedIp.countDocuments({ blockedUntil: { $gt: new Date() } }),
  ]);

  const count = (d) => byDecision.find((x) => x._id === d)?.n || 0;
  const allowed = count('ALLOW');
  const flagged = count('FLAG');
  const blocked = count('BLOCK');

  const hours_ = new Map();
  for (const row of byHour) {
    const point = hours_.get(row._id.hour) || { hour: row._id.hour, allowed: 0, flagged: 0, blocked: 0 };
    if (row._id.decision === 'ALLOW') point.allowed = row.n;
    if (row._id.decision === 'FLAG') point.flagged = row.n;
    if (row._id.decision === 'BLOCK') point.blocked = row.n;
    hours_.set(row._id.hour, point);
  }

  return {
    total: allowed + flagged + blocked,
    allowed,
    flagged,
    blocked,
    activeBlockedIps,
    byAttackType: byType.map((t) => ({ attackType: t._id, count: t.n })),
    timeline: [...hours_.values()].sort((a, b) => a.hour.localeCompare(b.hour)),
  };
}

export function getEvents({ limit = 50, decision } = {}) {
  const filter = {};
  const d = decision ? String(decision).toUpperCase() : null;
  if (d && DECISIONS.includes(d)) filter.decision = d;
  return SecurityEvent.find(filter)
    .sort({ createdAt: -1 })
    .limit(Math.min(Math.max(limit, 1), 200))
    .exec();
}

export function getBlockedIps() {
  return BlockedIp.find({ blockedUntil: { $gt: new Date() } }).sort({ blockedUntil: -1 }).exec();
}
// ---------- IP investigation (what the console shows when you click an IP address) ----------
const LABEL = {
  sqli: 'SQL injection', nosqli: 'NoSQL injection', xss: 'Cross-site scripting', ssrf: 'Server-side request forgery',
  command_injection: 'Command injection', depth_limit: 'Query nested too deeply', complexity_limit: 'Query too expensive',
  query_bomb: 'Query bomb', batching: 'Batched request', oversized_query: 'Oversized query', alias_abuse: 'Alias abuse',
  rate_limit: 'Request rate limit', auth_rate_limit: 'Login attempt limit', introspection_attempt: 'Schema probing',
  blocked_ip: 'Request from a blocked IP', malformed_query: 'Malformed query', field_count: 'Too many fields', none: 'Normal request',
};
const label = (t) => LABEL[t] || t;

function deviceOf(ua = '') {
  if (!ua) return null;
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'unknown OS';
  const br = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'unknown browser';
  return `${br} on ${os}`;
}

// events: oldest first. Pure function, so it can be tested without a database.
export function buildIpActivity(ip, events, block, strikes = 0) {
  const real = events.filter((e) => e.attackType !== 'unblocked');
  const blockedEv = real.filter((e) => e.decision === 'BLOCK');
  const flagged = real.filter((e) => e.decision === 'FLAG').length;
  const active = !!(block && block.blockedUntil && new Date(block.blockedUntil) > new Date());
  const iso = (d) => (d ? new Date(d).toISOString() : null);

  const steps = [];
  const add = (order, title, detail, at) => steps.push({ order, title, detail, at: iso(at) });
  const first = real[0];
  if (first) add(1, /login\(/i.test(first.snippet || '') ? 'Login attempt' : 'First request', 'Request received from this IP', first.createdAt);
  const sus = real.find((e) => e.decision !== 'ALLOW');
  if (sus) add(2, 'Suspicious activity', `${label(sus.attackType)} (risk ${sus.riskScore})`, sus.createdAt);
  const rate = real.find((e) => e.attackType === 'rate_limit' || e.attackType === 'auth_rate_limit');
  if (rate) add(3, 'Rate limit exceeded', rate.attackType === 'auth_rate_limit' ? 'Too many login attempts in one minute' : 'Too many requests in one minute', rate.createdAt);
  const threat = blockedEv[0];
  if (threat) add(4, 'Threat detected', `Risk threshold crossed (score ${threat.riskScore}: ${label(threat.attackType)})`, threat.createdAt);
  const limit = config.strikes.limit;
  const fifth = blockedEv.filter((e) => e.attackType !== 'blocked_ip')[limit - 1];
  if (fifth) add(5, 'Repeated violations', `${limit} blocked requests inside ten minutes: strike limit reached`, fifth.createdAt);
  const blockedAt = block ? block.updatedAt || block.createdAt : null;
  const firstRejected = real.find((e) => e.attackType === 'blocked_ip');
  if (blockedAt || firstRejected) add(6, 'IP blocked', `Blocked for ${config.blockMinutes} minutes. Further requests are rejected`, blockedAt || firstRejected.createdAt);
  const un = [...events].reverse().find((e) => e.attackType === 'unblocked');
  if (un) add(7, 'Unblocked by admin', 'Requests from this IP are accepted again', un.createdAt);
  steps.sort((a, b) => new Date(a.at) - new Date(b.at) || a.order - b.order);

  const counts = {};
  real.forEach((e) => { if (e.attackType !== 'none') counts[e.attackType] = (counts[e.attackType] || 0) + 1; });
  const last = real[real.length - 1];
  return {
    ip,
    status: active ? 'BLOCKED' : blockedEv.length || flagged ? 'WATCHED' : 'SAFE',
    totalRequests: real.length,
    violations: blockedEv.length,
    flagged,
    maxRisk: real.reduce((m, e) => Math.max(m, e.riskScore || 0), 0),
    strikes,
    blockedUntil: active ? iso(block.blockedUntil) : null,
    reason: active ? block.reason || null : null,
    firstSeen: first ? iso(first.createdAt) : null,
    lastSeen: last ? iso(last.createdAt) : null,
    device: deviceOf([...real].reverse().find((e) => e.userAgent)?.userAgent),
    byAttackType: Object.entries(counts).map(([attackType, count]) => ({ attackType, count })).sort((a, b) => b.count - a.count),
    timeline: steps.map((s, i) => ({ step: i + 1, title: s.title, detail: s.detail, at: s.at })),
    events: [...events].reverse().slice(0, 15).map((e) => ({ id: String(e._id || e.id), attackType: e.attackType, riskScore: e.riskScore, decision: e.decision, snippet: e.snippet || '', createdAt: iso(e.createdAt) })),
  };
}

export async function getIpActivity(ip) {
  const [rows, block] = await Promise.all([
    SecurityEvent.find({ ip }).sort({ createdAt: -1 }).limit(500).lean().exec(),
    BlockedIp.findOne({ ip }).lean().exec(),
  ]);
  return buildIpActivity(ip, rows.reverse(), block, getStrikes(ip));
}
