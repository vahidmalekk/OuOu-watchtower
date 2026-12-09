// All timestamps are shown in UTC, which is what the backend stores and what operators correlate on.

const pad = (n: number) => String(n).padStart(2, '0')

export function utc(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`
}

export function utcTime(iso: string | null | undefined): string {
  const full = utc(iso)
  return full === '—' ? full : full.slice(11)
}

export function duration(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds))
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (d > 0) return `${d}d ${h}h ${m}m`
  if (h > 0) return `${h}h ${m}m`
  if (m > 0) return `${m}m ${s % 60}s`
  return `${s}s`
}

export function relative(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return 'never'
  const diff = Math.round((now - new Date(iso).getTime()) / 1000)
  if (Number.isNaN(diff)) return '—'
  if (diff < 5) return 'just now'
  if (diff < 60) return `${diff}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  return `${Math.floor(diff / 86400)}d ago`
}

export function interval(seconds: number | null | undefined): string {
  if (!seconds) return 'Manual only'
  const units: [number, string][] = [[604800, 'week'], [86400, 'day'], [3600, 'hour'], [60, 'minute']]
  for (const [size, name] of units) {
    if (seconds % size === 0) {
      const n = seconds / size
      return n === 1 ? `Every ${name}` : `Every ${n} ${name}s`
    }
  }
  return `Every ${seconds} seconds`
}

/** "in 5h 12m" / "3m ago" relative to the server's clock. */
export function fromNow(iso: string | null | undefined, now: number): string {
  if (!iso) return '—'
  const diff = Math.round((new Date(iso).getTime() - now) / 1000)
  if (Number.isNaN(diff)) return '—'
  if (diff <= 0) return diff > -60 ? 'now' : relative(iso, now)
  return 'in ' + duration(diff)
}

export function elapsed(start: string | null | undefined, end: string | null | undefined, now: number): string {
  if (!start) return '—'
  const a = new Date(start).getTime()
  const b = end ? new Date(end).getTime() : now
  return duration(Math.max(0, (b - a) / 1000))
}

export function bytes(n: number): string {
  if (!n) return '—'
  const gib = n / 2 ** 30
  return gib >= 1 ? `${gib.toFixed(1)} GiB` : `${Math.round(n / 2 ** 20)} MiB`
}

/** A size with binary units, including zero and sizes below one mebibyte. */
export function size(n: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let v = Math.max(0, n)
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${i === 0 || v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[i]}`
}

export const eventLabels: Record<string, string> = {
  VULNERABILITY_FOUND: 'Vulnerability found',
  VULNERABILITY_RESOLVED: 'Vulnerability no longer found',
  ASSET_DISCOVERED: 'Asset discovered',
  ASSET_REDISCOVERED: 'Asset active again',
  ASSET_VERIFIED: 'Asset verified',
  ASSET_INACTIVE: 'Asset inactive',
  DNS_RECORD_ADDED: 'DNS record added',
  DNS_RECORD_REMOVED: 'DNS record removed',
  IP_ADDRESS_CHANGED: 'IP address changed',
  PORT_OPENED: 'Port opened',
  PORT_CLOSED: 'Port closed',
  HTTP_STATUS_CHANGED: 'HTTP status changed',
  VHOST_FOUND: 'Virtual host found',
  SCAN_COMPLETED: 'Scan completed',
  SCAN_FAILED: 'Scan failed',
  TOOL_FAILED: 'Tool failed',
}

export const assetTypeLabels: Record<string, string> = {
  root_domain: 'Root domain',
  subdomain: 'Subdomain',
  ip_address: 'IP address',
  dns_record: 'DNS record',
  cidr: 'CIDR range',
  pattern: 'Name pattern',
  domain: 'Domain and everything beneath it',
  ip: 'IP address',
}

/** Service usually found on a TCP port. A guess from the port number, not a verified identification. */
export const portService: Record<number, string> = {
  21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 110: 'pop3', 111: 'rpcbind', 135: 'msrpc', 139: 'netbios', 143: 'imap',
  389: 'ldap', 443: 'https', 445: 'smb', 465: 'smtps', 587: 'submission', 636: 'ldaps', 993: 'imaps', 995: 'pop3s', 1433: 'mssql', 1521: 'oracle',
  2049: 'nfs', 2375: 'docker', 2376: 'docker', 3000: 'http-alt', 3306: 'mysql', 3389: 'rdp', 5000: 'http-alt', 5432: 'postgresql', 5601: 'kibana',
  5672: 'amqp', 5900: 'vnc', 6379: 'redis', 6443: 'kubernetes-api', 8000: 'http-alt', 8080: 'http-alt', 8443: 'https-alt', 8888: 'http-alt',
  9000: 'http-alt', 9090: 'http-alt', 9092: 'kafka', 9200: 'elasticsearch', 11211: 'memcached', 15672: 'rabbitmq-management', 27017: 'mongodb',
}
