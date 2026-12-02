// "::1" and "127.0.0.1" are the loopback address: the browser and the server are on the same machine.
export function formatIp(ip?: string) {
  if (!ip) return 'your device'
  return ip === '::1' || ip === '127.0.0.1' ? `${ip} (localhost)` : ip
}