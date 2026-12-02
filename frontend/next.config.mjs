import os from 'node:os'

// This laptop's own network addresses (Wi-Fi, hotspot, Ethernet), read each time the dev server starts.
// Next.js blocks its dev scripts for any address not listed here, which leaves the page without JavaScript:
// the Sign in button then just reloads the page. Listing the addresses fixes that, even when your IP changes.
const lanIps = Object.values(os.networkInterfaces())
  .flat()
  .filter((i) => i && (i.family === 'IPv4' || i.family === 4) && !i.internal)
  .map((i) => i.address)

/** @type {import('next').NextConfig} */
const nextConfig = {
  // Extra addresses can still be added with DEV_ORIGINS=a,b in .env.local
  allowedDevOrigins: [...lanIps, ...(process.env.DEV_ORIGINS || '').split(',').map((o) => o.trim()).filter(Boolean)],
  typescript: {
    ignoreBuildErrors: true,
  },
  images: {
    unoptimized: true,
  },
}

export default nextConfig