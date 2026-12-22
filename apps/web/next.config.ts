import type { NextConfig } from "next";

// Per-request headers (CSP with a nonce, Cache-Control) are set in src/proxy.ts.
const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
];

const nextConfig: NextConfig = {
  // Off: every console page is per-user and per-tenant, so nothing is cached server-side.
  cacheComponents: false,
  poweredByHeader: false,
  reactStrictMode: true,
  experimental: {
    // Prowler exports can be large; the API enforces the real 64 MiB limit. The extra
    // megabyte leaves room for multipart boundaries and part headers.
    serverActions: { bodySizeLimit: "65mb" },
  },
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
