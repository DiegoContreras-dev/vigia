import type { NextConfig } from "next";

// El navegador solo habla con Next; Next reenvía /api/* al backend Go.
// La API no se publica fuera de la red interna de los contenedores.
const apiUrl = process.env.API_URL ?? "http://api:8080";

const config: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${apiUrl}/api/:path*` }];
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
        ],
      },
    ];
  },
};

export default config;
