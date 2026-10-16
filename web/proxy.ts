import { NextRequest, NextResponse } from "next/server";

// Defensa contra DNS rebinding: solo se atiende si la cabecera Host es uno de
// los nombres esperados. Sin esto, una web ajena cuyo dominio se re-apunte a
// 127.0.0.1 sería same-origin y podría leer el historial de escaneos.
const allowed = (process.env.ALLOWED_HOSTS ?? "localhost,127.0.0.1")
  .split(",")
  .map((h) => h.trim().toLowerCase())
  .filter(Boolean);

function hostname(hostHeader: string): string {
  const h = hostHeader.toLowerCase();
  if (h.startsWith("[")) return h.slice(1, h.indexOf("]")); // IPv6
  return h.split(":")[0];
}

export function proxy(request: NextRequest) {
  const host = request.headers.get("host") ?? "";
  if (!allowed.includes(hostname(host))) {
    return new NextResponse("Host no permitido", { status: 403 });
  }
  return NextResponse.next();
}

export const config = { matcher: "/((?!_next/static|_next/image).*)" };
