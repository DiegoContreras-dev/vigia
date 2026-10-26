export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Crítica",
  high: "Alta",
  medium: "Media",
  low: "Baja",
  info: "Info",
};

export type Finding = {
  module: string;
  title: string;
  severity: Severity;
  evidence: string;
  why: string;
  fix: string;
  cvss: number;
  vector: string;
  cvssEstimated: boolean;
};

export type AuthStatus = "vigente" | "vencida" | "futura";

export type Authorization = {
  id: string;
  client: string;
  signerName: string;
  signerRole: string;
  scope: string;
  validFrom: string;
  validUntil: string;
  documentRef: string;
  notes: string;
  createdAt: string;
  status: AuthStatus;
};

export type ScanStatus = "queued" | "running" | "done" | "failed";

export type Scan = {
  id: string;
  target: string;
  modules: string[];
  authorized: boolean;
  authorizationId: string | null;
  authorization?: Authorization;
  options: { fullPorts: boolean };
  status: ScanStatus;
  error: string;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  findings: Finding[];
  counts: Record<Severity, number>;
};

export type AppConfig = { allowedTargets: string[]; modules: string[] };

export const MODULE_LABEL: Record<string, { name: string; hint: string }> = {
  web: { name: "Seguridad web", hint: "Cabeceras, TLS, cookies, CORS y archivos expuestos" },
  recon: { name: "Recon", hint: "DNS, WHOIS, subdominios, SPF/DMARC y AXFR" },
  ports: { name: "Puertos", hint: "Puertos comunes abiertos y servicios (o 1-65535)" },
};

export const STATUS_LABEL: Record<ScanStatus, string> = {
  queued: "En cola",
  running: "Escaneando",
  done: "Terminado",
  failed: "Falló",
};

export type ScanDiff = {
  base: { id: string; target: string; createdAt: string };
  current: { id: string; target: string; createdAt: string };
  modules: string[];
  new: Finding[];
  resolved: Finding[];
  persistent: Finding[];
  counts: { new: number; resolved: number; persistent: number };
};

// Un rango de red IPv4 como 192.168.1.0/24. Solo admite el módulo de puertos.
export const RANGE_RE = /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/;
