"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { api, duration, formatDate } from "@/lib/api";
import { SEVERITIES, SEVERITY_LABEL, STATUS_LABEL, type Scan, type Severity } from "@/lib/types";
import ScanCompare from "./ScanCompare";
import SeverityBadge from "./SeverityBadge";

export default function ScanView({ id }: { id: string }) {
  const router = useRouter();
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [, tick] = useState(0);

  const active = scan === null || scan.status === "queued" || scan.status === "running";

  useEffect(() => {
    let stop = false;
    async function load() {
      try {
        const s = await api<Scan>(`/api/scans/${id}`);
        if (!stop) {
          setScan(s);
          setError("");
        }
      } catch (e) {
        if (!stop) setError((e as Error).message);
      }
    }
    void load();
    if (!active) return;
    const poll = setInterval(load, 1500);
    const clock = setInterval(() => tick((n) => n + 1), 1000);
    return () => {
      stop = true;
      clearInterval(poll);
      clearInterval(clock);
    };
  }, [id, active]);

  const shown = useMemo(
    () => (scan ? scan.findings.filter((f) => filter === "all" || f.severity === filter) : []),
    [scan, filter],
  );

  async function remove() {
    if (!confirm("¿Borrar este escaneo y sus hallazgos?")) return;
    try {
      await api(`/api/scans/${id}`, { method: "DELETE" });
      router.push("/");
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (error && !scan) {
    return (
      <section className="panel">
        <p role="alert" className="error">{error}</p>
        <p><Link href="/">← Volver</Link></p>
      </section>
    );
  }
  if (!scan) return <p className="muted">Cargando…</p>;

  return (
    <>
      <section aria-labelledby="scan-titulo" className="panel">
        <p className="crumb"><Link href="/">← Escaneos</Link></p>
        <h1 id="scan-titulo" className="target">{scan.target}</h1>

        <dl className="meta">
          <div><dt>Estado</dt><dd><span className={`status st-${scan.status}`}>{STATUS_LABEL[scan.status]}</span></dd></div>
          <div><dt>Módulos</dt><dd>{scan.modules.join(", ")}{scan.options.fullPorts ? " (puertos 1-65535)" : ""}</dd></div>
          <div><dt>Creado</dt><dd><time dateTime={scan.createdAt}>{formatDate(scan.createdAt)}</time></dd></div>
          <div><dt>Duración</dt><dd>{duration(scan.startedAt, scan.finishedAt)}</dd></div>
          <div>
            <dt>Autorización</dt>
            <dd>
              {scan.authorization
                ? `${scan.authorization.client} (${scan.authorization.validFrom.slice(0, 10)} al ${scan.authorization.validUntil.slice(0, 10)})`
                : "Objetivo propio"}
            </dd>
          </div>
        </dl>

        {active && (
          <p role="status" className="progress">
            <span aria-hidden="true" className="spinner" />
            {scan.status === "queued" ? "En cola, esperando al worker…" : "Escaneando… los resultados aparecen al terminar."}
          </p>
        )}
        {scan.status === "failed" && (
          <p role="alert" className="error">El escaneo falló: {scan.error}</p>
        )}

        <div className="actions">
          <a className="button" href={`/api/scans/${scan.id}/report.md`} download aria-disabled={active}>
            Descargar reporte (.md)
          </a>
          <a className="button" href={`/api/scans/${scan.id}/report.pdf`} download aria-disabled={active}>
            Descargar informe (.pdf)
          </a>
          <button type="button" className="link-danger" onClick={remove} disabled={scan.status === "running"}>
            Borrar escaneo
          </button>
        </div>
      </section>

      {!active && (
        <section aria-labelledby="hall-titulo" className="panel">
          <h2 id="hall-titulo">Hallazgos</h2>

          <div role="group" aria-label="Filtrar por severidad" className="filters">
            <button type="button" aria-pressed={filter === "all"} onClick={() => setFilter("all")}>
              Todos <span className="count">{scan.findings.length}</span>
            </button>
            {SEVERITIES.map((sev) => (
              <button
                key={sev}
                type="button"
                aria-pressed={filter === sev}
                onClick={() => setFilter(sev)}
                disabled={scan.counts[sev] === 0}
              >
                {SEVERITY_LABEL[sev]} <span className="count">{scan.counts[sev]}</span>
              </button>
            ))}
          </div>

          {shown.length === 0 ? (
            <p className="muted">No hay hallazgos para este filtro.</p>
          ) : (
            <ol className="findings">
              {shown.map((f, i) => (
                <li key={`${f.module}-${i}`}>
                  <article className={`finding sev-border-${f.severity}`}>
                    <header>
                      <SeverityBadge severity={f.severity} />
                      <span className="module-tag">{f.module}</span>
                      {f.vector && (
                        <span className="cvss" title={f.vector}>
                          CVSS {f.cvss.toFixed(1)}
                          {f.cvssEstimated ? " (estimado)" : ""}
                        </span>
                      )}
                      <h3>{f.title}</h3>
                    </header>
                    <p><strong>Por qué importa.</strong> {f.why}</p>
                    <p><strong>Cómo corregirlo.</strong> {f.fix}</p>
                    {f.vector && <p className="vector">{f.vector}</p>}
                    {f.evidence && (
                      <details>
                        <summary>Evidencia</summary>
                        <pre>{f.evidence}</pre>
                      </details>
                    )}
                  </article>
                </li>
              ))}
            </ol>
          )}
          {scan.status === "done" && <ScanCompare scan={scan} />}
        </section>
      )}
    </>
  );
}
