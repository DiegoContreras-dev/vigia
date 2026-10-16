"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { api, formatDate } from "@/lib/api";
import { SEVERITIES, STATUS_LABEL, type Scan } from "@/lib/types";
import SeverityBadge from "./SeverityBadge";

export default function ScanHistory() {
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setScans(await api<Scan[]>("/api/scans"));
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);

  useEffect(() => {
    void load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load]);

  async function remove(id: string) {
    if (!confirm("¿Borrar este escaneo y sus hallazgos?")) return;
    try {
      await api(`/api/scans/${id}`, { method: "DELETE" });
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (error) return <p role="alert" className="error">{error}</p>;
  if (!scans) return <p className="muted">Cargando…</p>;
  if (scans.length === 0) return <p className="muted">Aún no hay escaneos. Lanza el primero arriba.</p>;

  return (
    <div className="table-wrap">
      <table>
        <caption className="sr-only">Escaneos recientes</caption>
        <thead>
          <tr>
            <th scope="col">Objetivo</th>
            <th scope="col">Estado</th>
            <th scope="col">Hallazgos</th>
            <th scope="col">Fecha</th>
            <th scope="col">
              <span className="sr-only">Acciones</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {scans.map((s) => (
            <tr key={s.id}>
              <th scope="row">
                <Link href={`/scans/${s.id}`}>{s.target}</Link>
                <small>{s.modules.join(" · ")}</small>
              </th>
              <td>
                <span className={`status st-${s.status}`}>{STATUS_LABEL[s.status]}</span>
              </td>
              <td>
                <ul className="counts">
                  {SEVERITIES.filter((sev) => s.counts[sev] > 0 && sev !== "info").map((sev) => (
                    <li key={sev}>
                      <SeverityBadge severity={sev} /> {s.counts[sev]}
                    </li>
                  ))}
                  {s.status === "done" && SEVERITIES.every((sev) => sev === "info" || s.counts[sev] === 0) && (
                    <li className="muted">Sin hallazgos relevantes</li>
                  )}
                </ul>
              </td>
              <td>
                <time dateTime={s.createdAt}>{formatDate(s.createdAt)}</time>
              </td>
              <td>
                <button type="button" className="link-danger" onClick={() => remove(s.id)} disabled={s.status === "running"}>
                  Borrar
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
