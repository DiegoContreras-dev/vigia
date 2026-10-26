"use client";

import { useEffect, useId, useState } from "react";
import { api, formatDate } from "@/lib/api";
import type { Finding, Scan, ScanDiff } from "@/lib/types";
import SeverityBadge from "./SeverityBadge";

function Group({ title, tone, items }: { title: string; tone: string; items: Finding[] }) {
  return (
    <section aria-label={title}>
      <h4 className={tone}>
        {title} ({items.length})
      </h4>
      {items.length === 0 ? (
        <p className="muted">Ninguno.</p>
      ) : (
        <ul className="diff-list">
          {items.map((f) => (
            <li key={`${f.module}-${f.title}`}>
              <SeverityBadge severity={f.severity} />
              <span>{f.title}</span>
              <span className="module-tag">{f.module}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

// Compara el escaneo actual con otro anterior del mismo objetivo.
export default function ScanCompare({ scan }: { scan: Scan }) {
  const uid = useId();
  const [others, setOthers] = useState<Scan[]>([]);
  const [baseId, setBaseId] = useState("");
  const [diff, setDiff] = useState<ScanDiff | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<Scan[]>("/api/scans")
      .then((all) =>
        setOthers(
          all.filter(
            (s) =>
              s.id !== scan.id &&
              s.status === "done" &&
              s.target.trim().toLowerCase() === scan.target.trim().toLowerCase(),
          ),
        ),
      )
      .catch(() => setOthers([]));
  }, [scan.id, scan.target]);

  async function compare() {
    setError("");
    setBusy(true);
    try {
      const q = baseId ? `?base=${encodeURIComponent(baseId)}` : "";
      setDiff(await api<ScanDiff>(`/api/scans/${scan.id}/diff${q}`));
    } catch (e) {
      setDiff(null);
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby={`${uid}-t`} className="compare">
      <h3 id={`${uid}-t`}>Comparar con un escaneo anterior</h3>
      <div className="compare-controls">
        <div className="field">
          <label htmlFor={`${uid}-base`}>Escaneo base</label>
          <select id={`${uid}-base`} value={baseId} onChange={(e) => setBaseId(e.target.value)}>
            <option value="">El anterior de este objetivo</option>
            {others.map((s) => (
              <option key={s.id} value={s.id}>
                {formatDate(s.createdAt)} · {s.modules.join(", ")}
              </option>
            ))}
          </select>
        </div>
        <button type="button" className="primary" onClick={compare} disabled={busy}>
          {busy ? "Comparando…" : "Comparar"}
        </button>
      </div>

      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}

      {diff && (
        <div aria-live="polite">
          <ul className="diff-summary">
            <li className="diff-new">Nuevos: {diff.counts.new}</li>
            <li className="diff-resolved">Resueltos: {diff.counts.resolved}</li>
            <li>Siguen: {diff.counts.persistent}</li>
          </ul>
          <p className="muted">
            Base: <time dateTime={diff.base.createdAt}>{formatDate(diff.base.createdAt)}</time>. Módulos comparados:{" "}
            {diff.modules.join(", ")}.
          </p>
          <Group title="Nuevos" tone="diff-new" items={diff.new} />
          <Group title="Resueltos" tone="diff-resolved" items={diff.resolved} />
          <Group title="Siguen presentes" tone="" items={diff.persistent} />
        </div>
      )}
    </section>
  );
}
