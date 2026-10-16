"use client";

import { useRouter } from "next/navigation";
import { useEffect, useId, useState } from "react";
import { api } from "@/lib/api";
import { MODULE_LABEL, type AppConfig } from "@/lib/types";

export default function ScanForm() {
  const router = useRouter();
  const uid = useId();
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [target, setTarget] = useState("");
  const [modules, setModules] = useState<string[]>(["web", "recon", "ports"]);
  const [fullPorts, setFullPorts] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<AppConfig>("/api/config")
      .then(setConfig)
      .catch((e: Error) => setError(e.message));
  }, []);

  function toggle(name: string) {
    setModules((m) => (m.includes(name) ? m.filter((x) => x !== name) : [...m, name]));
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const { id } = await api<{ id: string }>("/api/scans", {
        method: "POST",
        body: JSON.stringify({ target, modules, authorized, fullPorts }),
      });
      router.push(`/scans/${id}`);
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  const canSubmit = target.trim() !== "" && modules.length > 0 && authorized && !busy;

  return (
    <form onSubmit={submit} className="form">
      <div className="field">
        <label htmlFor={`${uid}-target`}>Objetivo</label>
        <input
          id={`${uid}-target`}
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="ejemplo.com, https://sitio.local o 192.168.1.10"
          autoComplete="off"
          spellCheck={false}
          aria-describedby={`${uid}-allow`}
          required
        />
        <div id={`${uid}-allow`} className="hint">
          {config ? (
            <>
              Permitidos:{" "}
              {config.allowedTargets.map((t) => (
                <button type="button" key={t} className="chip" onClick={() => setTarget(t.replace(/^\*\./, ""))}>
                  {t}
                </button>
              ))}
            </>
          ) : (
            "Cargando allowlist…"
          )}
        </div>
      </div>

      <fieldset>
        <legend>Módulos</legend>
        <ul className="modules">
          {(config?.modules ?? ["web", "recon", "ports"]).map((m) => (
            <li key={m}>
              <label className="check">
                <input type="checkbox" checked={modules.includes(m)} onChange={() => toggle(m)} />
                <span>
                  <strong>{MODULE_LABEL[m]?.name ?? m}</strong>
                  <small>{MODULE_LABEL[m]?.hint}</small>
                </span>
              </label>
            </li>
          ))}
        </ul>
        {modules.includes("ports") && (
          <label className="check sub">
            <input type="checkbox" checked={fullPorts} onChange={(e) => setFullPorts(e.target.checked)} />
            <span>
              <strong>Rango completo 1-65535</strong>
              <small>Mucho más lento y ruidoso que la lista de puertos comunes</small>
            </span>
          </label>
        )}
      </fieldset>

      <label className="check authorize">
        <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
        <span>
          <strong>Confirmo que este objetivo es mío o tengo autorización por escrito para escanearlo.</strong>
          <small>Queda registrado junto al escaneo.</small>
        </span>
      </label>

      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}

      <button type="submit" className="primary" disabled={!canSubmit}>
        {busy ? "Enviando…" : "Iniciar escaneo"}
      </button>
    </form>
  );
}
