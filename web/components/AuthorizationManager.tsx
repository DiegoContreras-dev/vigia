"use client";

import { useCallback, useEffect, useId, useState } from "react";
import { api } from "@/lib/api";
import type { Authorization } from "@/lib/types";

const today = () => new Date().toISOString().slice(0, 10);

const empty = {
  client: "",
  signerName: "",
  signerRole: "",
  scope: "",
  validFrom: today(),
  validUntil: "",
  documentRef: "",
  notes: "",
};

export default function AuthorizationManager() {
  const uid = useId();
  const [items, setItems] = useState<Authorization[] | null>(null);
  const [form, setForm] = useState(empty);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setItems(await api<Authorization[]>("/api/authorizations"));
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const set = (k: keyof typeof empty) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      await api("/api/authorizations", { method: "POST", body: JSON.stringify(form) });
      setForm({ ...empty, validFrom: today() });
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove(a: Authorization) {
    if (!confirm(`¿Borrar la autorización de ${a.client}?`)) return;
    try {
      await api(`/api/authorizations/${a.id}`, { method: "DELETE" });
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <>
      <section aria-labelledby="auth-titulo" className="panel">
        <h1 id="auth-titulo">Autorizaciones</h1>
        <p className="muted">
          Registra aquí el permiso por escrito de cada cliente antes de escanearlo. Vigía exige una autorización vigente
          que cubra el objetivo, salvo para <code>lab</code> y <code>localhost</code>. El documento firmado se guarda
          fuera de Vigía; aquí queda su referencia (número de contrato, nombre del archivo o enlace).
        </p>

        <form onSubmit={submit} className="form">
          <div className="grid-2">
            <div className="field">
              <label htmlFor={`${uid}-client`}>Cliente</label>
              <input id={`${uid}-client`} value={form.client} onChange={set("client")} required />
            </div>
            <div className="field">
              <label htmlFor={`${uid}-doc`}>Referencia del documento</label>
              <input id={`${uid}-doc`} value={form.documentRef} onChange={set("documentRef")} placeholder="Contrato 114/2026" />
            </div>
            <div className="field">
              <label htmlFor={`${uid}-name`}>Quién firma</label>
              <input id={`${uid}-name`} value={form.signerName} onChange={set("signerName")} required />
            </div>
            <div className="field">
              <label htmlFor={`${uid}-role`}>Cargo</label>
              <input id={`${uid}-role`} value={form.signerRole} onChange={set("signerRole")} required />
            </div>
            <div className="field">
              <label htmlFor={`${uid}-from`}>Vigente desde</label>
              <input id={`${uid}-from`} type="date" value={form.validFrom} onChange={set("validFrom")} required />
            </div>
            <div className="field">
              <label htmlFor={`${uid}-until`}>Vigente hasta (inclusive)</label>
              <input id={`${uid}-until`} type="date" value={form.validUntil} onChange={set("validUntil")} required />
            </div>
          </div>

          <div className="field">
            <label htmlFor={`${uid}-scope`}>Alcance autorizado</label>
            <textarea
              id={`${uid}-scope`}
              value={form.scope}
              onChange={set("scope")}
              rows={2}
              placeholder="cliente.cl, *.cliente.cl, 203.0.113.0/24"
              spellCheck={false}
              aria-describedby={`${uid}-scope-hint`}
              required
            />
            <div id={`${uid}-scope-hint`} className="hint">
              Dominios, <code>*.dominio</code>, IPs o CIDR separados por comas. Debe coincidir con lo que dice el documento firmado.
            </div>
          </div>

          <div className="field">
            <label htmlFor={`${uid}-notes`}>Notas (opcional)</label>
            <textarea id={`${uid}-notes`} value={form.notes} onChange={set("notes")} rows={2} />
          </div>

          {error && (
            <p role="alert" className="error">
              {error}
            </p>
          )}
          <button type="submit" className="primary" disabled={busy}>
            {busy ? "Guardando…" : "Registrar autorización"}
          </button>
        </form>
      </section>

      <section aria-labelledby="auth-lista-titulo" className="panel">
        <h2 id="auth-lista-titulo">Registradas</h2>
        {!items ? (
          <p className="muted">Cargando…</p>
        ) : items.length === 0 ? (
          <p className="muted">Aún no hay autorizaciones.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <caption className="sr-only">Autorizaciones registradas</caption>
              <thead>
                <tr>
                  <th scope="col">Cliente</th>
                  <th scope="col">Alcance</th>
                  <th scope="col">Vigencia</th>
                  <th scope="col">Estado</th>
                  <th scope="col">
                    <span className="sr-only">Acciones</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {items.map((a) => (
                  <tr key={a.id}>
                    <th scope="row">
                      {a.client}
                      <small>
                        {a.signerName} · {a.signerRole}
                        {a.documentRef ? ` · ${a.documentRef}` : ""}
                      </small>
                    </th>
                    <td className="mono">{a.scope}</td>
                    <td>
                      <time dateTime={a.validFrom}>{a.validFrom.slice(0, 10)}</time> al{" "}
                      <time dateTime={a.validUntil}>{a.validUntil.slice(0, 10)}</time>
                    </td>
                    <td>
                      <span className={`status auth-${a.status}`}>{a.status}</span>
                    </td>
                    <td>
                      <button type="button" className="link-danger" onClick={() => remove(a)}>
                        Borrar
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
