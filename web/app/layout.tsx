import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "Vigía — escáner de seguridad",
  description: "Escáner personal de seguridad web, recon y puertos para objetivos autorizados.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="es">
      <body>
        <a className="skip" href="#contenido">
          Saltar al contenido
        </a>
        <header className="site-header">
          <nav aria-label="Principal">
            <Link href="/" className="brand">
              <span aria-hidden="true" className="brand-mark">
                ◉
              </span>
              Vigía
            </Link>
            <Link href="/">Escaneos</Link>
            <Link href="/autorizaciones">Autorizaciones</Link>
          </nav>
          <p className="tagline">Solo contra objetivos tuyos o autorizados</p>
        </header>
        <main id="contenido">{children}</main>
        <footer className="site-footer">
          <p>
            Herramienta de uso local. Escanear sistemas ajenos sin permiso es ilegal; la allowlist del servidor es la
            que decide qué se puede tocar.
          </p>
        </footer>
      </body>
    </html>
  );
}
