import ScanForm from "@/components/ScanForm";
import ScanHistory from "@/components/ScanHistory";

export default function Home() {
  return (
    <>
      <section aria-labelledby="nuevo-titulo" className="panel">
        <h1 id="nuevo-titulo">Nuevo escaneo</h1>
        <ScanForm />
      </section>
      <section aria-labelledby="historial-titulo" className="panel">
        <h2 id="historial-titulo">Historial</h2>
        <ScanHistory />
      </section>
    </>
  );
}
