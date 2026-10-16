import ScanView from "@/components/ScanView";

export default async function ScanPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <ScanView id={id} />;
}
