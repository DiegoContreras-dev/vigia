import { SEVERITY_LABEL, type Severity } from "@/lib/types";

export default function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge sev-${severity}`}>{SEVERITY_LABEL[severity]}</span>;
}
