import { AlertCircle, AlertTriangle, CheckCircle2, Info } from "lucide-react";
import type { Severity } from "../types/ahs";

const STYLES: Record<Severity, string> = {
  Critical: "bg-red-50 text-red-700 border-red-200",
  Caution: "bg-amber-50 text-amber-800 border-amber-200",
  Repaired: "bg-sky-50 text-sky-700 border-sky-200",
  Informational: "bg-slate-100 text-slate-700 border-slate-200",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const Icon =
    severity === "Critical"
      ? AlertCircle
      : severity === "Caution"
      ? AlertTriangle
      : severity === "Repaired"
      ? CheckCircle2
      : Info;

  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium border ${STYLES[severity]}`}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" />
      {severity}
    </span>
  );
}
