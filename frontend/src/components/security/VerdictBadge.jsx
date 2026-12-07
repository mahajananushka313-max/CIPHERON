import { CheckCircle2, EyeOff, Flag, ShieldAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";

export function VerdictBadge({ verdict }) {
  switch (verdict) {
    case "ALLOW":
      return (
        <Badge variant="success">
          <CheckCircle2 className="h-3 w-3" /> ALLOW
        </Badge>
      );
    case "FLAG":
    case "WARN":
      return (
        <Badge variant="warning">
          <Flag className="h-3 w-3" /> {verdict}
        </Badge>
      );
    case "REDACT":
      return (
        <Badge variant="info">
          <EyeOff className="h-3 w-3" /> REDACT
        </Badge>
      );
    case "BLOCK":
      return (
        <Badge variant="danger">
          <ShieldAlert className="h-3 w-3" /> BLOCK
        </Badge>
      );
    default:
      return <Badge variant="secondary">{verdict}</Badge>;
  }
}

export function SeverityBadge({ severity }) {
  const norm = (severity || "").toLowerCase();
  switch (norm) {
    case "critical":
      return <Badge variant="danger">CRITICAL</Badge>;
    case "high":
      return <Badge variant="warning">HIGH</Badge>;
    case "medium":
      return <Badge variant="info">MEDIUM</Badge>;
    case "low":
      return <Badge variant="secondary">LOW</Badge>;
    default:
      return <Badge variant="outline">NONE</Badge>;
  }
}
