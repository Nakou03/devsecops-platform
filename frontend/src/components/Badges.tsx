import type { Action, Decision, Severity } from "../api";
import { SEVERITY_LABEL } from "../format";

const DECISION: Record<Decision, string> = { pass: "Validé", warn: "Avertissement", fail: "Bloqué" };
const ACTION: Record<Action, string> = { block: "Bloquant", warn: "Avertissement", none: "Informatif" };

export function DecisionBadge({ decision }: { decision: Decision }) {
  return <span className={`badge decision-${decision}`}>{DECISION[decision]}</span>;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge sev sev-${severity.toLowerCase()}`}>{SEVERITY_LABEL[severity]}</span>;
}

export function ActionBadge({ action }: { action: Action }) {
  return <span className={`badge action-${action}`}>{ACTION[action]}</span>;
}
