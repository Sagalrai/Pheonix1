import { useState } from 'react';
import { SEVERITY, stateOf } from './lib';

export const Severity = ({ value }) => <span className={`sev sev-${value}`}>{SEVERITY[value] || value}</span>;

export const Empty = ({ title, children }) => <div className="empty"><h3>{title}</h3><p>{children}</p></div>;

export function IssueRow({ finding, selected, onOpen }) {
  return (
    <button className={`row ${selected ? 'selected' : ''}`} onClick={() => onOpen(finding)} aria-current={selected || undefined}>
      <Severity value={finding.severity} />
      <span className="row-main">
        <strong>{finding.guide.title}</strong>
        <span className="muted mono">{finding.file}:{finding.line}</span>
        {finding.attacks_seen > 0 && <span className="warn">Someone has been probing for this</span>}
      </span>
      <span className="muted">{stateOf(finding)}</span>
    </button>
  );
}

export function Confirm({ label, confirm, onConfirm, className = 'btn', disabled }) {
  const [asking, setAsking] = useState(false);
  if (!asking) return <button className={className} disabled={disabled} onClick={() => setAsking(true)}>{label}</button>;
  return (
    <span className="actions">
      <button className="btn primary" disabled={disabled} onClick={() => { setAsking(false); onConfirm(); }}>{confirm}</button>
      <button className="btn" onClick={() => setAsking(false)}>Cancel</button>
    </span>
  );
}
