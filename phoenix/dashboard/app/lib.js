export const API = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';

export async function request(path, key, { method = 'GET', body } = {}) {
  let response;
  try {
    response = await fetch(`${API}${path}`, {
      method,
      body: body && JSON.stringify(body),
      credentials: 'omit',
      headers: { ...(body && { 'content-type': 'application/json' }), ...(key && { 'x-admin-key': key }) },
    });
  } catch {
    throw new Error('Cannot reach Phoenix. Check that the backend is running on port 8000.');
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const { detail } = data;
    throw new Error(typeof detail === 'string' ? detail : detail?.message || `The request failed (HTTP ${response.status}).`);
  }
  return data;
}

export const when = (seconds) => (seconds
  ? new Date(seconds * 1000).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
  : 'never');

export const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;

const CLOSED = ['applied', 'verified', 'resolved', 'ignored', 'rejected'];
export const isOpen = (finding) => !CLOSED.includes(finding.status);

export function stateOf(finding) {
  if (finding.status === 'awaiting_approval') return 'Fix ready for review';
  if (finding.status === 'repairing' || finding.status === 'applying') return 'Working on it';
  if (finding.status === 'verified' || finding.status === 'applied') return 'Fixed';
  if (finding.status === 'resolved') return 'No longer in the code';
  if (finding.status === 'ignored') return 'Dismissed';
  if (finding.status === 'rejected') return 'Fix declined';
  if (finding.finding_status === 'false_positive') return 'Probably a false alarm';
  if (finding.finding_status === 'confirmed') return 'Confirmed';
  return 'Needs a look';
}

export const SEVERITY = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };

export function downloadReport(findings) {
  const open = findings.filter(isOpen);
  const text = [
    '# Phoenix security report',
    `${new Date().toLocaleString()}. ${plural(open.length, 'open issue')}.`,
    ...open.map((f) => [
      `## ${SEVERITY[f.severity]}: ${f.guide.title} (${f.project_name})`,
      `\`${f.file}:${f.line}\`. ${stateOf(f)}.`,
      `**How it can be attacked.** ${f.attack_scenario || f.guide.attack}`,
      `**How to fix it.**\n${f.guide.fix_steps.map((step) => `- ${step}`).join('\n')}`,
    ].join('\n\n')),
  ].join('\n\n');
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([text], { type: 'text/markdown' }));
  link.download = 'phoenix-report.md';
  link.click();
  URL.revokeObjectURL(link.href);
}
