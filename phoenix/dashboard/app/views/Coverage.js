import { isOpen, when } from '../lib';
import { Empty } from '../ui';

const STATUSES = {
  implemented: 'Implemented',
  partial: 'Partially implemented',
  unsupported: 'Unsupported',
};

const CONFIDENCE = {
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  none: 'None',
};

export default function Coverage({ coverage = [], projects = [], findings = [], blindSpots = [], events = [] }) {
  const counts = coverage.reduce((result, item) => {
    result[item.status] = (result[item.status] || 0) + 1;
    return result;
  }, {});
  const openCount = findings.filter(isOpen).length;
  const acceptedCount = blindSpots.filter((item) => item.status === 'Accepted Risk').length;
  const remediatedCount = findings.filter((item) => ['applied', 'verified', 'resolved'].includes(item.status)).length;
  const lastScan = Math.max(0, ...projects.map((project) => project.lastScan || 0));
  const lastEvent = Math.max(0, ...projects.map((project) => project.runtime_last_event_at || 0),
    ...events.map((event) => event.ts || 0));

  return (
    <>
      <section className="page-heading">
        <div><h1>Detection coverage</h1><p>Deterministic detectors only. Unsupported categories are not assessed.</p></div>
      </section>
      <section className="coverage-summary" aria-label="Detection coverage summary">
        <div><span>Implemented</span><strong>{counts.implemented || 0}</strong><small>Complete category coverage</small></div>
        <div><span>Partial</span><strong>{counts.partial || 0}</strong><small>Limited deterministic detectors</small></div>
        <div><span>Unsupported</span><strong>{counts.unsupported || 0}</strong><small>No category detector</small></div>
        <div><span>Open findings</span><strong>{openCount}</strong><small>{remediatedCount} fixed or resolved</small></div>
        <div><span>Accepted risks</span><strong>{acceptedCount}</strong><small>Recorded in blind spots</small></div>
      </section>

      <section className="coverage-freshness">
        <div><strong>Last scan</strong><span>{when(lastScan)}</span></div>
        <div><strong>Last runtime event</strong><span>{when(lastEvent)}</span></div>
        <p>Missing or stale telemetry is a visibility gap, never evidence that a system is secure.</p>
      </section>
      <p className="coverage-disclaimer">No separate isolated vulnerability lab or scenario-to-finding runner is shipped yet. These ratings describe existing detectors, not demonstrated end-to-end scenario coverage.</p>

      {coverage.length === 0 ? <Empty title="Coverage data unavailable">The backend did not return a detector inventory.</Empty> : (
        <section className="table-scroll">
          <table className="data-table coverage-table">
            <thead><tr><th>Category</th><th>Status</th><th>Detection</th><th>Confidence</th><th>Limitations and remediation</th></tr></thead>
            <tbody>{coverage.map((item) => (
              <tr key={item.category}>
                <td><strong>{item.category}</strong></td>
                <td><span className={`coverage-status ${item.status}`}>{STATUSES[item.status] || item.status}</span></td>
                <td>{item.detectors.length === 0 ? 'None' : item.detectors.map((detector) => (
                  <div className="coverage-detector" key={`${detector.method}-${detector.name}`}>
                    <strong>{detector.method}</strong><small className="cell-sub mono">{detector.name}</small>
                  </div>
                ))}</td>
                <td>{CONFIDENCE[item.confidence] || 'Unknown'}</td>
                <td><span>{item.limits}</span><small className="cell-sub">Next step: {item.recommendation}</small></td>
              </tr>
            ))}</tbody>
          </table>
        </section>
      )}
    </>
  );
}
