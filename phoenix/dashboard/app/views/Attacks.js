import { when } from '../lib';
import { Empty, Severity } from '../ui';

export default function Attacks({ events }) {
  const flagged = events.filter((e) => e.rule);
  const groups = Object.values(flagged.reduce((all, e) => {
    const group = all[e.rule] || (all[e.rule] = { rule: e.rule, advice: e.advice, count: 0, last: 0, sources: new Set() });
    group.count += 1;
    group.last = Math.max(group.last, e.ts);
    group.sources.add(e.ip);
    return all;
  }, {})).sort((a, b) => b.last - a.last);

  return (
    <>
      <h1>Attack attempts</h1>
      <p className="muted">From sign-ins and blocked requests your connected apps report. Passwords are never sent.</p>
      {groups.length === 0 ? <Empty title="No suspicious activity">Connect an app from Setup to start watching it.</Empty> : (
        <div className="cards">{groups.map((g) => (
          <article className="card" key={g.rule}>
            <Severity value={g.advice.severity} />
            <h2>{g.rule}</h2>
            <p>{g.advice.meaning}</p>
            <p><strong>What to do:</strong> {g.advice.action}</p>
            <p className="muted">{g.count} time(s) from {g.sources.size} address(es), last {when(g.last)}</p>
          </article>
        ))}</div>
      )}
      {events.length > 0 && (
        <>
          <h2>Latest requests</h2>
          <div className="scroll">
            <table>
              <thead><tr><th>Time</th><th>Project</th><th>User name sent</th><th>Result</th><th>Flag</th></tr></thead>
              <tbody>{events.slice(0, 50).map((e) => (
                <tr key={`${e.project_id}-${e.id}`}>
                  <td>{when(e.ts)}</td><td>{e.project_name}</td><td className="mono">{e.username}</td><td>{e.status}</td><td>{e.rule || ''}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </>
      )}
    </>
  );
}
