export default function Settings({ health }) {
  const checks = [
    ['Semgrep', health.semgrep_installed, 'Install with ./setup.sh'],
    ['Docker', health.docker_available, 'Start Docker to verify proposed fixes'],
    ['Test image', health.sandbox_ready, 'Build with docker build -t phoenix-sandbox docker/test-environment'],
  ];

  return (
    <>
      <section className="page-heading"><div><h1>Settings</h1><p>System status and project preferences</p></div></section>
      <section className="section-block">
        <div className="section-title"><h2>System</h2></div>
        <div className="settings-list">
          {checks.map(([name, ready, help]) => (
            <div className="settings-row" key={name}>
              <span className={`status-dot ${ready ? 'healthy' : 'warning'}`} />
              <strong>{name}</strong>
              <span className={ready ? 'text-healthy' : 'text-warning'}>{ready ? 'Ready' : 'Not ready'}</span>
              {!ready && <small>{help}</small>}
            </div>
          ))}
        </div>
      </section>
      <p className="table-note">Source findings use local Semgrep rules only. AI analysis and generated repairs are disabled.</p>
      <footer className="settings-footer">Phoenix · Local security workspace</footer>
    </>
  );
}
