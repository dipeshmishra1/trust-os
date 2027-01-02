import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import "./landing.css";

const icons = {
  overview: "⌂", devices: "▦", incidents: "△", approvals: "✓",
  recovery: "↺", reports: "≡", settings: "⚙",
};

async function api(path, options = {}) {
  const token = localStorage.getItem("trust-os-admin-token");
  const response = await fetch(path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options.headers,
    },
  });
  if (!response.ok) throw new Error(await response.text());
  return response.json();
}

function App() {
  const [active, setActive] = useState("Overview");
  const [data, setData] = useState({ devices: [], events: [], approvals: [], snapshots: [] });
  const [notice, setNotice] = useState("");
  const [source, setSource] = useState("/srv/trust-os/watch");
  const [authenticated, setAuthenticated] = useState(() => Boolean(localStorage.getItem("trust-os-admin-token")));
  const [loginToken, setLoginToken] = useState("");
  const [loginError, setLoginError] = useState("");
  const [agents, setAgents] = useState([]);
  const [agentName, setAgentName] = useState("");
  const [issuedAgent, setIssuedAgent] = useState(null);
  const [agentError, setAgentError] = useState("");
  const [audit, setAudit] = useState({ items: [], total: 0, next_cursor: null });
  const [auditError, setAuditError] = useState("");

  const refresh = () => api("/api/dashboard").then(setData).catch((error) => {
    if (String(error).includes("401")) setAuthenticated(false);
  });
  async function loadAudit(cursor = null, append = false) {
    try {
      const query = cursor
        ? `?limit=100&cursor=${encodeURIComponent(cursor)}`
        : "?limit=100";
      const result = await api(`/api/audit${query}`);
      setAudit((current) => ({
        ...result,
        items: append ? [...current.items, ...result.items] : result.items,
      }));
      setAuditError("");
    } catch (error) {
      setAuditError(error.message);
    }
  }

  useEffect(() => {
    if (!authenticated) return;
    refresh();
    api("/api/agents").then(setAgents).catch((error) => setAgentError(error.message));
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [authenticated]);

  useEffect(() => {
    if (authenticated && active === "Audit log") loadAudit();
  }, [authenticated, active]);

  async function login(event) {
    event.preventDefault();
    try {
      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: loginToken }),
      });
      if (!response.ok) throw new Error("Invalid admin token");
      localStorage.setItem("trust-os-admin-token", loginToken);
      setLoginError("");
      setAuthenticated(true);
    } catch (error) {
      setLoginError(error.message);
    }
  }

  async function decide(id, decision) {
    await api(`/api/approvals/${id}/decision`, {
      method: "POST", body: JSON.stringify({ decision, approver: "console-admin" }),
    });
    setNotice(`Approval ${decision}`);
    refresh();
  }

  async function snapshot() {
    await api("/api/snapshots", {
      method: "POST",
      body: JSON.stringify({ name: `Snapshot ${new Date().toLocaleTimeString()}`, source }),
    }).then(() => setNotice("Verified snapshot created"));
    refresh();
  }

  async function restore(id) {
    await api(`/api/snapshots/${id}/restore`, { method: "POST" })
      .then(() => setNotice("Snapshot restored and integrity checked"));
    refresh();
  }

  async function report() {
    await api("/api/reports/daily", { method: "POST" })
      .then((report) => setNotice(`Daily report generated: ${report.coverage.devices} device(s)`));
  }

  async function createAgent(event) {
    event.preventDefault();
    try {
      const created = await api("/api/agents", {
        method: "POST",
        body: JSON.stringify({ name: agentName }),
      });
      setIssuedAgent(created);
      setAgentName("");
      setAgentError("");
      setAgents(await api("/api/agents"));
    } catch (error) {
      setAgentError(error.message);
    }
  }

  async function revokeAgent(id) {
    try {
      await api(`/api/agents/${id}`, { method: "DELETE" });
      setAgents(await api("/api/agents"));
      setAgentError("");
    } catch (error) {
      setAgentError(error.message);
    }
  }

  const pages = ["Overview", "Devices", "Incidents", "Approvals", "Recovery", "Reports", "Audit log", "Settings"];
  const pending = data.approvals.filter((item) => item.status === "pending");
  const critical = data.events.filter((item) => item.severity === "critical").length;

  function signOut() {
    localStorage.removeItem("trust-os-admin-token");
    setAuthenticated(false);
    setData({ devices: [], events: [], approvals: [], snapshots: [] });
    setAgents([]);
    setIssuedAgent(null);
    setAudit({ items: [], total: 0, next_cursor: null });
  }

  if (!authenticated) {
    return (
      <main className="login-shell">
        <form className="login-card" onSubmit={login}>
          <div className="brand-mark">T</div>
          <h1>TRUST OS</h1>
          <p>Administrator sign-in</p>
          <input
            type="password"
            value={loginToken}
            onChange={(event) => setLoginToken(event.target.value)}
            placeholder="Admin token"
            autoComplete="current-password"
          />
          {loginError && <small className="login-error">{loginError}</small>}
          <button type="submit">Sign in</button>
        </form>
      </main>
    );
  }

  return (
    <div className="shell">
      <aside>
        <div className="brand"><div className="brand-mark">T</div><div><strong>TRUST OS</strong><span>Security Control Plane</span></div></div>
        <nav>
          {pages.map((page) => (
            <button key={page} className={active === page ? "active" : ""} onClick={() => setActive(page)}>
              <span className="nav-icon">{icons[page.toLowerCase()] ?? icons.overview}</span>{page}
              {page === "Approvals" && pending.length > 0 && <b>{pending.length}</b>}
            </button>
          ))}
        </nav>
        <div className="profile"><div className="avatar">A</div><div><strong>Workspace admin</strong><span>Administrator</span></div></div>
      </aside>
      <main>
        <header>
          <div><span className="eyebrow">CONTROL PLANE</span><h1>{active}</h1></div>
          <div className="header-actions"><span className="live">● CONTROL PLANE</span><button onClick={signOut}>Sign out</button></div>
        </header>
        {notice && <div className="notice">{notice}<button onClick={() => setNotice("")}>×</button></div>}

        {active === "Overview" && (
          <>
            <div className="stats">
              <Stat title="Monitored devices" value={data.devices.length} detail={`${data.devices.filter(d => d.status === "online").length} online`} tone="green" />
              <Stat title="Open incidents" value={data.events.length} detail={`${critical} critical`} tone="red" />
              <Stat title="Pending approvals" value={pending.length} detail="requires review" tone="amber" />
              <Stat title="Verified snapshots" value={data.snapshots.length} detail="ready to restore" tone="blue" />
            </div>
            <div className="grid">
              <section className="panel timeline-panel">
                <PanelTitle title="Security timeline" action="View incidents" />
                {data.events.length ? data.events.map((event) => (
                  <div className="timeline-item" key={event.id}>
                    <span className={`severity ${event.severity}`}></span>
                    <div><strong>{event.title}</strong><p>{event.detail}</p></div>
                    <time>{new Date(event.created_at).toLocaleTimeString()}</time>
                  </div>
                )) : <Empty text="No security events. Start the Linux agent to see telemetry." />}
              </section>
              <section className="panel">
                <PanelTitle title="AI action queue" action="View approvals" />
                {pending.length ? pending.slice(0, 4).map((item) => (
                  <div className="approval" key={item.id}>
                    <div className="risk">HIGH</div>
                    <div><strong>{item.action}</strong><p>{item.target}</p></div>
                    <button onClick={() => decide(item.id, "approved")}>Approve</button>
                  </div>
                )) : <Empty text="No actions awaiting approval." />}
              </section>
            </div>
          </>
        )}

        {active === "Devices" && <section className="panel"><PanelTitle title="Endpoint inventory" /><Table headers={["Device", "Platform", "Status", "Coverage", "Last seen"]}>
          {data.devices.map(d => <tr key={d.id}><td><strong>{d.name}</strong><small>{d.id}</small></td><td>{d.platform}</td><td><span className="status">{d.status}</span></td><td>{d.coverage}</td><td>{new Date(d.last_seen).toLocaleString()}</td></tr>)}
        </Table>{!data.devices.length && <Empty text="No enrolled devices." />}</section>}

        {active === "Incidents" && <section className="panel"><PanelTitle title="Incident events" />{data.events.map(e => <div className="incident" key={e.id}><span className={`badge ${e.severity}`}>{e.severity}</span><div><strong>{e.title}</strong><p>{e.detail}</p></div></div>)}{!data.events.length && <Empty text="No incidents recorded." />}</section>}

        {active === "Approvals" && <section className="panel"><PanelTitle title="Human approval center" />{data.approvals.map(item => <div className="approval-card" key={item.id}><div><span className={`badge ${item.status}`}>{item.status}</span><h3>{item.action}</h3><p>{item.target}</p><small>{item.reason}</small></div>{item.status === "pending" && <div className="decision"><button className="deny" onClick={() => decide(item.id, "denied")}>Deny</button><button onClick={() => decide(item.id, "approved")}>Approve</button></div>}</div>)}{!data.approvals.length && <Empty text="No AI actions have been evaluated." />}</section>}

        {active === "Recovery" && <section className="panel recovery"><PanelTitle title="Verified snapshots" /><div className="source-row"><input value={source} onChange={e => setSource(e.target.value)} /><button onClick={snapshot}>Create snapshot</button></div>{data.snapshots.map(s => <div className="snapshot" key={s.id}><div className="check">✓</div><div><strong>{s.name}</strong><p>{s.source}</p><small>{s.sha256}</small></div><button onClick={() => restore(s.id)}>Restore</button></div>)}{!data.snapshots.length && <Empty text="Create a snapshot to begin recovery testing." />}</section>}

        {active === "Reports" && <section className="panel report"><PanelTitle title="Security reporting" /><div className="report-card"><span>DAILY</span><h3>Daily security summary</h3><p>Coverage, threats, approvals, and recovery health.</p><button onClick={report}>Generate report</button></div></section>}

        {active === "Audit log" && (
          <section className="panel">
            <div className="panel-title">
              <h2>Audit trail ({audit.total})</h2>
              <button onClick={() => loadAudit()}>Refresh</button>
            </div>
            {auditError && <p className="login-error">{auditError}</p>}
            <div className="table-wrap">
              <table>
                <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Result</th><th>Details</th></tr></thead>
                <tbody>
                  {audit.items.map((entry) => (
                    <tr key={entry.id}>
                      <td>{new Date(entry.created_at).toLocaleString()}</td>
                      <td>{entry.actor}</td>
                      <td>{entry.action}</td>
                      <td>{entry.result}</td>
                      <td><code className="audit-detail">{entry.detail}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!audit.items.length && !auditError && <Empty text="No audit events recorded." />}
            {audit.next_cursor && (
              <button
                className="load-more"
                onClick={() => loadAudit(audit.next_cursor, true)}
              >
                Load older events
              </button>
            )}
          </section>
        )}

        {active === "Settings" && (
          <section className="panel settings-panel">
            <PanelTitle title="Endpoint agents" />
            <p className="settings-intro">Create a unique credential for each Linux agent. The token is shown once; revoke and replace it if lost.</p>
            <form className="source-row" onSubmit={createAgent}>
              <input
                value={agentName}
                onChange={(event) => setAgentName(event.target.value)}
                placeholder="Agent name"
                maxLength={128}
                required
              />
              <button type="submit">Create agent</button>
            </form>
            {agentError && <p className="login-error">{agentError}</p>}
            {issuedAgent && (
              <div className="agent-token">
                <strong>Copy this token now; it will not be shown again.</strong>
                <p>Agent ID: <code>{issuedAgent.id}</code></p>
                <input value={issuedAgent.token} readOnly onFocus={(event) => event.target.select()} />
              </div>
            )}
            {agents.map((agent) => (
              <div className="agent-row" key={agent.agent_id}>
                <div>
                  <strong>{agent.name}</strong>
                  <small>{agent.agent_id}</small>
                </div>
                <span className={`badge ${agent.revoked_at ? "denied" : "approved"}`}>
                  {agent.revoked_at ? "revoked" : "active"}
                </span>
                {!agent.revoked_at && <button onClick={() => revokeAgent(agent.agent_id)}>Revoke</button>}
              </div>
            ))}
            {!agents.length && <Empty text="No agents registered." />}
          </section>
        )}
      </main>
    </div>
  );
}

function Stat({ title, value, detail, tone }) {
  return <section className="stat"><div className={`stat-icon ${tone}`}></div><span>{title}</span><strong>{value}</strong><small>{detail}</small></section>;
}
function PanelTitle({ title, action }) { return <div className="panel-title"><h2>{title}</h2>{action && <button>{action} →</button>}</div>; }
function Empty({ text }) { return <div className="empty"><div>◇</div><p>{text}</p></div>; }
function Table({ headers, children }) { return <div className="table-wrap"><table><thead><tr>{headers.map(h => <th key={h}>{h}</th>)}</tr></thead><tbody>{children}</tbody></table></div>; }

function LandingPage() {
  const repoUrl = "https://github.com/dipeshmishra1/trust-os";
  const downloadUrl = "https://github.com/dipeshmishra1/trust-os/archive/refs/heads/main.zip";
  const [menuOpen, setMenuOpen] = useState(false);
  return (
    <main className="landing">
      <header className="reference-topbar">
        <a className="reference-brand" href="#home" aria-label="TRUST OS home">
          <svg viewBox="0 0 48 54" aria-hidden="true"><path d="M24 2 44 10v15c0 13-8.2 21.2-20 27C12.2 46.2 4 38 4 25V10L24 2Z" fill="none" stroke="currentColor" strokeWidth="4"/><path d="M13 19h22M24 15v25M17 20l7 8 7-8" fill="none" stroke="currentColor" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round"/></svg>
          <span>TRUST <b>OS</b></span>
        </a>
        <button className="reference-nav-toggle" aria-label={menuOpen ? "Close menu" : "Open menu"} aria-expanded={menuOpen} onClick={() => setMenuOpen(!menuOpen)}><i /><i /></button>
        <nav className={`reference-nav ${menuOpen ? "open" : ""}`} aria-label="Primary navigation">
          <a className="selected" href="#home" aria-current="page" onClick={() => setMenuOpen(false)}>Home</a>
          <a href="#features" onClick={() => setMenuOpen(false)}>Features</a>
          <a href="#solutions" onClick={() => setMenuOpen(false)}>Solutions <span>⌄</span></a>
          <a href="#platform" onClick={() => setMenuOpen(false)}>Platform</a>
          <a href="#resources" onClick={() => setMenuOpen(false)}>Resources <span>⌄</span></a>
          <a href="#about" onClick={() => setMenuOpen(false)}>About</a>
        </nav>
        <a className="reference-header-cta" href={downloadUrl}>Download .zip <span>↓</span></a>
      </header>

      <section className="reference-hero" id="home">
        <div className="reference-hero-content">
          <div className="reference-pill"><i /> SELF-HOSTED LINUX SECURITY CONTROL PLANE</div>
          <h1>TRUST <span>OS</span></h1>
          <h2>Secure. Control. Trust.</h2>
          <p>Monitor Linux endpoints, review sensitive agent actions, verify recovery snapshots, and keep an accountable activity record—all on infrastructure you control.</p>
          <div className="reference-hero-buttons">
            <a className="reference-primary" href="#features">Explore Features <span>→</span></a>
            <a className="reference-secondary" href={`${repoUrl}#install-for-one-host`}><span className="reference-play">↗</span> Read the install guide</a>
          </div>
          <div className="reference-trust-points">
            <div><span className="reference-mini-shield">✓</span><p><b>Self-hosted</b><small>Runs on your host</small></p></div>
            <div><span className="reference-globe-icon">◎</span><p><b>Linux endpoints</b><small>Agent health &amp; telemetry</small></p></div>
            <div><span className="reference-bolt">ϟ</span><p><b>Human approvals</b><small>Review sensitive actions</small></p></div>
          </div>
        </div>
        <div className="reference-hero-visual"><img src={`${import.meta.env.BASE_URL}assets/trust-shield-globe.jpg`} alt="Illustrative TRUST OS shield above a connected digital globe" /></div>
      </section>

      <section className="reference-feature-row" id="features">
        <a className="reference-feature-card" href="#solutions"><span className="reference-feature-icon">▦</span><div><h3>Linux Endpoint Visibility</h3><p>Track enrolled agents, heartbeat status, and watched-folder activity.</p></div><span className="reference-arrow">→</span></a>
        <a className="reference-feature-card" href="#solutions"><span className="reference-feature-icon">♙</span><div><h3>Human-Controlled Actions</h3><p>Evaluate requests and require approval for sensitive operations.</p></div><span className="reference-arrow">→</span></a>
        <a className="reference-feature-card" href="#solutions"><span className="reference-feature-icon">✣</span><div><h3>Verified Recovery</h3><p>Create SHA-256 verified snapshots and restore allowed paths.</p></div><span className="reference-arrow">→</span></a>
        <a className="reference-feature-card" href="#solutions"><span className="reference-feature-icon">ϟ</span><div><h3>Audit &amp; Reporting</h3><p>Review decisions, incidents, and daily security summaries.</p></div><span className="reference-arrow">→</span></a>
      </section>

      <section className="reference-ecosystem" id="platform">
        <div className="reference-dashboard-frame"><img src={`${import.meta.env.BASE_URL}assets/dashboard-preview.jpg`} alt="Illustrative TRUST OS dashboard concept; not live monitoring data" /><p>Illustrative dashboard concept—not live monitoring data.</p></div>
        <div className="reference-ecosystem-copy">
          <div className="reference-kicker">CONTROL THAT RUNS IN YOUR ENVIRONMENT</div>
          <h2>Linux telemetry.<br />Human decisions.<br />Verified recovery.</h2>
          <p>TRUST OS is a self-hosted control plane for Linux agents. It records endpoint activity, gates sensitive actions for review, and verifies snapshots before restore.</p>
          <a className="reference-outline-link" href={`${repoUrl}#guarded-runtime-integration`}>Read the integration guide <span>→</span></a>
        </div>
      </section>

      <section className="reference-modules" id="solutions">
        <div className="reference-section-intro"><div className="reference-kicker">WHAT TRUST OS DOES TODAY</div><h2>A focused platform. <span>Six practical controls.</span></h2><p>Built around the operational safeguards in the current Linux pilot.</p></div>
        <div className="reference-module-grid">
          <article><small>01 / ENROLL</small><div className="reference-module-symbol">◎</div><h3>Agent credentials</h3><p>Issue separate, revocable credentials for each Linux endpoint agent.</p></article>
          <article><small>02 / MONITOR</small><div className="reference-module-symbol">⌁</div><h3>Endpoint telemetry</h3><p>Track agent heartbeats and poll watched folders for bursts of file changes.</p></article>
          <article><small>03 / EVALUATE</small><div className="reference-module-symbol">◈</div><h3>Action policy gate</h3><p>Evaluate tool, action, target, and sensitivity before an operation proceeds.</p></article>
          <article><small>04 / APPROVE</small><div className="reference-module-symbol">⌗</div><h3>Human approvals</h3><p>Require explicit review and issue a one-time permit for approved requests.</p></article>
          <article><small>05 / RECOVER</small><div className="reference-module-symbol">↶</div><h3>Verified snapshots</h3><p>Check snapshot integrity before restoring files to allowed paths.</p></article>
          <article><small>06 / REPORT</small><div className="reference-module-symbol">✳</div><h3>Audit &amp; summaries</h3><p>Review a paginated activity trail and generate daily security reports.</p></article>
        </div>
      </section>

      <section className="reference-about" id="about">
        <div><div className="reference-kicker">SCOPE &amp; OPERATING MODEL</div><h2>Self-hosted.<br /><span>Human-governed.</span><br />Linux-first.</h2></div>
        <p>TRUST OS is an early self-hosted control-plane pilot—not an endpoint security suite or autonomous AI agent. File-change alerts are based on polling heuristics, and your agent runtime must enforce every approval decision.</p>
      </section>

      <footer className="reference-footer" id="resources">
        <a className="reference-brand" href="#home"><svg viewBox="0 0 48 54" aria-hidden="true"><path d="M24 2 44 10v15c0 13-8.2 21.2-20 27C12.2 46.2 4 38 4 25V10L24 2Z" fill="none" stroke="currentColor" strokeWidth="4"/><path d="M13 19h22M24 15v25M17 20l7 8 7-8" fill="none" stroke="currentColor" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round"/></svg><span>TRUST <b>OS</b></span></a>
        <p>© {new Date().getFullYear()} TRUST OS · Linux-first, self-hosted security controls.</p>
        <a href={`${repoUrl}#install-for-one-host`}>Source &amp; install guide ↗</a>
        <a href="#home">Back to top ↑</a>
      </footer>
    </main>
  );
}

const isLandingPage = !window.location.hash.startsWith("#/app");
createRoot(document.getElementById("root")).render(isLandingPage ? <LandingPage /> : <App />);
