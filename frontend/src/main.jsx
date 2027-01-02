import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";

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
        <div className="profile"><div className="avatar">DM</div><div><strong>Dipesh Mishra</strong><span>Administrator</span></div></div>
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
  const pilotUrl = "https://github.com/dipeshmishra1/trust-os/issues/new?title=TRUST%20OS%20pilot%20access";
  const repoUrl = "https://github.com/dipeshmishra1/trust-os";
  return (
    <main className="landing">
      <nav className="landing-nav" aria-label="Primary navigation">
        <a className="landing-brand" href="/trust-os/" aria-label="TRUST OS home">
          <span className="brand-mark">T</span>
          <strong>TRUST OS</strong>
        </a>
        <div>
          <a href="#features">Features</a>
          <a href="#security">Security</a>
          <a className="landing-nav-cta" href={pilotUrl} target="_blank" rel="noreferrer">Request pilot</a>
        </div>
      </nav>

      <section className="landing-hero">
        <div className="landing-copy">
          <span className="landing-kicker">AI ACTION GOVERNANCE</span>
          <h1>Give AI agents speed.<br /><em>Keep humans in control.</em></h1>
          <p>TRUST OS governs destructive AI actions across Linux endpoints, requires approval, verifies recovery, and preserves every decision.</p>
          <div className="landing-actions">
            <a className="primary-cta" href={pilotUrl} target="_blank" rel="noreferrer">Request early access <span>→</span></a>
            <a className="secondary-cta" href={repoUrl} target="_blank" rel="noreferrer">Explore the product</a>
          </div>
        </div>
        <div className="product-preview" aria-label="TRUST OS control plane preview">
          <div className="preview-topbar"><span /><span /><span /><b>TRUST OS</b></div>
          <div className="preview-body">
            <aside><b>T</b><span className="preview-active" /><span /><span /><span /></aside>
            <div className="preview-content">
              <div className="preview-heading"><div><small>CONTROL PLANE</small><strong>Overview</strong></div><span>● SYSTEM LIVE</span></div>
              <div className="preview-stats">
                <div><small>Devices</small><strong>24</strong><span>22 online</span></div>
                <div><small>Incidents</small><strong>7</strong><span>2 critical</span></div>
                <div><small>Approvals</small><strong>3</strong><span>pending review</span></div>
                <div><small>Snapshots</small><strong>18</strong><span>verified</span></div>
              </div>
              <div className="preview-panels">
                <div><b>Security timeline</b><p><i />Rapid file-change pattern detected</p><p><i />New endpoint enrolled</p><p><i />Snapshot integrity verified</p></div>
                <div><b>Approval queue</b><p><i />filesystem:delete <button>Approve</button></p><p><i />agent:deploy <button>Approve</button></p></div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section className="landing-proof" aria-label="Core capabilities">
        <div><strong>Linux endpoint visibility</strong><span>Heartbeat and activity telemetry</span></div>
        <div><strong>Approval-gated actions</strong><span>One-time, target-bound permits</span></div>
        <div><strong>Verified recovery</strong><span>Hash-checked snapshot restores</span></div>
        <div><strong>Tamper-evident audit</strong><span>Actor, action, and decision trail</span></div>
      </section>

      <section id="features" className="landing-features">
        <div className="landing-section-heading"><span>ONE CONTROL PLANE</span><h2>From risky intent to verified outcome.</h2></div>
        <div className="feature-grid">
          <article><span>01</span><h3>Detect</h3><p>Monitor Linux endpoint activity and surface rapid file-change patterns and security events.</p></article>
          <article><span>02</span><h3>Govern</h3><p>Require human approval for destructive or sensitive AI operations before execution can proceed.</p></article>
          <article><span>03</span><h3>Recover</h3><p>Create and restore snapshots with integrity checks and clearly scoped recovery roots.</p></article>
        </div>
      </section>

      <section id="security" className="landing-security">
        <div><span>BUILT FOR TRUST</span><h2>Security constraints are the product—not an afterthought.</h2></div>
        <ul>
          <li>Separate, revocable agent identities</li>
          <li>15-minute approval expiry and replay protection</li>
          <li>Exact action and target permit enforcement</li>
          <li>Admin-only audit and recovery operations</li>
        </ul>
      </section>

      <section className="landing-final">
        <span>PILOT PROGRAM</span>
        <h2>Protect the next AI action before it happens.</h2>
        <a href={pilotUrl} target="_blank" rel="noreferrer">Request pilot access →</a>
      </section>

      <footer className="landing-footer">
        <a className="landing-brand" href="/trust-os/"><span className="brand-mark">T</span><strong>TRUST OS</strong></a>
        <span>Linux endpoint security for the AI-action era.</span>
      </footer>
    </main>
  );
}

const isLandingPage = !window.location.hash.startsWith("#/app");
createRoot(document.getElementById("root")).render(isLandingPage ? <LandingPage /> : <App />);
