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
  const isHostedMarketingSite = window.location.hostname === "dipeshmishra1.github.io";
  return (
    <main className="landing">
      <nav className="landing-nav" aria-label="Primary navigation">
        <a className="landing-brand" href="#top" aria-label="TRUST OS home">
          <span className="brand-mark">T</span>
          <strong>TRUST OS</strong>
        </a>
        <div>
          <a href="#capabilities">Capabilities</a>
          <a href="#how-it-works">How it works</a>
          <a href="#security">Security</a>
          {!isHostedMarketingSite && <a href="/#/app">Open console</a>}
          <a className="landing-nav-cta" href={downloadUrl}>Download .zip <span>↓</span></a>
        </div>
      </nav>

      <section className="landing-hero" id="top">
        <div className="landing-copy">
          <span className="landing-kicker"><i /> SELF-HOSTED SECURITY CONTROL PLANE</span>
          <h1>Put a human<br />between <em>intent</em><br />and impact.</h1>
          <p>TRUST OS helps teams govern sensitive AI-agent actions on Linux: review risky operations, verify recovery points, and keep an accountable record.</p>
          <div className="landing-actions">
            <a className="primary-cta" href={downloadUrl}>Download for Linux <span>↓</span></a>
            <a className="secondary-cta" href="#capabilities">Explore capabilities <span>→</span></a>
          </div>
          <p className="landing-requirements">Source package · Docker Engine + Compose v2 · Linux endpoints</p>
        </div>
        <div className="action-map" aria-label="Illustration of the TRUST OS approval flow">
          <div className="map-topline"><span>THE CONTROL BOUNDARY</span><span>01 — 04</span></div>
          <div className="map-step">
            <span className="map-index">01</span>
            <div><strong>Agent proposes an action</strong><small>Tool · operation · target</small></div>
            <span className="map-tag">REQUEST</span>
          </div>
          <div className="map-connector"><span /></div>
          <div className="map-step map-step-active">
            <span className="map-index">02</span>
            <div><strong>Policy checks the request</strong><small>Risk and sensitivity rules</small></div>
            <span className="map-tag">EVALUATE</span>
          </div>
          <div className="map-connector"><span /></div>
          <div className="map-step">
            <span className="map-index">03</span>
            <div><strong>Human reviews when required</strong><small>Approve or deny in the console</small></div>
            <span className="map-tag">REVIEW</span>
          </div>
          <div className="map-connector"><span /></div>
          <div className="map-step">
            <span className="map-index">04</span>
            <div><strong>Runtime enforces the decision</strong><small>One-time permit · exact target</small></div>
            <span className="map-tag">ENFORCE</span>
          </div>
          <div className="map-foot"><span className="map-status" /> A decision trail is recorded at each step</div>
          <span className="map-caption">Illustration of the documented integration flow</span>
        </div>
      </section>

      <section className="landing-strip" aria-label="Deployment model">
        <span>BUILT TO RUN IN YOUR ENVIRONMENT</span>
        <p>Self-hosted <b>·</b> Linux agents <b>·</b> Local-first setup <b>·</b> No hosted backend required</p>
      </section>

      <section id="capabilities" className="landing-features">
        <div className="landing-section-heading">
          <span>WHAT YOU CAN DO</span>
          <h2>One place to see, review, and recover.</h2>
          <p>TRUST OS brings together the operational controls needed to put approval and recovery into an AI-agent workflow.</p>
        </div>
        <div className="feature-grid">
          <article><span className="feature-index">01 / VISIBILITY</span><h3>Know what is connected</h3><p>Enroll Linux agents with separate credentials. Heartbeats update device presence; stale agents are marked offline.</p><span className="feature-note">DEVICE INVENTORY · HEALTH STATUS</span></article>
          <article><span className="feature-index">02 / GOVERNANCE</span><h3>Pause sensitive actions</h3><p>Evaluate tool, action, target, and sensitivity. Destructive requests can wait for an administrator's decision.</p><span className="feature-note">HUMAN APPROVAL · EXPLICIT DENIAL</span></article>
          <article><span className="feature-index">03 / ENFORCEMENT</span><h3>Bind approval to the request</h3><p>Issue a single-use permit for the approved agent, operation, and target. The integration helper rejects replay and mismatches.</p><span className="feature-note">ONE-TIME PERMIT · 15-MINUTE EXPIRY</span></article>
          <article><span className="feature-index">04 / DETECTION</span><h3>Surface unusual file activity</h3><p>The Linux agent compares file hashes and reports bursts of changes as security events for review.</p><span className="feature-note">5+ CHANGES · FIVE-SECOND POLL</span></article>
          <article><span className="feature-index">05 / RECOVERY</span><h3>Check before restoring</h3><p>Create snapshots for allowed paths, verify their SHA-256 integrity, and restore without silently deleting newer files.</p><span className="feature-note">SCOPED PATHS · INTEGRITY CHECK</span></article>
          <article><span className="feature-index">06 / ACCOUNTABILITY</span><h3>Keep an operational record</h3><p>Review a paginated audit trail and generate daily summaries of device coverage, security events, approvals, and recovery.</p><span className="feature-note">AUDIT LOG · DAILY REPORT</span></article>
        </div>
      </section>

      <section id="how-it-works" className="landing-flow">
        <div className="flow-intro"><span>HOW IT FITS</span><h2>Keep the execution path yours.</h2><p>TRUST OS is a control plane and integration layer. Your agent or tool runtime calls the policy gate and must enforce its response before running a sensitive operation.</p><a href={`${repoUrl}#guarded-runtime-integration`}>Read the integration contract <span>↗</span></a></div>
        <div className="flow-code" aria-label="Example policy request">
          <div className="code-bar"><span>REQUEST SHAPE</span><span>POST /api/tools/evaluate</span></div>
          <pre><code>{`{
  "agent": "build-agent",
  "tool": "filesystem",
  "action": "delete",
  "target": "/srv/app/cache",
  "sensitivity": "production"
}`}</code></pre>
          <div className="code-result"><span>DECISION</span><strong>approval_required</strong></div>
          <p>Never execute a destructive action when approval is required. The included TrustGuard helper demonstrates permit enforcement.</p>
        </div>
      </section>

      <section id="security" className="landing-security">
        <div className="security-heading"><span>SECURITY & OPERATIONS</span><h2>Designed for operators who need control, not another black box.</h2></div>
        <div className="security-list">
          <article><span>01</span><div><strong>Run it on your own host</strong><p>Local install defaults to loopback. Optional public access uses HTTPS through Caddy.</p></div></article>
          <article><span>02</span><div><strong>Separate credentials</strong><p>Agent tokens are individually revocable and stored as hashes; admin-only operations require authentication.</p></div></article>
          <article><span>03</span><div><strong>Back up and move on your terms</strong><p>Export the database and snapshots, update while preserving data, or remove containers without purging volumes.</p></div></article>
          <article><span>04</span><div><strong>Know the current limits</strong><p>Activity detection is a polling heuristic—not real-time prevention. TRUST OS does not ship with an AI model or tool runner.</p></div></article>
        </div>
      </section>

      <section id="download" className="landing-download">
        <div><span>GET THE SELF-HOSTED PACKAGE</span><h2>Download the source.<br />Install it on your Linux host.</h2><p>The ZIP contains the application, Docker setup, Linux agent, and install scripts. No hosted service or account required.</p></div>
        <div className="download-card">
          <div className="download-card-top"><span className="download-file">ZIP</span><div><strong>TRUST OS source package</strong><small>Latest source from GitHub · ZIP archive</small></div></div>
          <a className="primary-cta" href={downloadUrl}>Download .zip <span>↓</span></a>
          <p>Requires Docker Engine, Compose v2, Python 3, and curl.</p>
          <a className="download-guide" href={`${repoUrl}#install-for-one-host`}>View install and security notes <span>↗</span></a>
        </div>
      </section>

      <footer className="landing-footer">
        <a className="landing-brand" href="#top"><span className="brand-mark">T</span><strong>TRUST OS</strong></a>
        <span>Self-hosted governance and recovery for Linux agent workflows.</span>
        <a href={repoUrl}>Source repository ↗</a>
      </footer>
    </main>
  );
}

const isLandingPage = !window.location.hash.startsWith("#/app");
createRoot(document.getElementById("root")).render(isLandingPage ? <LandingPage /> : <App />);
