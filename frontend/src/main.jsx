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
  const [source, setSource] = useState("/tmp/trust-os/demo");
  const [authenticated, setAuthenticated] = useState(() => Boolean(localStorage.getItem("trust-os-admin-token")));
  const [loginToken, setLoginToken] = useState("");
  const [loginError, setLoginError] = useState("");

  const refresh = () => api("/api/dashboard").then(setData).catch((error) => {
    if (String(error).includes("401")) setAuthenticated(false);
  });
  useEffect(() => {
    if (!authenticated) return;
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [authenticated]);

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

  async function evaluateTool() {
    await api("/api/tools/evaluate", {
      method: "POST",
      body: JSON.stringify({
        agent: "demo-coding-agent",
        tool: "filesystem",
        action: "bulk_delete",
        target: "/production",
        sensitivity: "production",
      }),
    }).then(() => setNotice("High-risk AI action sent for approval"));
    refresh();
  }

  async function report() {
    await api("/api/reports/daily", { method: "POST" })
      .then((report) => setNotice(`Daily report generated: ${report.coverage.devices} device(s)`));
  }

  const pages = ["Overview", "Devices", "Incidents", "Approvals", "Recovery", "Reports"];
  const pending = data.approvals.filter((item) => item.status === "pending");
  const critical = data.events.filter((item) => item.severity === "critical").length;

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
        <button className="settings"><span>{icons.settings}</span>Settings</button>
        <div className="profile"><div className="avatar">DM</div><div><strong>Dipesh Mishra</strong><span>Administrator</span></div></div>
      </aside>
      <main>
        <header>
          <div><span className="eyebrow">CONTROL PLANE</span><h1>{active}</h1></div>
          <div className="header-actions"><span className="live">● SYSTEM LIVE</span><button onClick={evaluateTool}>+ Simulate AI action</button></div>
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

createRoot(document.getElementById("root")).render(<App />);
