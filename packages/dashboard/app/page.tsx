export default function Home() {
  return (
    <main style={{ maxWidth: 720, margin: '4rem auto', padding: '0 1.5rem', lineHeight: 1.5 }}>
      <h1>MCP Firewall</h1>
      <p>
        The audit viewer is not built yet. It will show the event timeline, detections with
        highlighted spans, tool-pin alerts and policy decisions (milestone M5).
      </p>
      <p>
        The dashboard reads <code>data/audit.db</code> read-only.
      </p>
    </main>
  );
}
