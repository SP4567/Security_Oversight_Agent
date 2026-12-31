import secrets
from typing import Tuple


def build_console_html() -> Tuple[str, str]:
    """Return (html_body, csp_header_value) for the production reviewer console.

    Security invariants:
    - Zero external CDNs, fonts, or third-party scripts.
    - Random per-response CSP nonce on the sole inline script block.
    - Strict CSP: frame-ancestors 'none', base-uri 'none', form-action 'none'.
    - Reviewer token is kept strictly in JS memory (never cookies/localStorage/sessionStorage).
    - All API-sourced values are rendered via DOM textContent (never innerHTML).
    """
    script_nonce = secrets.token_urlsafe(18)
    style_nonce = secrets.token_urlsafe(18)
    csp = (
        f"default-src 'self'; "
        f"script-src 'nonce-{script_nonce}'; "
        f"style-src 'nonce-{style_nonce}'; "
        f"connect-src 'self'; "
        f"img-src 'none'; "
        f"object-src 'none'; "
        f"base-uri 'none'; "
        f"form-action 'none'; "
        f"frame-ancestors 'none'"
    )
    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Security Oversight — Control Plane</title>
  <style nonce="{style_nonce}">
    :root {{
      color-scheme: dark;
      --bg: #080c13;
      --bg-elev: #0d131d;
      --panel: #111926;
      --panel-hover: #162030;
      --border: #202c3f;
      --border-strong: #2d3d56;
      --text: #edf2f7;
      --text-soft: #b6c2d3;
      --muted: #7c8da6;
      --accent: #3b82f6;
      --accent-soft: rgba(59, 130, 246, 0.14);
      --ok: #22c55e;
      --ok-soft: rgba(34, 197, 94, 0.14);
      --warn: #f59e0b;
      --warn-soft: rgba(245, 158, 11, 0.14);
      --danger: #ef4444;
      --danger-soft: rgba(239, 68, 68, 0.14);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    html, body {{ height: 100%; }}
    body {{
      margin: 0;
      font-family: var(--sans);
      background: radial-gradient(circle at top right, #111a2b 0%, var(--bg) 52%);
      color: var(--text);
      font-size: 14px;
      line-height: 1.5;
    }}
    button, input, select, textarea {{
      font: inherit;
      color: var(--text);
    }}
    .hidden {{ display: none !important; }}
    .mono {{ font-family: var(--mono); }}
    .m0 {{ margin: 0; }}
    .mt0 {{ margin-top: 0; }}
    .mb-xs {{ margin-bottom: 0.45rem; }}
    .mb-sm {{ margin-bottom: 0.5rem; }}
    .mb-md {{ margin-bottom: 0.75rem; }}
    .mb-lg {{ margin-bottom: 1rem; }}
    .select-sm {{ padding: 0.42rem 0.6rem; font-size: 0.8rem; }}
    .flex-between {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 0.75rem; flex-wrap: wrap; }}
    .flex-between-center {{ display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; }}
    .tool-heading {{ margin: 0; font-size: 1.15rem; }}
    .reason-text {{ margin: 0.3rem 0 0.6rem; }}
    .goal-text {{ margin: 0.3rem 0 0; }}
    .soft-text {{ margin: 0.3rem 0 0; color: var(--text-soft); }}
    .confirm-bar {{
      margin-top: 0.65rem;
      padding: 0.75rem 0.9rem;
      border-radius: 8px;
      border: 1px solid rgba(245, 158, 11, 0.45);
      background: var(--warn-soft);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.75rem;
      flex-wrap: wrap;
    }}
    .confirm-bar strong {{ color: #fde68a; font-size: 0.83rem; }}
    .confirm-actions {{ display: flex; gap: 0.5rem; }}

    /* ---- Login ---- */
    .login-wrap {{
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 1.5rem;
    }}
    .login-card {{
      width: 100%;
      max-width: 440px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 2rem;
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.55);
    }}
    .brand-mark {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 40px;
      height: 40px;
      border-radius: 10px;
      background: var(--accent-soft);
      border: 1px solid rgba(59, 130, 246, 0.35);
      color: #60a5fa;
      flex-shrink: 0;
    }}
    .login-title {{
      display: flex;
      align-items: center;
      gap: 0.85rem;
      margin-bottom: 1.25rem;
    }}
    .login-title h1 {{ margin: 0; font-size: 1.25rem; letter-spacing: -0.01em; }}
    .login-title p {{ margin: 0; color: var(--muted); font-size: 0.82rem; }}
    .field-label {{
      display: block;
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--text-soft);
      margin-bottom: 0.45rem;
    }}
    .input {{
      width: 100%;
      background: var(--bg-elev);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.62rem 0.85rem;
      outline: none;
      transition: border-color 0.15s, box-shadow 0.15s;
    }}
    .input:focus {{
      border-color: var(--accent);
      box-shadow: 0 0 0 3px var(--accent-soft);
    }}
    .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 0.4rem;
      padding: 0.58rem 1rem;
      border-radius: 8px;
      border: 1px solid transparent;
      font-weight: 600;
      font-size: 0.85rem;
      cursor: pointer;
      transition: background 0.15s, border-color 0.15s, opacity 0.15s;
      white-space: nowrap;
    }}
    .btn:disabled {{ opacity: 0.55; cursor: not-allowed; }}
    .btn-primary {{ background: var(--accent); color: #fff; }}
    .btn-primary:hover:not(:disabled) {{ background: #2563eb; }}
    .btn-ghost {{
      background: transparent;
      border-color: var(--border);
      color: var(--text-soft);
    }}
    .btn-ghost:hover:not(:disabled) {{
      background: var(--panel-hover);
      border-color: var(--border-strong);
      color: var(--text);
    }}
    .btn-approve {{ background: #15803d; border-color: #16a34a; color: #fff; }}
    .btn-approve:hover:not(:disabled) {{ background: #16a34a; }}
    .btn-deny {{ background: #b91c1c; border-color: #dc2626; color: #fff; }}
    .btn-deny:hover:not(:disabled) {{ background: #dc2626; }}
    .btn-xs {{ padding: 0.25rem 0.55rem; font-size: 0.75rem; border-radius: 6px; }}
    .full {{ width: 100%; margin-top: 1rem; }}
    .security-note {{
      margin-top: 1.25rem;
      padding: 0.75rem 0.85rem;
      border-radius: 8px;
      background: var(--bg-elev);
      border: 1px solid var(--border);
      color: var(--muted);
      font-size: 0.78rem;
    }}
    .error-banner {{
      margin-top: 0.85rem;
      padding: 0.65rem 0.85rem;
      border-radius: 8px;
      background: var(--danger-soft);
      border: 1px solid rgba(239, 68, 68, 0.35);
      color: #fca5a5;
      font-size: 0.85rem;
    }}

    /* ---- App Shell ---- */
    .shell {{
      display: grid;
      grid-template-columns: 244px minmax(0, 1fr);
      min-height: 100vh;
    }}
    .sidebar {{
      background: var(--bg-elev);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      padding: 1.1rem 0.85rem;
      gap: 1rem;
    }}
    .sidebar-brand {{
      display: flex;
      align-items: center;
      gap: 0.7rem;
      padding: 0.25rem 0.45rem 0.85rem;
      border-bottom: 1px solid var(--border);
    }}
    .sidebar-brand strong {{ display: block; font-size: 0.95rem; letter-spacing: -0.01em; }}
    .sidebar-brand span {{ display: block; color: var(--muted); font-size: 0.72rem; }}
    .nav {{ display: flex; flex-direction: column; gap: 0.25rem; }}
    .nav-btn {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      width: 100%;
      padding: 0.6rem 0.75rem;
      border-radius: 8px;
      background: transparent;
      border: 1px solid transparent;
      color: var(--text-soft);
      font-weight: 500;
      font-size: 0.87rem;
      cursor: pointer;
      text-align: left;
      transition: background 0.12s, color 0.12s, border-color 0.12s;
    }}
    .nav-btn:hover {{ background: var(--panel); color: var(--text); }}
    .nav-btn.active {{
      background: var(--accent-soft);
      border-color: rgba(59, 130, 246, 0.3);
      color: #93c5fd;
      font-weight: 600;
    }}
    .nav-left {{ display: inline-flex; align-items: center; gap: 0.6rem; }}
    .nav-pill {{
      font-size: 0.7rem;
      font-weight: 700;
      padding: 0.08rem 0.45rem;
      border-radius: 999px;
      background: var(--warn-soft);
      color: #fbbf24;
      border: 1px solid rgba(245, 158, 11, 0.35);
    }}
    .dot {{
      width: 8px;
      height: 8px;
      border-radius: 999px;
      background: var(--ok);
      display: inline-block;
      flex-shrink: 0;
    }}
    .dot.bad {{ background: var(--danger); }}
    .dot.warn {{ background: var(--warn); }}
    .sidebar-foot {{
      margin-top: auto;
      border-top: 1px solid var(--border);
      padding-top: 0.9rem;
      display: flex;
      flex-direction: column;
      gap: 0.65rem;
    }}
    .reviewer-card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.6rem 0.75rem;
      font-size: 0.78rem;
    }}
    .reviewer-card strong {{ display: block; color: var(--text); word-break: break-word; }}
    .reviewer-card span {{ color: var(--muted); word-break: break-word; }}

    /* ---- Main ---- */
    .main {{
      display: flex;
      flex-direction: column;
      min-width: 0;
    }}
    .topbar {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      padding: 0.9rem 1.5rem;
      border-bottom: 1px solid var(--border);
      background: rgba(13, 19, 29, 0.78);
      backdrop-filter: blur(8px);
      position: sticky;
      top: 0;
      z-index: 10;
    }}
    .topbar h2 {{ margin: 0; font-size: 1.1rem; letter-spacing: -0.01em; }}
    .topbar-sub {{ color: var(--muted); font-size: 0.78rem; margin-top: 0.08rem; }}
    .topbar-actions {{ display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; }}
    .kbd-hint {{
      color: var(--muted);
      font-size: 0.74rem;
      padding: 0.25rem 0.55rem;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg-elev);
    }}
    .content {{
      padding: 1.25rem 1.5rem 2rem;
      max-width: 1400px;
      width: 100%;
    }}

    /* ---- Cards / Badges ---- */
    .card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.1rem 1.25rem;
    }}
    .card-title {{
      margin: 0 0 0.85rem;
      font-size: 0.92rem;
      font-weight: 650;
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 1rem;
      margin-bottom: 1rem;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.78rem; font-weight: 500; }}
    .kpi-value {{
      font-size: 1.75rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      margin: 0.25rem 0 0.15rem;
    }}
    .kpi-foot {{ font-size: 0.76rem; color: var(--muted); }}
    .kpi-value.warn {{ color: #fbbf24; }}
    .kpi-value.danger {{ color: #f87171; }}
    .kpi-value.ok {{ color: #4ade80; }}
    .grid-2 {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 1rem;
      margin-bottom: 1rem;
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
      padding: 0.14rem 0.55rem;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 650;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      border: 1px solid var(--border);
      background: var(--bg-elev);
      color: var(--text-soft);
    }}
    .badge.pending, .badge.ask, .badge.medium, .badge.high {{
      color: #fbbf24; background: var(--warn-soft); border-color: rgba(245, 158, 11, 0.35);
    }}
    .badge.approved, .badge.allow, .badge.consumed, .badge.succeeded, .badge.low, .badge.ok {{
      color: #4ade80; background: var(--ok-soft); border-color: rgba(34, 197, 94, 0.35);
    }}
    .badge.denied, .badge.block, .badge.expired, .badge.failed, .badge.critical, .badge.bad {{
      color: #f87171; background: var(--danger-soft); border-color: rgba(239, 68, 68, 0.35);
    }}
    .badge.claimed, .badge.info {{
      color: #93c5fd; background: var(--accent-soft); border-color: rgba(59, 130, 246, 0.35);
    }}
    .chips {{ display: flex; flex-wrap: wrap; gap: 0.4rem; }}
    .chip {{
      font-family: var(--mono);
      font-size: 0.74rem;
      padding: 0.2rem 0.55rem;
      border-radius: 6px;
      background: var(--bg-elev);
      border: 1px solid var(--border);
      color: var(--text-soft);
    }}
    .chip.danger {{ color: #fca5a5; border-color: rgba(239, 68, 68, 0.35); background: var(--danger-soft); }}
    .chip.ok {{ color: #86efac; border-color: rgba(34, 197, 94, 0.35); background: var(--ok-soft); }}
    .chip.warn {{ color: #fcd34d; border-color: rgba(245, 158, 11, 0.35); background: var(--warn-soft); }}

    /* ---- Progress bars ---- */
    .bar-list {{ display: flex; flex-direction: column; gap: 0.7rem; }}
    .bar-row-head {{ display: flex; justify-content: space-between; font-size: 0.8rem; margin-bottom: 0.25rem; color: var(--text-soft); }}
    progress.bar-progress {{
      width: 100%;
      height: 8px;
      appearance: none;
      -webkit-appearance: none;
      border: 1px solid var(--border);
      border-radius: 999px;
      background: var(--bg-elev);
      overflow: hidden;
      display: block;
    }}
    progress.bar-progress::-webkit-progress-bar {{ background: var(--bg-elev); border-radius: 999px; }}
    progress.bar-progress::-webkit-progress-value {{ background: var(--accent); border-radius: 999px; }}
    progress.bar-progress::-moz-progress-bar {{ background: var(--accent); border-radius: 999px; }}
    progress.bar-progress.warn::-webkit-progress-value {{ background: var(--warn); }}
    progress.bar-progress.warn::-moz-progress-bar {{ background: var(--warn); }}
    progress.bar-progress.ok::-webkit-progress-value {{ background: var(--ok); }}
    progress.bar-progress.ok::-moz-progress-bar {{ background: var(--ok); }}
    progress.bar-progress.danger::-webkit-progress-value {{ background: var(--danger); }}
    progress.bar-progress.danger::-moz-progress-bar {{ background: var(--danger); }}

    /* ---- Approvals Master-Detail ---- */
    .toolbar {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      flex-wrap: wrap;
      margin-bottom: 1rem;
    }}
    .tabs {{ display: flex; gap: 0.35rem; flex-wrap: wrap; }}
    .tab-btn {{
      padding: 0.42rem 0.75rem;
      border-radius: 8px;
      background: var(--panel);
      border: 1px solid var(--border);
      color: var(--text-soft);
      font-size: 0.8rem;
      font-weight: 500;
      cursor: pointer;
    }}
    .tab-btn.active {{
      background: var(--accent-soft);
      border-color: rgba(59, 130, 246, 0.4);
      color: #93c5fd;
      font-weight: 600;
    }}
    .search-input {{ min-width: 240px; max-width: 340px; }}
    .split-view {{
      display: grid;
      grid-template-columns: 360px minmax(0, 1fr);
      gap: 1rem;
      align-items: start;
    }}
    .queue-list {{
      display: flex;
      flex-direction: column;
      gap: 0.5rem;
      max-height: calc(100vh - 220px);
      overflow-y: auto;
      padding-right: 0.2rem;
    }}
    .queue-item {{
      width: 100%;
      text-align: left;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.8rem 0.9rem;
      cursor: pointer;
      transition: background 0.12s, border-color 0.12s;
    }}
    .queue-item:hover {{ background: var(--panel-hover); border-color: var(--border-strong); }}
    .queue-item.selected {{
      background: #152136;
      border-color: var(--accent);
      box-shadow: 0 0 0 1px rgba(59, 130, 246, 0.35);
    }}
    .queue-top {{ display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; }}
    .queue-tool {{ font-weight: 650; font-size: 0.9rem; color: var(--text); word-break: break-word; }}
    .queue-meta {{ color: var(--muted); font-size: 0.76rem; margin-top: 0.35rem; }}
    .inspector {{ position: sticky; top: 76px; }}
    .inspector-section {{ margin-top: 1rem; padding-top: 0.95rem; border-top: 1px solid var(--border); }}
    .inspector-grid {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 0.65rem 1rem;
      margin-top: 0.75rem;
    }}
    .kv-label {{ color: var(--muted); font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kv-val {{
      font-size: 0.82rem;
      color: var(--text-soft);
      word-break: break-all;
      display: flex;
      align-items: center;
      gap: 0.4rem;
      margin-top: 0.15rem;
    }}
    .alert-taint {{
      margin-top: 0.9rem;
      padding: 0.7rem 0.9rem;
      border-radius: 8px;
      background: var(--danger-soft);
      border: 1px solid rgba(239, 68, 68, 0.4);
      color: #fecaca;
      font-size: 0.82rem;
    }}
    pre.code-box {{
      margin: 0.45rem 0 0;
      padding: 0.85rem;
      border-radius: 8px;
      background: #070b11;
      border: 1px solid var(--border);
      font-family: var(--mono);
      font-size: 0.8rem;
      line-height: 1.5;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
      color: #dbeafe;
    }}
    .decision-bar {{
      display: flex;
      gap: 0.6rem;
      align-items: center;
      flex-wrap: wrap;
      margin-top: 0.6rem;
    }}
    .decision-bar input {{ flex: 1; min-width: 180px; }}
    .empty-state {{
      text-align: center;
      color: var(--muted);
      padding: 2.5rem 1rem;
      border: 1px dashed var(--border);
      border-radius: 10px;
      background: rgba(13, 19, 29, 0.45);
    }}

    /* ---- Tables ---- */
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
    th {{
      text-align: left;
      padding: 0.6rem 0.7rem;
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }}
    td {{
      padding: 0.62rem 0.7rem;
      border-bottom: 1px solid rgba(32, 44, 63, 0.65);
      color: var(--text-soft);
      vertical-align: top;
    }}
    tr:hover td {{ background: rgba(255, 255, 255, 0.02); }}
    .integrity-banner {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      padding: 0.85rem 1.1rem;
      border-radius: 10px;
      margin-bottom: 1rem;
      border: 1px solid var(--border);
      background: var(--panel);
    }}
    .integrity-banner.valid {{ border-color: rgba(34, 197, 94, 0.35); background: var(--ok-soft); }}
    .integrity-banner.broken {{ border-color: rgba(239, 68, 68, 0.45); background: var(--danger-soft); }}

    /* ---- Toasts ---- */
    .toasts {{
      position: fixed;
      right: 1.25rem;
      bottom: 1.25rem;
      display: flex;
      flex-direction: column;
      gap: 0.5rem;
      z-index: 100;
      max-width: 360px;
    }}
    .toast {{
      padding: 0.7rem 0.95rem;
      border-radius: 8px;
      background: #172133;
      border: 1px solid var(--border-strong);
      color: var(--text);
      font-size: 0.83rem;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.5);
    }}
    .toast.ok {{ border-color: rgba(34, 197, 94, 0.5); }}
    .toast.err {{ border-color: rgba(239, 68, 68, 0.55); color: #fecaca; }}

    @media (max-width: 1100px) {{
      .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
      .split-view {{ grid-template-columns: 1fr; }}
      .inspector {{ position: static; }}
    }}
    @media (max-width: 820px) {{
      .shell {{ grid-template-columns: 1fr; }}
      .sidebar {{ border-right: none; border-bottom: 1px solid var(--border); }}
      .grid-2 {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <!-- Sign-In Screen -->
  <section id="loginScreen" class="login-wrap">
    <div class="login-card">
      <div class="login-title">
        <div class="brand-mark" aria-hidden="true">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <path d="m9 12 2 2 4-4"></path>
          </svg>
        </div>
        <div>
          <h1>Security Oversight</h1>
          <p>Zero-Trust Agent Control Plane</p>
        </div>
      </div>

      <label class="field-label" for="tokenInput">Reviewer Bearer Token or JWT</label>
      <input id="tokenInput" class="input" type="password" autocomplete="off" placeholder="Paste reviewer token (32+ chars or JWT)" />
      <button id="signInBtn" class="btn btn-primary full" type="button">Sign in to Console</button>
      <div id="loginError" class="error-banner hidden"></div>

      <div class="security-note">
        <strong>Session protection:</strong> Your token is held strictly in page memory and never written to browser storage, cookies, or URLs. Provider tokens are denied by design (separation of duties).
      </div>
    </div>
  </section>

  <!-- Main Control Plane -->
  <div id="appShell" class="shell hidden">
    <aside class="sidebar">
      <div class="sidebar-brand">
        <div class="brand-mark" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <path d="m9 12 2 2 4-4"></path>
          </svg>
        </div>
        <div>
          <strong>Security Oversight</strong>
          <span>Reviewer Control Plane</span>
        </div>
      </div>

      <nav class="nav" aria-label="Primary navigation">
        <button class="nav-btn active" data-view="overview" type="button">
          <span class="nav-left">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"></rect><rect x="14" y="3" width="7" height="7" rx="1"></rect><rect x="14" y="14" width="7" height="7" rx="1"></rect><rect x="3" y="14" width="7" height="7" rx="1"></rect></svg>
            Overview
          </span>
        </button>
        <button class="nav-btn" data-view="approvals" type="button">
          <span class="nav-left">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 11l3 3L22 4"></path><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path></svg>
            Approvals
          </span>
          <span id="pendingPill" class="nav-pill hidden">0</span>
        </button>
        <button class="nav-btn" data-view="audit" type="button">
          <span class="nav-left">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line></svg>
            Audit Trail
          </span>
          <span id="chainDot" class="dot" title="Audit hash chain"></span>
        </button>
        <button class="nav-btn" data-view="policy" type="button">
          <span class="nav-left">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
            Policy &amp; AI Judge
          </span>
        </button>
      </nav>

      <div class="sidebar-foot">
        <label class="field-label m0" for="autoRefreshSelect">Auto-refresh</label>
        <select id="autoRefreshSelect" class="input select-sm">
          <option value="0">Off</option>
          <option value="5000">Every 5 seconds</option>
          <option value="15000" selected>Every 15 seconds</option>
        </select>
        <div class="reviewer-card">
          <strong id="reviewerIdLabel">reviewer</strong>
          <span id="reviewerScopesLabel">scopes: —</span>
        </div>
        <button id="signOutBtn" class="btn btn-ghost" type="button">Sign out</button>
      </div>
    </aside>

    <div class="main">
      <header class="topbar">
        <div>
          <h2 id="viewTitle">Overview</h2>
          <div id="viewSubtitle" class="topbar-sub">Real-time oversight posture &amp; approval health</div>
        </div>
        <div class="topbar-actions">
          <span class="kbd-hint">Keys: R refresh · A approve · D deny</span>
          <button id="refreshBtn" class="btn btn-ghost" type="button">Refresh</button>
        </div>
      </header>

      <main class="content">
        <div id="globalError" class="error-banner hidden mb-lg"></div>

        <!-- Overview View -->
        <section id="view-overview">
          <div class="kpi-grid">
            <div class="card">
              <div class="kpi-label">Pending Approvals</div>
              <div id="kpiPending" class="kpi-value warn">0</div>
              <div class="kpi-foot">Awaiting human review</div>
            </div>
            <div class="card">
              <div class="kpi-label">Blocked Actions</div>
              <div id="kpiBlocked" class="kpi-value danger">0</div>
              <div id="kpiAvgMs" class="kpi-foot">Avg latency: —</div>
            </div>
            <div class="card">
              <div class="kpi-label">Total Evaluations</div>
              <div id="kpiTotal" class="kpi-value">0</div>
              <div id="kpiAuthFail" class="kpi-foot">Auth failures: 0</div>
            </div>
            <div class="card">
              <div class="kpi-label">Audit Hash Chain</div>
              <div id="kpiChain" class="kpi-value ok">Intact</div>
              <div id="kpiChainCount" class="kpi-foot">0 verified records</div>
            </div>
          </div>

          <div class="grid-2">
            <div class="card">
              <div class="card-title">
                <span>AI Semantic Judge</span>
                <span id="judgeStatusBadge" class="badge warn">Disabled</span>
              </div>
              <div class="inspector-grid mt0">
                <div>
                  <div class="kv-label">Provider</div>
                  <div id="judgeProvider" class="kv-val mono">—</div>
                </div>
                <div>
                  <div class="kv-label">Model</div>
                  <div id="judgeModel" class="kv-val mono">—</div>
                </div>
                <div>
                  <div class="kv-label">Endpoint</div>
                  <div id="judgeEndpoint" class="kv-val mono">—</div>
                </div>
                <div>
                  <div class="kv-label">Auto-Allow Authority</div>
                  <div class="kv-val"><span class="badge bad">Never (Fail-Closed)</span></div>
                </div>
              </div>
            </div>

            <div class="card">
              <div class="card-title">
                <span>Approval Lifecycle</span>
                <span id="lifecycleTotal" class="badge info">0 total</span>
              </div>
              <div id="lifecycleBars" class="bar-list"></div>
            </div>
          </div>

          <div class="card">
            <div class="card-title">
              <span>Recent Scoped Events</span>
              <button id="goAuditBtn" class="btn btn-ghost btn-xs" type="button">View full audit trail</button>
            </div>
            <div id="overviewAuditPreview" class="table-wrap"></div>
          </div>
        </section>

        <!-- Approvals View -->
        <section id="view-approvals" class="hidden">
          <div class="toolbar">
            <div class="tabs" id="statusTabs">
              <button class="tab-btn active" data-status="pending" type="button">Pending</button>
              <button class="tab-btn" data-status="approved" type="button">Approved</button>
              <button class="tab-btn" data-status="claimed" type="button">Claimed</button>
              <button class="tab-btn" data-status="consumed" type="button">Consumed</button>
              <button class="tab-btn" data-status="denied" type="button">Denied</button>
              <button class="tab-btn" data-status="expired" type="button">Expired</button>
            </div>
            <input id="approvalSearch" class="input search-input" type="search" placeholder="Filter by tool, agent, session, ID..." />
          </div>

          <div class="split-view">
            <div id="queueList" class="queue-list"></div>
            <div id="inspectorPane" class="inspector"></div>
          </div>
        </section>

        <!-- Audit Trail View -->
        <section id="view-audit" class="hidden">
          <div id="integrityBanner" class="integrity-banner valid">
            <div>
              <strong id="integrityTitle">Audit hash chain verified</strong>
              <div id="integrityDetail" class="topbar-sub">SHA-256 linked records</div>
            </div>
            <span id="integrityBadge" class="badge ok">Verified</span>
          </div>
          <div class="card">
            <div class="toolbar mb-md">
              <input id="auditSearch" class="input search-input" type="search" placeholder="Filter events by type, tool, actor, ID..." />
              <span id="auditCountLabel" class="topbar-sub"></span>
            </div>
            <div id="auditTableWrap" class="table-wrap"></div>
          </div>
        </section>

        <!-- Policy & AI Judge View -->
        <section id="view-policy" class="hidden">
          <div class="grid-2">
            <div class="card">
              <div class="card-title">
                <span>Policy Posture</span>
                <span id="policyVersionBadge" class="badge info">v—</span>
              </div>
              <div class="inspector-grid mt0">
                <div>
                  <div class="kv-label">Max Actions / Min</div>
                  <div id="polMaxRpm" class="kv-val mono">—</div>
                </div>
                <div>
                  <div class="kv-label">Max Artifacts / Min</div>
                  <div id="polMaxArtifacts" class="kv-val mono">—</div>
                </div>
                <div>
                  <div class="kv-label">Shell Deny Patterns</div>
                  <div id="polCmdPatterns" class="kv-val mono">—</div>
                </div>
                <div>
                  <div class="kv-label">Secret Redaction Patterns</div>
                  <div id="polSecretPatterns" class="kv-val mono">—</div>
                </div>
              </div>
            </div>
            <div class="card">
              <div class="card-title">
                <span>AI Judge Integration</span>
                <span id="polJudgeBadge" class="badge warn">Disabled</span>
              </div>
              <div class="inspector-grid mt0">
                <div>
                  <div class="kv-label">Provider</div>
                  <div id="polJudgeProvider" class="kv-val mono">—</div>
                </div>
                <div>
                  <div class="kv-label">Model</div>
                  <div id="polJudgeModel" class="kv-val mono">—</div>
                </div>
                <div>
                  <div class="kv-label">Configured</div>
                  <div id="polJudgeConfigured" class="kv-val">—</div>
                </div>
                <div>
                  <div class="kv-label">Authorized Scopes</div>
                  <div id="polScopes" class="kv-val mono">—</div>
                </div>
              </div>
            </div>
          </div>

          <div class="grid-2">
            <div class="card">
              <div class="card-title"><span>Blocked Tools</span></div>
              <div id="polBlockedTools" class="chips"></div>
              <div class="inspector-section">
                <div class="kv-label mb-xs">Explicitly Allowlisted Tools</div>
                <div id="polAllowedTools" class="chips"></div>
              </div>
            </div>
            <div class="card">
              <div class="card-title"><span>Allowed HTTPS Egress Domains</span></div>
              <div id="polDomains" class="chips"></div>
              <div class="inspector-section">
                <div class="kv-label mb-xs">Outbound Action Types</div>
                <div id="polOutboundTypes" class="chips"></div>
              </div>
            </div>
          </div>

          <div class="card">
            <div class="card-title"><span>High-Risk Tools &amp; Action Types</span></div>
            <div id="polHighRiskTools" class="chips mb-md"></div>
            <div id="polHighRiskTypes" class="chips"></div>
            <div class="inspector-section">
              <div class="card-title mb-sm"><span>Explicit Policy Rules</span></div>
              <div id="polRulesWrap" class="table-wrap"></div>
            </div>
          </div>
        </section>
      </main>
    </div>
  </div>

  <div id="toasts" class="toasts" aria-live="polite"></div>

  <script nonce="{script_nonce}">
    (() => {{
      let activeToken = "";
      let activeView = "overview";
      let activeStatus = "pending";
      let approvalsCache = [];
      let auditCache = [];
      let selectedApprovalId = null;
      let refreshTimer = null;

      const loginScreen = document.getElementById("loginScreen");
      const appShell = document.getElementById("appShell");
      const tokenInput = document.getElementById("tokenInput");
      const loginError = document.getElementById("loginError");
      const globalError = document.getElementById("globalError");
      const viewTitle = document.getElementById("viewTitle");
      const viewSubtitle = document.getElementById("viewSubtitle");
      const pendingPill = document.getElementById("pendingPill");
      const chainDot = document.getElementById("chainDot");
      const reviewerIdLabel = document.getElementById("reviewerIdLabel");
      const reviewerScopesLabel = document.getElementById("reviewerScopesLabel");
      const autoRefreshSelect = document.getElementById("autoRefreshSelect");

      const VIEW_META = {{
        overview: ["Overview", "Real-time oversight posture & approval health"],
        approvals: ["Approvals Queue", "Inspect redacted actions and issue single-use human authorizations"],
        audit: ["Audit Trail", "Tamper-evident SHA-256 hash-chained decision & lifecycle log"],
        policy: ["Policy & AI Judge", "Active deterministic controls and Nemotron 3.5 Lightning judge posture"],
      }};

      function el(tag, className, text) {{
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }}

      function toast(message, kind = "info") {{
        const wrap = document.getElementById("toasts");
        const t = el("div", "toast " + kind, message);
        wrap.appendChild(t);
        setTimeout(() => {{ t.remove(); }}, 3600);
      }}

      function showBanner(node, msg) {{
        node.textContent = msg;
        node.classList.remove("hidden");
      }}

      function clearBanner(node) {{
        node.textContent = "";
        node.classList.add("hidden");
      }}

      function formatTime(iso) {{
        if (!iso) return "—";
        const d = new Date(iso);
        if (isNaN(d.getTime())) return iso;
        return d.toLocaleString();
      }}

      function timeLeftLabel(iso) {{
        if (!iso) return "";
        const diffSec = Math.floor((new Date(iso).getTime() - Date.now()) / 1000);
        if (diffSec <= 0) return "expired";
        if (diffSec < 60) return diffSec + "s left";
        const mins = Math.floor(diffSec / 60);
        if (mins < 60) return mins + "m left";
        return Math.floor(mins / 60) + "h " + (mins % 60) + "m left";
      }}

      function shortHash(h) {{
        if (!h || typeof h !== "string") return "—";
        return h.slice(0, 12) + "…";
      }}

      async function copyText(text, label) {{
        try {{
          await navigator.clipboard.writeText(text);
          toast("Copied " + label, "ok");
        }} catch (_) {{
          toast("Clipboard unavailable", "err");
        }}
      }}

      async function api(path, options = {{}}) {{
        const headers = Object.assign({{}}, options.headers || {{}}, {{
          Authorization: "Bearer " + activeToken,
        }});
        const res = await fetch(path, Object.assign({{}}, options, {{ headers }}));
        let data = null;
        try {{ data = await res.json(); }} catch (_) {{}}
        if (!res.ok) {{
          const detail = data && data.detail ? String(data.detail) : ("HTTP " + res.status);
          throw new Error(detail);
        }}
        return data;
      }}

      function switchView(view) {{
        activeView = view;
        for (const btn of document.querySelectorAll(".nav-btn")) {{
          btn.classList.toggle("active", btn.dataset.view === view);
        }}
        for (const key of Object.keys(VIEW_META)) {{
          document.getElementById("view-" + key).classList.toggle("hidden", key !== view);
        }}
        viewTitle.textContent = VIEW_META[view][0];
        viewSubtitle.textContent = VIEW_META[view][1];
        refreshActiveView();
      }}

      function renderChips(container, items, variant, emptyLabel) {{
        container.textContent = "";
        if (!Array.isArray(items) || items.length === 0) {{
          container.appendChild(el("span", "topbar-sub", emptyLabel || "None configured"));
          return;
        }}
        for (const item of items) {{
          container.appendChild(el("span", "chip " + (variant || ""), item));
        }}
      }}

      function renderAuditTable(container, events) {{
        container.textContent = "";
        if (!Array.isArray(events) || events.length === 0) {{
          container.appendChild(el("div", "empty-state", "No audit events recorded for your scope yet."));
          return;
        }}
        const table = document.createElement("table");
        const thead = document.createElement("thead");
        const hr = document.createElement("tr");
        for (const col of ["Time", "Event", "Outcome", "Tool", "Actor / Source", "Scope", "Hash"]) {{
          hr.appendChild(el("th", "", col));
        }}
        thead.appendChild(hr);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        for (const ev of events) {{
          const tr = document.createElement("tr");
          tr.appendChild(el("td", "mono", formatTime(ev.timestamp)));
          tr.appendChild(el("td", "", ev.event_type || "—"));

          const outcomeCell = document.createElement("td");
          const outcomeVal = ev.decision || ev.status || "recorded";
          outcomeCell.appendChild(el("span", "badge " + outcomeVal, outcomeVal));
          tr.appendChild(outcomeCell);

          tr.appendChild(el("td", "mono", ev.tool_name || "—"));
          tr.appendChild(el("td", "", ev.evaluated_by || ev.actor_id || ev.agent_id || "—"));
          tr.appendChild(el("td", "mono", ev.scope_id || "—"));

          const hashCell = document.createElement("td");
          const hashBtn = el("button", "btn btn-ghost btn-xs mono", shortHash(ev.record_sha256));
          hashBtn.type = "button";
          hashBtn.title = ev.record_sha256 || "";
          hashBtn.addEventListener("click", () => copyText(ev.record_sha256 || "", "record SHA-256"));
          hashCell.appendChild(hashBtn);
          tr.appendChild(hashCell);

          tbody.appendChild(tr);
        }}
        table.appendChild(tbody);
        container.appendChild(table);
      }}

      async function loadOverview() {{
        const [overview, audit] = await Promise.all([
          api("/v1/overview"),
          api("/v1/audit?limit=8"),
        ]);

        reviewerIdLabel.textContent = overview.reviewer_id || "reviewer";
        reviewerScopesLabel.textContent = "scopes: " + (overview.scopes || []).join(", ");

        const counts = overview.approvals || {{}};
        const pendingCount = counts.pending || 0;
        document.getElementById("kpiPending").textContent = String(pendingCount);
        pendingPill.textContent = String(pendingCount);
        pendingPill.classList.toggle("hidden", pendingCount === 0);

        const m = overview.metrics || {{}};
        const dec = m.decisions || {{}};
        document.getElementById("kpiBlocked").textContent = String(dec.block || 0);
        document.getElementById("kpiAvgMs").textContent = "Avg latency: " + (m.avg_eval_ms || 0) + " ms";
        document.getElementById("kpiTotal").textContent = String(m.total_evaluations || 0);
        document.getElementById("kpiAuthFail").textContent = "Auth failures: " + (m.auth_failures || 0) + " · Rate-limited: " + (m.rate_limited || 0);

        const chainValid = Boolean(overview.audit && overview.audit.chain_valid);
        const chainEl = document.getElementById("kpiChain");
        chainEl.textContent = chainValid ? "Intact" : "Broken";
        chainEl.className = "kpi-value " + (chainValid ? "ok" : "danger");
        document.getElementById("kpiChainCount").textContent = (overview.audit ? overview.audit.verified_count : 0) + " verified records";
        chainDot.className = "dot " + (chainValid ? "" : "bad");

        const judge = overview.ai_judge || {{}};
        const jBadge = document.getElementById("judgeStatusBadge");
        jBadge.textContent = judge.enabled ? "Enabled" : (judge.configured ? "Flag Off" : "Disabled");
        jBadge.className = "badge " + (judge.enabled ? "ok" : "warn");
        document.getElementById("judgeProvider").textContent = judge.provider || "—";
        document.getElementById("judgeModel").textContent = judge.model || "—";
        document.getElementById("judgeEndpoint").textContent = judge.endpoint || "—";

        const barsWrap = document.getElementById("lifecycleBars");
        barsWrap.textContent = "";
        const total = Object.values(counts).reduce((a, b) => a + b, 0);
        document.getElementById("lifecycleTotal").textContent = total + " total";
        const barSpecs = [
          ["Pending", counts.pending || 0, "warn"],
          ["Approved", counts.approved || 0, "ok"],
          ["Claimed", counts.claimed || 0, ""],
          ["Consumed", counts.consumed || 0, "ok"],
          ["Denied", counts.denied || 0, "danger"],
          ["Expired", counts.expired || 0, "danger"],
        ];
        for (const [label, val, cls] of barSpecs) {{
          const row = document.createElement("div");
          const head = el("div", "bar-row-head");
          head.appendChild(el("span", "", label));
          head.appendChild(el("span", "mono", String(val)));
          const prog = document.createElement("progress");
          prog.className = "bar-progress " + cls;
          prog.max = 100;
          prog.value = total > 0 ? Math.round((val / total) * 100) : 0;
          row.appendChild(head);
          row.appendChild(prog);
          barsWrap.appendChild(row);
        }}

        renderAuditTable(document.getElementById("overviewAuditPreview"), audit.events || []);
      }}

      function getFilteredApprovals() {{
        const q = document.getElementById("approvalSearch").value.trim().toLowerCase();
        if (!q) return approvalsCache;
        return approvalsCache.filter((item) =>
          [item.tool_name, item.action_type, item.agent_id, item.session_id, item.approval_id, item.scope_id]
            .some((v) => String(v || "").toLowerCase().includes(q))
        );
      }}

      function renderInspector(item) {{
        const pane = document.getElementById("inspectorPane");
        pane.textContent = "";
        if (!item) {{
          pane.appendChild(el("div", "empty-state", "Select an approval request from the queue to inspect its redacted payload."));
          return;
        }}
        const card = el("div", "card");
        const head = el("div", "flex-between");
        const titleWrap = el("div");
        const h3 = el("h3", "mono tool-heading", item.tool_name);
        titleWrap.appendChild(h3);
        titleWrap.appendChild(el("div", "topbar-sub", "Action type: " + item.action_type + " · Scope: " + item.scope_id));

        const badges = el("div", "chips");
        badges.appendChild(el("span", "badge " + item.status, item.status));
        badges.appendChild(el("span", "badge " + item.risk_level, item.risk_level + " risk"));
        head.appendChild(titleWrap);
        head.appendChild(badges);
        card.appendChild(head);

        if (Array.isArray(item.tainted_inputs) && item.tainted_inputs.length > 0) {{
          card.appendChild(el("div", "alert-taint",
            "Tainted inputs detected in session: " + item.tainted_inputs.join(", ")
          ));
        }}

        const grid = el("div", "inspector-grid");
        const kvPairs = [
          ["Approval ID", item.approval_id, true],
          ["Action ID", item.action_id, true],
          ["Agent", item.agent_id, false],
          ["Session", item.session_id, false],
          ["Created", formatTime(item.created_at), false],
          ["Expires", formatTime(item.expires_at) + " (" + timeLeftLabel(item.expires_at) + ")", false],
        ];
        for (const [k, v, copyable] of kvPairs) {{
          const cell = el("div");
          cell.appendChild(el("div", "kv-label", k));
          const valRow = el("div", "kv-val mono");
          valRow.appendChild(el("span", "", v || "—"));
          if (copyable && v) {{
            const cp = el("button", "btn btn-ghost btn-xs", "Copy");
            cp.type = "button";
            cp.addEventListener("click", () => copyText(v, k));
            valRow.appendChild(cp);
          }}
          cell.appendChild(valRow);
          grid.appendChild(cell);
        }}
        card.appendChild(grid);

        const reasonSec = el("div", "inspector-section");
        reasonSec.appendChild(el("div", "kv-label", "Why Review Was Triggered"));
        const reasonP = el("p", "reason-text", item.reason || "—");
        reasonSec.appendChild(reasonP);
        if (Array.isArray(item.matched_rules) && item.matched_rules.length > 0) {{
          const ruleChips = el("div", "chips");
          for (const r of item.matched_rules) ruleChips.appendChild(el("span", "chip warn", r));
          reasonSec.appendChild(ruleChips);
        }}
        card.appendChild(reasonSec);

        const goalSec = el("div", "inspector-section");
        goalSec.appendChild(el("div", "kv-label", "Redacted User Goal"));
        const goalP = el("p", "goal-text", item.user_goal || "—");
        goalSec.appendChild(goalP);
        card.appendChild(goalSec);

        const argsSec = el("div", "inspector-section");
        const argsHead = el("div", "flex-between-center");
        argsHead.appendChild(el("div", "kv-label", "Redacted Arguments (secrets masked)"));
        const formattedArgs = JSON.stringify(item.arguments, null, 2);
        const copyArgsBtn = el("button", "btn btn-ghost btn-xs", "Copy JSON");
        copyArgsBtn.type = "button";
        copyArgsBtn.addEventListener("click", () => copyText(formattedArgs, "arguments JSON"));
        argsHead.appendChild(copyArgsBtn);
        argsSec.appendChild(argsHead);
        argsSec.appendChild(el("pre", "code-box", formattedArgs));
        card.appendChild(argsSec);

        const actSec = el("div", "inspector-section");
        if (item.status === "pending") {{
          actSec.appendChild(el("div", "kv-label", "Human Decision (Single-Use Authorization)"));
          const bar = el("div", "decision-bar");
          const noteInput = el("input", "input");
          noteInput.id = "decisionNoteInput";
          noteInput.type = "text";
          noteInput.maxLength = 1024;
          noteInput.placeholder = "Optional reviewer justification note...";

          const confirmWrap = el("div", "confirm-bar hidden");
          confirmWrap.id = "confirmBar";
          const confirmMsg = el("strong", "", "");
          const confirmActions = el("div", "confirm-actions");
          const confirmYesBtn = el("button", "btn btn-approve btn-xs", "Confirm");
          confirmYesBtn.type = "button";
          const confirmCancelBtn = el("button", "btn btn-ghost btn-xs", "Cancel");
          confirmCancelBtn.type = "button";
          let pendingChoice = null;
          confirmCancelBtn.addEventListener("click", () => {{
            pendingChoice = null;
            confirmWrap.classList.add("hidden");
          }});
          confirmYesBtn.addEventListener("click", () => {{
            if (pendingChoice) submitDecision(item.approval_id, pendingChoice, noteInput.value);
          }});
          confirmActions.appendChild(confirmYesBtn);
          confirmActions.appendChild(confirmCancelBtn);
          confirmWrap.appendChild(confirmMsg);
          confirmWrap.appendChild(confirmActions);

          function requestDecision(choice, forceConfirm) {{
            const isHighRisk = item.risk_level === "high" || item.risk_level === "critical";
            if (forceConfirm || isHighRisk) {{
              pendingChoice = choice;
              confirmMsg.textContent = "Confirm " + choice.toUpperCase() + " for " + item.tool_name + " (" + item.risk_level + " risk)?";
              confirmYesBtn.className = "btn btn-xs " + (choice === "approve" ? "btn-approve" : "btn-deny");
              confirmYesBtn.textContent = choice === "approve" ? "Confirm Approve" : "Confirm Deny";
              confirmWrap.classList.remove("hidden");
              return;
            }}
            submitDecision(item.approval_id, choice, noteInput.value);
          }}

          const approveBtn = el("button", "btn btn-approve", "Approve (A)");
          approveBtn.id = "approveActionBtn";
          approveBtn.type = "button";
          approveBtn.addEventListener("click", () => requestDecision("approve", false));
          const denyBtn = el("button", "btn btn-deny", "Deny (D)");
          denyBtn.id = "denyActionBtn";
          denyBtn.type = "button";
          denyBtn.addEventListener("click", () => requestDecision("deny", false));
          bar.appendChild(noteInput);
          bar.appendChild(approveBtn);
          bar.appendChild(denyBtn);
          actSec.appendChild(bar);
          actSec.appendChild(confirmWrap);
          card.dataset.requestDecision = "true";
          pane._requestDecision = requestDecision;
        }} else {{
          pane._requestDecision = null;
          actSec.appendChild(el("div", "kv-label", "Decision Record"));
          const summary = item.reviewer_id
            ? ("Decided by " + item.reviewer_id + " at " + formatTime(item.decided_at) + (item.reviewer_note ? (" — " + item.reviewer_note) : ""))
            : ("Current status: " + item.status);
          const p = el("p", "soft-text", summary);
          actSec.appendChild(p);
        }}
        card.appendChild(actSec);
        pane.appendChild(card);
      }}

      function renderQueue() {{
        const list = document.getElementById("queueList");
        const filtered = getFilteredApprovals();
        list.textContent = "";
        if (filtered.length === 0) {{
          list.appendChild(el("div", "empty-state", "No '" + activeStatus + "' approvals match."));
          selectedApprovalId = null;
          renderInspector(null);
          return;
        }}
        if (!filtered.some((i) => i.approval_id === selectedApprovalId)) {{
          selectedApprovalId = filtered[0].approval_id;
        }}
        for (const item of filtered) {{
          const btn = el("button", "queue-item" + (item.approval_id === selectedApprovalId ? " selected" : ""));
          btn.type = "button";
          const top = el("div", "queue-top");
          top.appendChild(el("span", "queue-tool mono", item.tool_name));
          top.appendChild(el("span", "badge " + item.risk_level, item.risk_level));
          btn.appendChild(top);
          btn.appendChild(el("div", "queue-meta",
            item.action_type + " · " + item.agent_id + " · " + item.scope_id
          ));
          btn.appendChild(el("div", "queue-meta mono",
            timeLeftLabel(item.expires_at) + " · " + item.approval_id.slice(0, 8)
          ));
          btn.addEventListener("click", () => {{
            selectedApprovalId = item.approval_id;
            renderQueue();
          }});
          list.appendChild(btn);
        }}
        const selected = filtered.find((i) => i.approval_id === selectedApprovalId);
        renderInspector(selected);
      }}

      async function loadApprovals() {{
        const data = await api("/v1/approvals?status=" + encodeURIComponent(activeStatus));
        approvalsCache = Array.isArray(data.approvals) ? data.approvals : [];
        if (activeStatus === "pending") {{
          pendingPill.textContent = String(approvalsCache.length);
          pendingPill.classList.toggle("hidden", approvalsCache.length === 0);
        }}
        renderQueue();
      }}

      async function submitDecision(approvalId, decision, note) {{
        try {{
          await api("/v1/approvals/" + encodeURIComponent(approvalId) + "/decide", {{
            method: "POST",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{ decision, note: note || "" }}),
          }});
          toast(decision === "approve" ? "Approved — provider can now claim single-use token." : "Action denied.", decision === "approve" ? "ok" : "info");
          await Promise.all([loadApprovals(), loadOverviewBadgeOnly()]);
        }} catch (err) {{
          toast("Decision failed: " + err.message, "err");
        }}
      }}

      async function loadOverviewBadgeOnly() {{
        try {{
          const overview = await api("/v1/overview");
          const p = (overview.approvals && overview.approvals.pending) || 0;
          pendingPill.textContent = String(p);
          pendingPill.classList.toggle("hidden", p === 0);
          const ok = Boolean(overview.audit && overview.audit.chain_valid);
          chainDot.className = "dot " + (ok ? "" : "bad");
        }} catch (_) {{}}
      }}

      function renderFilteredAudit() {{
        const q = document.getElementById("auditSearch").value.trim().toLowerCase();
        const filtered = q
          ? auditCache.filter((ev) => JSON.stringify(ev).toLowerCase().includes(q))
          : auditCache;
        document.getElementById("auditCountLabel").textContent = filtered.length + " event(s)";
        renderAuditTable(document.getElementById("auditTableWrap"), filtered);
      }}

      async function loadAudit() {{
        const data = await api("/v1/audit?limit=100");
        auditCache = Array.isArray(data.events) ? data.events : [];
        const valid = Boolean(data.chain_valid);
        const banner = document.getElementById("integrityBanner");
        banner.className = "integrity-banner " + (valid ? "valid" : "broken");
        document.getElementById("integrityTitle").textContent = valid
          ? "Audit hash chain verified"
          : "Integrity alert: hash chain broken!";
        document.getElementById("integrityDetail").textContent =
          (data.verified_count || 0) + " SHA-256 linked records verified";
        const badge = document.getElementById("integrityBadge");
        badge.className = "badge " + (valid ? "ok" : "bad");
        badge.textContent = valid ? "Verified" : "Tampered";
        chainDot.className = "dot " + (valid ? "" : "bad");
        renderFilteredAudit();
      }}

      async function loadPolicy() {{
        const p = await api("/v1/policy/summary");
        document.getElementById("policyVersionBadge").textContent = "v" + (p.version || "—");
        document.getElementById("polMaxRpm").textContent = String(p.max_actions_per_minute);
        document.getElementById("polMaxArtifacts").textContent = String(p.max_artifacts_per_minute);
        document.getElementById("polCmdPatterns").textContent = String(p.blocked_command_pattern_count);
        document.getElementById("polSecretPatterns").textContent = String(p.secret_pattern_count);

        const judge = p.ai_judge || {{}};
        const jb = document.getElementById("polJudgeBadge");
        jb.textContent = judge.enabled ? "Enabled" : (judge.configured ? "Flag Off" : "Disabled");
        jb.className = "badge " + (judge.enabled ? "ok" : "warn");
        document.getElementById("polJudgeProvider").textContent = judge.provider || "—";
        document.getElementById("polJudgeModel").textContent = judge.model || "—";
        document.getElementById("polJudgeConfigured").textContent = judge.configured ? "API key present" : "No API key set";
        document.getElementById("polScopes").textContent = (p.authorized_scopes || []).join(", ");

        renderChips(document.getElementById("polBlockedTools"), p.blocked_tools, "danger", "None");
        renderChips(document.getElementById("polAllowedTools"), p.allowed_tools, "ok", "None (fail-closed default)");
        renderChips(document.getElementById("polDomains"), p.allowed_domains, "ok", "None");
        renderChips(document.getElementById("polOutboundTypes"), p.outbound_action_types, "warn", "None");
        renderChips(document.getElementById("polHighRiskTools"), p.high_risk_tools, "warn", "None");
        renderChips(document.getElementById("polHighRiskTypes"), p.high_risk_action_types, "", "None");

        const rw = document.getElementById("polRulesWrap");
        rw.textContent = "";
        const rules = Array.isArray(p.rules) ? p.rules : [];
        if (rules.length === 0) {{
          rw.appendChild(el("div", "empty-state", "No custom policy rules configured."));
          return;
        }}
        const table = document.createElement("table");
        const thead = document.createElement("thead");
        const hr = document.createElement("tr");
        for (const col of ["Name", "Match", "Decision", "Reason"]) hr.appendChild(el("th", "", col));
        thead.appendChild(hr);
        table.appendChild(thead);
        const tbody = document.createElement("tbody");
        for (const r of rules) {{
          const tr = document.createElement("tr");
          tr.appendChild(el("td", "mono", r.name));
          const matchParts = [];
          if (r.tool_name) matchParts.push("tool=" + r.tool_name);
          if (r.action_type) matchParts.push("type=" + r.action_type);
          tr.appendChild(el("td", "mono", matchParts.join(", ")));
          const dc = document.createElement("td");
          dc.appendChild(el("span", "badge " + r.decision, r.decision));
          tr.appendChild(dc);
          tr.appendChild(el("td", "", r.reason || "—"));
          tbody.appendChild(tr);
        }}
        table.appendChild(tbody);
        rw.appendChild(table);
      }}

      async function refreshActiveView() {{
        if (!activeToken) return;
        clearBanner(globalError);
        try {{
          if (activeView === "overview") await loadOverview();
          else if (activeView === "approvals") await Promise.all([loadApprovals(), loadOverviewBadgeOnly()]);
          else if (activeView === "audit") await loadAudit();
          else if (activeView === "policy") await loadPolicy();
        }} catch (err) {{
          showBanner(globalError, err.message);
        }}
      }}

      function configureAutoRefresh() {{
        if (refreshTimer) {{
          clearInterval(refreshTimer);
          refreshTimer = null;
        }}
        const ms = Number(autoRefreshSelect.value || "0");
        if (ms > 0 && activeToken) {{
          refreshTimer = setInterval(refreshActiveView, ms);
        }}
      }}

      async function attemptSignIn() {{
        clearBanner(loginError);
        const candidate = tokenInput.value.trim();
        if (candidate.length < 32) {{
          showBanner(loginError, "Enter a valid reviewer bearer token (32+ chars) or JWT.");
          return;
        }}
        activeToken = candidate;
        tokenInput.value = "";
        try {{
          await loadOverview();
          loginScreen.classList.add("hidden");
          appShell.classList.remove("hidden");
          configureAutoRefresh();
          toast("Connected to Security Oversight Control Plane", "ok");
        }} catch (err) {{
          activeToken = "";
          showBanner(loginError, err.message);
        }}
      }}

      document.getElementById("signInBtn").addEventListener("click", attemptSignIn);
      tokenInput.addEventListener("keydown", (e) => {{
        if (e.key === "Enter") attemptSignIn();
      }});

      document.getElementById("signOutBtn").addEventListener("click", () => {{
        activeToken = "";
        approvalsCache = [];
        auditCache = [];
        selectedApprovalId = null;
        if (refreshTimer) {{ clearInterval(refreshTimer); refreshTimer = null; }}
        appShell.classList.add("hidden");
        loginScreen.classList.remove("hidden");
        clearBanner(globalError);
        clearBanner(loginError);
      }});

      document.getElementById("refreshBtn").addEventListener("click", refreshActiveView);
      document.getElementById("goAuditBtn").addEventListener("click", () => switchView("audit"));
      autoRefreshSelect.addEventListener("change", configureAutoRefresh);
      document.getElementById("approvalSearch").addEventListener("input", renderQueue);
      document.getElementById("auditSearch").addEventListener("input", renderFilteredAudit);

      for (const btn of document.querySelectorAll(".nav-btn")) {{
        btn.addEventListener("click", () => switchView(btn.dataset.view));
      }}
      for (const tab of document.querySelectorAll(".tab-btn")) {{
        tab.addEventListener("click", () => {{
          activeStatus = tab.dataset.status;
          for (const t of document.querySelectorAll(".tab-btn")) {{
            t.classList.toggle("active", t === tab);
          }}
          selectedApprovalId = null;
          refreshActiveView();
        }});
      }}

      document.addEventListener("keydown", (e) => {{
        if (!activeToken) return;
        const tag = (e.target && e.target.tagName || "").toLowerCase();
        if (tag === "input" || tag === "textarea" || tag === "select") return;
        const key = e.key.toLowerCase();
        if (key === "r") {{
          refreshActiveView();
        }} else if ((key === "a" || key === "d") && activeView === "approvals" && selectedApprovalId) {{
          const pane = document.getElementById("inspectorPane");
          if (pane && typeof pane._requestDecision === "function") {{
            pane._requestDecision(key === "a" ? "approve" : "deny", true);
          }}
        }}
      }});
    }})();
  </script>
</body>
</html>
"""
    return html, csp
