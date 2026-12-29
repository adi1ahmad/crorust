  <style>
    :root {
      --bg: #0b0d11;
      --bg-subtle: #0d1014;
      --surface: #12151a;
      --surface-hover: #1f242d;
      --border: #2a313b;
      --border-strong: #4c5666;
      --heading: #eef1f5;
      --text: #b5bec9;
      --muted: #8a95a3;
      --link: #7ac0e0;
      --accent: #0d7a6e;
      --accent-soft: rgba(78, 197, 180, 0.12);
      --accent-border: #2a5752;
      --emerald: #72c68b;
      --emerald-soft: rgba(114, 198, 139, 0.12);
      --emerald-border: #2d5238;
      --purple: #b392e8;
      --purple-soft: rgba(179, 146, 232, 0.12);
      --purple-border: #483a61;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    }
    *, *::before, *::after { box-sizing: border-box; }
    html, body { margin: 0; padding: 0; overflow-x: clip; }
    body {
      background: radial-gradient(ellipse 80% 45% at 50% -15%, rgba(78, 197, 180, 0.08), transparent 65%), var(--bg);
      color: var(--text);
      font: 16px/1.65 var(--sans);
      -webkit-font-smoothing: antialiased;
    }
    a { color: var(--link); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code, pre { font-family: var(--mono); font-size: 13.5px; }
    code {
      background: rgba(110, 118, 129, 0.18);
      color: var(--heading);
      padding: 2px 6px;
      border-radius: 5px;
      border: 1px solid rgba(48, 54, 61, 0.7);
    }
    pre {
      margin: 0;
      padding: 16px 18px;
      background: var(--bg-subtle);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow-x: auto;
      max-width: 100%;
      line-height: 1.55;
    }
    pre code { background: none; border: 0; padding: 0; color: var(--text); }

    .site-header {
      position: sticky;
      top: 0;
      z-index: 50;
      background: rgba(13, 17, 23, 0.88);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      border-bottom: 1px solid var(--border);
    }
    .header-inner {
      max-width: 1120px;
      margin: 0 auto;
      padding: 0 20px;
      min-height: 60px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 9px;
      font-weight: 700;
      font-size: 17px;
      letter-spacing: -0.02em;
      color: var(--heading);
      flex-shrink: 0;
    }
    .brand:hover { text-decoration: none; color: #fff; }
    .brand-dot {
      width: 10px;
      height: 10px;
      border-radius: 3px;
      background: var(--accent);
      box-shadow: 0 0 12px rgba(56, 217, 192, 0.40);
      display: inline-block;
    }
    .nav-desktop { display: flex; align-items: center; gap: 4px; flex: 1; margin-left: 12px; }
    .nav-desktop a, .nav-ext a {
      color: var(--muted);
      font-size: 14px;
      font-weight: 500;
      padding: 6px 10px;
      border-radius: 7px;
      transition: color 0.15s ease, background 0.15s ease;
      white-space: nowrap;
    }
    .nav-desktop a:hover, .nav-ext a:hover { color: var(--heading); background: rgba(255, 255, 255, 0.05); text-decoration: none; }
    .nav-desktop a[aria-current="page"] { color: var(--heading); background: var(--accent-soft); border: 1px solid var(--accent-border); }
    .nav-ext { display: flex; align-items: center; gap: 2px; flex-shrink: 0; padding-left: 12px; border-left: 1px solid var(--border); }
    .nav-ext a { font-size: 13px; padding: 5px 8px; }
    .nav-menu { display: none; position: relative; }
    .nav-menu summary {
      list-style: none;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 7px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--heading);
      font-size: 14px;
      font-weight: 500;
      user-select: none;
    }
    .nav-menu summary::-webkit-details-marker { display: none; }
    .nav-menu[open] summary { border-color: var(--accent-border); background: var(--accent-soft); }
    .nav-menu-panel {
      position: absolute;
      right: 0;
      top: calc(100% + 8px);
      width: min(260px, calc(100vw - 32px));
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 8px;
      box-shadow: 0 18px 40px rgba(0, 0, 0, 0.55);
      display: flex;
      flex-direction: column;
      gap: 2px;
    }
    .nav-menu-panel a { display: block; padding: 9px 12px; border-radius: 7px; color: var(--text); font-size: 14px; font-weight: 500; }
    .nav-menu-panel a:hover { background: rgba(255, 255, 255, 0.06); text-decoration: none; }
    .nav-menu-panel a[aria-current="page"] { color: var(--heading); background: var(--accent-soft); border: 1px solid var(--accent-border); }
    .nav-menu-sep { height: 1px; background: var(--border); margin: 6px 4px; }
    .nav-menu-ext { display: flex; flex-wrap: wrap; gap: 6px; padding: 4px 6px; }
    .nav-menu-ext a { font-size: 13px; padding: 5px 9px; color: var(--muted); background: var(--bg-subtle); border: 1px solid var(--border); border-radius: 6px; }
    @media (max-width: 860px) {
      .nav-desktop, .nav-ext { display: none; }
      .nav-menu { display: block; }
    }

    .container { max-width: 960px; margin: 0 auto; padding: 28px 20px 64px; }
    .breadcrumb { display: flex; align-items: center; gap: 8px; font-size: 14px; color: var(--muted); margin-bottom: 18px; }
    .breadcrumb span[aria-current="page"] { color: var(--heading); font-family: var(--mono); }

    .hero-card {
      background: linear-gradient(135deg, rgba(18, 21, 26, 0.96), rgba(13, 16, 20, 0.98));
      border: 1px solid var(--accent-border);
      border-radius: 16px;
      padding: 32px 28px;
      margin-bottom: 28px;
      position: relative;
      overflow: hidden;
    }
    .hero-card::before {
      content: "";
      position: absolute;
      inset: 0 0 auto 0;
      height: 2px;
      background: linear-gradient(90deg, var(--accent), var(--purple), var(--link));
    }
    .eyebrow {
      display: inline-block;
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: #4ec5b4;
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
      padding: 3px 10px;
      border-radius: 999px;
      margin-bottom: 14px;
    }
    h1 { margin: 0 0 12px; font-size: clamp(26px, 3.6vw, 36px); line-height: 1.2; letter-spacing: -0.025em; color: var(--heading); }
    .hero-lead { margin: 0 0 20px; font-size: 16.5px; color: var(--text); max-width: 760px; }
    .meta-badges { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 22px; }
    .meta-pill { font-size: 12.5px; font-family: var(--mono); color: var(--text); background: var(--bg); border: 1px solid var(--border); padding: 4px 10px; border-radius: 7px; }
    .meta-pill-nightly { color: #c49bff; background: var(--purple-soft); border-color: var(--purple-border); }
    .hero-actions { display: flex; flex-wrap: wrap; gap: 10px; }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 10px 18px;
      border-radius: 8px;
      font-size: 14.5px;
      font-weight: 600;
      transition: transform 0.12s ease, background 0.15s ease, border-color 0.15s ease;
    }
    .btn:hover { text-decoration: none; transform: translateY(-1px); }
    .btn-primary { background: #e8edf2; color: #0f1318; border: 1px solid #e8edf2; }
    .btn-primary:hover { background: #ffffff; color: #0f1318; }
    .btn-secondary { background: var(--surface); color: var(--heading); border: 1px solid var(--border); }
    .btn-secondary:hover { background: var(--surface-hover); border-color: var(--border-strong); }

    .callout {
      margin-top: 14px;
      padding: 14px 16px;
      border-radius: 10px;
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
      font-size: 14.5px;
      color: var(--text);
    }
    .callout-nightly {
      margin-top: 12px;
      padding: 13px 16px;
      border-radius: 10px;
      background: var(--purple-soft);
      border: 1px solid var(--purple-border);
      font-size: 14.5px;
      color: var(--text);
    }
    .callout strong, .callout-nightly strong { color: var(--heading); }

    .section-card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 24px 26px; margin-bottom: 20px; }
    h2 { margin: 0 0 12px; font-size: 20px; letter-spacing: -0.015em; color: var(--heading); }
    .section-card p { margin: 0 0 12px; }
    .section-card p:last-child { margin-bottom: 0; }
    .section-card ul { margin: 0; padding-left: 20px; }
    .section-card li { margin-bottom: 8px; }
    .section-card li:last-child { margin-bottom: 0; }

    .related-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(240px, 100%), 1fr)); gap: 14px; margin-top: 14px; }
    .related-card {
      display: flex;
      flex-direction: column;
      gap: 6px;
      padding: 16px 18px;
      background: var(--bg-subtle);
      border: 1px solid var(--border);
      border-radius: 10px;
      transition: border-color 0.15s ease, transform 0.15s ease;
    }
    .related-card:hover { border-color: var(--link); text-decoration: none; transform: translateY(-1px); }
    .related-title { font-weight: 600; color: var(--heading); font-size: 15px; }
    .related-desc { font-size: 13.5px; color: var(--muted); line-height: 1.5; }

    .site-footer {
      margin-top: 44px;
      padding-top: 22px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      font-size: 14px;
      color: var(--muted);
    }
    .footer-links { display: flex; flex-wrap: wrap; gap: 16px; }
    @media (max-width: 640px) {
      .hero-card, .section-card { padding: 20px 18px; }
    }
  </style>
</head>
<body>
