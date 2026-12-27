// The website's side of the interface. On a computer that runs HACKSMITH, calls go to that HACKSMITH.
// Anywhere else, nothing is sent: this answers them itself from one recorded run of the made-up demo case.
{
  const real = window.fetch.bind(window), PACE = 700, CASE = "DEMO-001";
  const mode = real("/api/mode").then(r => r.ok ? r.json() : {}).catch(() => ({}));
  let demo, started = 0; const ticked = {};
  const load = () => demo ??= real("/demo.json").then(r => r.json());
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const routes = {
    "GET cases": () => json([CASE]),
    "GET signs": async () => json((await load()).signs),
    "GET overview": () => json({ events: [], history: [] }),
    "GET sample": () => json({}),
    "GET act": () => json({ check: null, log: [], busy: [], watching: false }),
    "GET report": async () => new Response((await load()).report),
    "POST run": () => { started = Date.now(); return json({}, 202); },
    "POST step": async (_, options) => { const b = JSON.parse(options.body); if (b.done) ticked[b.action] = new Date().toISOString(); else delete ticked[b.action]; return json({}); },
    "GET trace": async url => {
      if (url.searchParams.get("case") !== CASE) return json({}, 404);
      const { trace, phases } = await load(), n = started ? Math.floor((Date.now() - started) / PACE) + 1 : Infinity;
      if (n <= trace.entries.length) return json({ case: CASE, status: "running", phase: phases[n - 1], backends: trace.backends, entries: trace.entries.slice(0, n), findings: [] });
      return json({ ...trace, plan: trace.plan.map(p => ({ ...p, done: ticked[p.action] || null })) });
    },
  };
  window.argusWeb = mode.then(m => ({ demo: !m.local }));
  window.fetch = async (input, options = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url, location.href);
    if (url.origin !== location.origin || !url.pathname.startsWith("/api/") || (await mode).local) return real(input, options);
    const answer = routes[`${options.method || "GET"} ${url.pathname.slice(5)}`];
    return answer ? answer(url, options) : json({}, 404);
  };
}
