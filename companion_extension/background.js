// Local companion transport and ownership checks for scan-created tabs.
(function () {
  const api = typeof browser !== "undefined" ? browser : chrome;
  if (!api || !api.runtime || !api.runtime.onMessage) return;

  const uiOrigins = new Set(["http://127.0.0.1:7878"]);
  const bridgeUrls = {
    bridge_ping: "http://127.0.0.1:60067/stalker_ping",
    bridge_status: "http://127.0.0.1:60067/stalker_status",
    bridge_feed: "http://127.0.0.1:60067/stalker_feed",
  };
  const denied = () => ({ ok: false, status: 403, text: "" });

  async function queryIncognitoAllowed() {
    try { return Boolean(await api.extension.isAllowedIncognitoAccess()); }
    catch (_) { return false; }
  }

  async function reportCompanionHeartbeat() {
    const incognitoAllowed = await queryIncognitoAllowed();
    await Promise.all([...uiOrigins].map(async (origin) => {
      try {
        const response = await fetch(`${origin}/api/session`, {
          headers: { "X-Stalker-Companion": "1" },
        });
        if (!response.ok) return;
        const { token } = await response.json();
        await fetch(`${origin}/api/companion_heartbeat`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Stalker-Token": token },
          body: JSON.stringify({ incognito_allowed: incognitoAllowed }),
        });
      } catch (_) {}
    }));
  }
  reportCompanionHeartbeat();
  setInterval(reportCompanionHeartbeat, 2000);

  function searchUrl(raw) {
    try {
      const url = new URL(raw);
      if (url.protocol !== "https:" || !(url.hostname === "google.com" || url.hostname.endsWith(".google.com"))) return null;
      return url;
    } catch (_) { return null; }
  }

  function matchesQuery(raw, query) {
    const url = searchUrl(raw);
    return Boolean(url && url.pathname === "/search" && url.searchParams.get("q") === query);
  }

  async function ownedScan(sender, register) {
    if (!sender || !sender.tab || !Number.isInteger(sender.tab.id) || sender.frameId !== 0) return null;
    const url = searchUrl(sender.url);
    if (!url) return null;
    const key = `scan-tab-${sender.tab.id}`;
    const stored = await api.storage.session.get(key);
    let scan = stored[key];
    const queryUrl = url.pathname === "/search" ? url :
      (url.pathname.startsWith("/sorry/") ? searchUrl(url.searchParams.get("continue")) : null);
    const token = new URLSearchParams(url.hash.slice(1)).get("stalker_token") ||
      (queryUrl && new URLSearchParams(queryUrl.hash.slice(1)).get("stalker_token"));
    if (register && queryUrl && queryUrl.pathname === "/search" && token && /^[a-f0-9]{64}$/.test(token) && queryUrl.searchParams.has("q")) {
      if (!scan || scan.token !== token) {
        scan = { token, query: queryUrl.searchParams.get("q"), verified: false };
        await api.storage.session.set({ [key]: scan });
      }
    }
    if (!scan) return null;
    const continuesScan = url.pathname.startsWith("/sorry/")
      && matchesQuery(url.searchParams.get("continue"), scan.query);
    if (!matchesQuery(url.href, scan.query) && !continuesScan) {
      await api.storage.session.remove(key);
      return null;
    }
    return { key, scan };
  }

  async function handleMessage(message, sender) {
    if (!message || typeof message.action !== "string") return denied();
    if (message.action === "check_incognito_access") {
      try {
        const dashboard = new URL(sender.url);
        if (dashboard.protocol !== "http:" || dashboard.hostname !== "127.0.0.1") return denied();
        uiOrigins.add(dashboard.origin);
      } catch (_) { return denied(); }
      await reportCompanionHeartbeat();
      return { installed: true, incognitoAllowed: await queryIncognitoAllowed() };
    }

    const ownership = await ownedScan(sender, message.action === "bridge_ping");
    if (!ownership) return denied();
    const { key, scan } = ownership;
    if (!scan.verified && message.action !== "bridge_ping") return denied();

    if (bridgeUrls[message.action]) {
      try {
        const { pairingKey } = await api.storage.local.get("pairingKey");
        if (!/^[a-f0-9]{64}$/.test(pairingKey)) return denied();
        const encoder = new TextEncoder();
        const signingKey = await crypto.subtle.importKey("raw", encoder.encode(pairingKey),
          { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
        const signature = await crypto.subtle.sign("HMAC", signingKey, encoder.encode(scan.token));
        const proof = Array.from(new Uint8Array(signature), b => b.toString(16).padStart(2, "0")).join("");
        const options = {
          redirect: "error",
          method: message.action === "bridge_ping" ? "GET" : "POST",
          headers: { "X-Stalker-Companion": "1", "X-Stalker-Scan": proof },
        };
        if (options.method === "POST") {
          options.headers["Content-Type"] = "application/json";
          options.body = JSON.stringify({ ...message.payload, query: scan.query });
        }
        const response = await fetch(bridgeUrls[message.action], options);
        const text = await response.text();
        if (message.action === "bridge_ping" && response.ok && text.trim() === "stalker_pong") {
          scan.verified = true;
          await api.storage.session.set({ [key]: scan });
        }
        return { ok: response.ok, status: response.status, text };
      } catch (_) { return { ok: false, status: 0, text: "" }; }
    }

    if (message.action === "clean_history") {
      if (!sender.tab.incognito && api.history && Array.isArray(message.urls)) {
        // Only remove visited URLs for this owned query. Never search or purge unrelated history.
        await Promise.all(message.urls.filter(raw => matchesQuery(raw, scan.query)).map(async url => {
          try { await api.history.deleteUrl({ url }); } catch (_) {}
        }));
      }
      return { cleaned: true };
    }
    if (message.action === "close_tab") {
      await api.tabs.remove(sender.tab.id);
      await api.storage.session.remove(key);
      return { closed: true };
    }
    return denied();
  }

  api.runtime.onMessage.addListener((message, sender) => handleMessage(message, sender).catch(denied));
  api.tabs.onRemoved.addListener(tabId => {
    api.storage.session.remove(`scan-tab-${tabId}`).catch(() => {});
  });
})();
