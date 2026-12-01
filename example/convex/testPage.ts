/**
 * GET /test/app: a test page served from the deployment's own origin, so
 * auth cookies are first-party. It uses Better Auth's browser client and
 * Convex's websocket client the way an app would. Test mode only.
 */
import { httpAction } from "./_generated/server";

const page = (cloud: string) => `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ironlatch test app</title>
<style>
  body { font: 15px system-ui, sans-serif; margin: 24px; max-width: 720px; }
  input, button { font: inherit; padding: 6px 10px; margin: 4px 4px 4px 0; }
  pre { background: #f4f4f4; padding: 12px; white-space: pre-wrap; word-break: break-all; }
  .row { margin: 8px 0; }
  #status { font-weight: 600; }
</style></head>
<body>
<h1>ironlatch test app</h1>
<div class="row">
  <input id="email" placeholder="email" size="32">
  <input id="password" placeholder="password" type="password" size="24">
</div>
<div class="row">
  <button id="signup">Sign up</button>
  <button id="signin">Sign in</button>
  <button id="signout">Sign out</button>
  <button id="session">Get session</button>
</div>
<p>Status: <span id="status">loading</span></p>
<p>Convex whoami (live): <code id="whoami">waiting</code></p>
<pre id="log"></pre>
<script type="module">
  import { createAuthClient } from "https://esm.sh/better-auth@1.7.29/client";
  import { ConvexClient } from "https://esm.sh/convex@1.51.0/browser";
  import { makeFunctionReference } from "https://esm.sh/convex@1.51.0/server";

  const $ = (id) => document.getElementById(id);
  const log = (label, value) => { $("log").textContent = label + ": " + JSON.stringify(value, null, 2) + "\\n\\n" + $("log").textContent; };
  const auth = createAuthClient({ baseURL: location.origin });
  const convex = new ConvexClient(${JSON.stringify(cloud)});
  const whoami = makeFunctionReference("me:whoami");

  async function fetchToken() {
    const res = await fetch("/api/auth/convex/token", { credentials: "include" });
    return res.ok ? (await res.json()).token : null;
  }
  function connect() {
    convex.setAuth(fetchToken, (signedIn) => log("convex auth", signedIn));
  }
  convex.onUpdate(whoami, {}, (v) => { $("whoami").textContent = JSON.stringify(v); });
  connect();

  async function refresh() {
    const { data } = await auth.getSession();
    $("status").textContent = data ? "signed in as " + data.user.email : "signed out";
    return data;
  }
  const creds = () => ({ email: $("email").value, password: $("password").value });
  $("signup").onclick = async () => { const r = await auth.signUp.email({ ...creds(), name: "Browser" }); log("sign-up", r.error ?? "ok"); await refresh(); connect(); };
  $("signin").onclick = async () => { const r = await auth.signIn.email(creds()); log("sign-in", r.error ?? "ok"); await refresh(); connect(); };
  $("signout").onclick = async () => { const r = await auth.signOut(); log("sign-out", r.error ?? "ok"); await refresh(); };
  $("session").onclick = async () => log("session", (await refresh())?.user?.email ?? null);
  refresh();
</script>
</body></html>`;

export const appHttp = httpAction(async () => {
  if (process.env.IRONLATCH_TEST_MODE !== "on") return new Response("test mode is off", { status: 404 });
  return new Response(page(process.env.CONVEX_CLOUD_URL!), {
    headers: { "content-type": "text/html; charset=utf-8" },
  });
});
