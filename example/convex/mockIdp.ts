/**
 * Test-only OpenID Connect identity provider under /mock-idp/, for the SSO
 * plugin. Approves every request at once; the email comes from login_hint.
 * The RS256 signing key is a private JWK in IRONLATCH_TEST_IDP_KEY.
 */
import { httpAction } from "./_generated/server";

const enc = new TextEncoder();
const b64url = (b: Uint8Array | string) =>
  btoa(typeof b === "string" ? b : String.fromCharCode(...b))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
const fromB64url = (s: string) => atob(s.replace(/-/g, "+").replace(/_/g, "/"));

function issuer() {
  return `${process.env.CONVEX_SITE_URL}/mock-idp`;
}

function privateJwk(): JsonWebKey & { kid?: string } {
  return JSON.parse(process.env.IRONLATCH_TEST_IDP_KEY!);
}

async function signIdToken(claims: Record<string, unknown>) {
  const jwk = privateJwk();
  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "mock-idp" }));
  const body = b64url(JSON.stringify(claims));
  const sig = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(`${header}.${body}`)),
  );
  return `${header}.${body}.${b64url(sig)}`;
}

type Grant = { email: string; nonce?: string; clientId: string };
const sub = (email: string) => `idp_${email.replace(/[^a-zA-Z0-9]/g, "_")}`;

export const mockIdp = httpAction(async (_ctx, request) => {
  if (process.env.IRONLATCH_TEST_MODE !== "on") return new Response("test mode is off", { status: 404 });
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/mock-idp/, "");
  const iss = issuer();

  if (path === "/.well-known/openid-configuration") {
    return Response.json({
      issuer: iss,
      authorization_endpoint: `${iss}/authorize`,
      token_endpoint: `${iss}/token`,
      userinfo_endpoint: `${iss}/userinfo`,
      jwks_uri: `${iss}/jwks`,
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"],
      token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
      scopes_supported: ["openid", "email", "profile"],
      code_challenge_methods_supported: ["S256"],
    });
  }

  if (path === "/jwks") {
    const { kty, n, e } = privateJwk();
    return Response.json({ keys: [{ kty, n, e, alg: "RS256", use: "sig", kid: "mock-idp" }] });
  }

  if (path === "/authorize") {
    const grant: Grant = {
      email: url.searchParams.get("login_hint") ?? "sso@sso.example.com",
      nonce: url.searchParams.get("nonce") ?? undefined,
      clientId: url.searchParams.get("client_id") ?? "",
    };
    const back = new URL(url.searchParams.get("redirect_uri")!);
    back.searchParams.set("code", b64url(JSON.stringify(grant)));
    const state = url.searchParams.get("state");
    if (state) back.searchParams.set("state", state);
    return new Response(null, { status: 302, headers: { location: back.toString() } });
  }

  if (path === "/token" && request.method === "POST") {
    const form = new URLSearchParams(await request.text());
    const code = form.get("code");
    if (!code) return Response.json({ error: "invalid_grant" }, { status: 400 });
    const grant: Grant = JSON.parse(fromB64url(code));
    const now = Math.floor(Date.now() / 1000);
    const idToken = await signIdToken({
      iss,
      sub: sub(grant.email),
      aud: grant.clientId,
      iat: now,
      exp: now + 600,
      email: grant.email,
      email_verified: true,
      name: "Directory Employee",
      ...(grant.nonce ? { nonce: grant.nonce } : {}),
    });
    return Response.json({ access_token: code, token_type: "Bearer", expires_in: 600, id_token: idToken });
  }

  if (path === "/userinfo") {
    const token = request.headers.get("authorization")?.replace(/^Bearer /, "") ?? "";
    const grant: Grant = JSON.parse(fromB64url(token));
    return Response.json({ sub: sub(grant.email), email: grant.email, email_verified: true, name: "Directory Employee" });
  }

  return new Response("not found", { status: 404 });
});
