import { createAuthClient } from "better-auth/react";

// Better Auth is served from this app's own origin: `/api/auth` is proxied to
// the Convex deployment (vite.config.ts here, a rewrite on your host in
// production), so the session cookie is first-party and httpOnly.
export const authClient = createAuthClient({ baseURL: window.location.origin });
