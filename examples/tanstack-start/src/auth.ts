import { createAuthClient } from "better-auth/react";

// No baseURL: Better Auth is served from this app's own origin at /api/auth
// (src/routes/api/auth/$.ts proxies it to the Convex deployment).
export const authClient = createAuthClient();
