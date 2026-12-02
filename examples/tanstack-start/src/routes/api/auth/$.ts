import { createFileRoute } from "@tanstack/react-router";
import { authRouteHandlers } from "ironlatch/tanstack-start";

// Better Auth on this app's origin, proxied to the Convex deployment.
export const Route = createFileRoute("/api/auth/$")({
  server: { handlers: authRouteHandlers() },
});
