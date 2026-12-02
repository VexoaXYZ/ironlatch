import { authRouteHandlers } from "ironlatch/next";

// Better Auth on this app's origin, proxied to the Convex deployment.
export const { GET, POST, PUT, PATCH, DELETE } = authRouteHandlers();
