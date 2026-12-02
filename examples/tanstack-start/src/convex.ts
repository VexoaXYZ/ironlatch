import { createServerFn } from "@tanstack/react-start";
import { ConvexHttpClient } from "convex/browser";
import { makeFunctionReference } from "convex/server";
import { getToken } from "ironlatch/tanstack-start";

// In your app: `import { api } from "../convex/_generated/api"` and `api.me.whoami`.
export const whoami = makeFunctionReference<
  "query",
  Record<string, never>,
  { userId: string; sessionId: string } | null
>("me:whoami");

/** The Convex token for this request, minted on the server. */
export const fetchToken = createServerFn({ method: "GET" }).handler(() => getToken());

/** Who Convex thinks is signed in, asked from the server while rendering. */
export const serverWhoami = createServerFn({ method: "GET" }).handler(async () => {
  const token = await getToken();
  const client = new ConvexHttpClient(process.env.VITE_CONVEX_URL!);
  if (token) client.setAuth(token);
  return client.query(whoami, {});
});
