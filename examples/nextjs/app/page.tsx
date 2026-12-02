import { fetchQuery } from "convex/nextjs";
import { makeFunctionReference } from "convex/server";
import { getToken } from "ironlatch/next";
import { Demo } from "./Demo";

// In your app: `import { api } from "@/convex/_generated/api"` and `api.me.whoami`.
const whoami = makeFunctionReference<"query", Record<string, never>, { userId: string; sessionId: string } | null>(
  "me:whoami",
);

export default async function Home() {
  const token = await getToken();
  const me = await fetchQuery(whoami, {}, { token: token ?? undefined });
  return (
    <>
      <p style={{ fontFamily: "system-ui", maxWidth: 420, margin: "24px auto 0" }}>
        Server render saw: <b data-testid="ssr">{me?.userId ?? "nobody"}</b>
      </p>
      <Demo title="ironlatch + Next.js" />
    </>
  );
}
