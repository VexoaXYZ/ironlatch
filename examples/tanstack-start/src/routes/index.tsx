import { createFileRoute } from "@tanstack/react-router";
import { Demo } from "../Demo";
import { serverWhoami } from "../convex";

export const Route = createFileRoute("/")({
  loader: () => serverWhoami(),
  component: Home,
});

function Home() {
  const me = Route.useLoaderData();
  return (
    <>
      <p style={{ fontFamily: "system-ui", maxWidth: 420, margin: "24px auto 0" }}>
        Server render saw: <b data-testid="ssr">{me?.userId ?? "nobody"}</b>
      </p>
      <Demo title="ironlatch + TanStack Start" />
    </>
  );
}
