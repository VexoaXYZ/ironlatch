/// <reference types="vite/client" />
import { createRootRoute, HeadContent, Outlet, Scripts } from "@tanstack/react-router";
import { ConvexReactClient } from "convex/react";
import { IronlatchProvider } from "ironlatch/react";
import { useState, type ReactNode } from "react";
import { authClient } from "../auth";
import { fetchToken } from "../convex";

export const Route = createRootRoute({
  head: () => ({
    meta: [{ charSet: "utf-8" }, { name: "viewport", content: "width=device-width, initial-scale=1" }, { title: "ironlatch + TanStack Start" }],
  }),
  // Mint the Convex token on the server so queries start signed in. The
  // provider reads it once, so never refetch it on navigation.
  loader: () => fetchToken(),
  staleTime: Infinity,
  shouldReload: false,
  shellComponent: Shell,
  component: Root,
});

function Shell({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <head>
        <HeadContent />
      </head>
      <body>
        {children}
        <Scripts />
      </body>
    </html>
  );
}

function Root() {
  const token = Route.useLoaderData();
  const [convex] = useState(() => new ConvexReactClient(import.meta.env.VITE_CONVEX_URL));
  return (
    <IronlatchProvider client={convex} authClient={authClient} initialToken={token}>
      <Outlet />
    </IronlatchProvider>
  );
}
