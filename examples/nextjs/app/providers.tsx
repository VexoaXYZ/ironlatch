"use client";
import { ConvexReactClient } from "convex/react";
import { IronlatchProvider } from "ironlatch/react";
import { useState, type ReactNode } from "react";
import { authClient } from "./auth";

export function Providers({ initialToken, children }: { initialToken: string | null; children: ReactNode }) {
  const [convex] = useState(() => new ConvexReactClient(process.env.NEXT_PUBLIC_CONVEX_URL!));
  return (
    <IronlatchProvider client={convex} authClient={authClient} initialToken={initialToken}>
      {children}
    </IronlatchProvider>
  );
}
