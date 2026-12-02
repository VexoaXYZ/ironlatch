import { ConvexReactClient } from "convex/react";
import { IronlatchProvider } from "ironlatch/react";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { authClient } from "./auth";
import { Demo } from "./Demo";

const convex = new ConvexReactClient(import.meta.env.VITE_CONVEX_URL);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <IronlatchProvider client={convex} authClient={authClient}>
      <Demo title="ironlatch + Vite" />
    </IronlatchProvider>
  </StrictMode>,
);
