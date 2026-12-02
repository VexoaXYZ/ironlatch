import { getToken } from "ironlatch/next";
import type { ReactNode } from "react";
import { Providers } from "./providers";

export const metadata = { title: "ironlatch + Next.js" };

export default async function RootLayout({ children }: { children: ReactNode }) {
  // Minted on the server, so Convex queries start signed in on first paint.
  const token = await getToken();
  return (
    <html lang="en">
      <body>
        <Providers initialToken={token}>{children}</Providers>
      </body>
    </html>
  );
}
