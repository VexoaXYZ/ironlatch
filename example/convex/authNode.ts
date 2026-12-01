"use node";
// Plugins that need Node built-ins run here. @better-auth/sso bundles SAML
// support (samlify), which cannot load in Convex's default runtime.
import { sso } from "@better-auth/sso";
import { ironlatch } from "./auth";

export const { ironlatchNode } = ironlatch.nodeFunctions({
  plugins: () => {
    const site = process.env.CONVEX_SITE_URL!;
    return [
      sso({
        defaultSSO: [
          {
            domain: "sso.example.com",
            providerId: "workforce",
            oidcConfig: {
              issuer: `${site}/mock-idp`,
              clientId: "workforce-client",
              clientSecret: "workforce-secret",
              pkce: true,
              discoveryEndpoint: `${site}/mock-idp/.well-known/openid-configuration`,
            },
          },
        ],
      }),
    ];
  },
});
