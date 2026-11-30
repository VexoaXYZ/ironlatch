import type { AuthConfig } from "convex/server";

const url = process.env.CONVEX_CLOUD_URL!;

export default {
  providers: [
    {
      type: "customJwt",
      issuer: url,
      jwks: `${url}/.well-known/jwks.json`,
      algorithm: "ES256",
      applicationID: "ironlatch-spike",
    },
  ],
} satisfies AuthConfig;
