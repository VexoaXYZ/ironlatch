// In an app this is `import { createIronlatch } from "ironlatch";`
import { apiKey } from "@better-auth/api-key";
import { passkey } from "@better-auth/passkey";
import { scim } from "@better-auth/scim";
import { stripe } from "@better-auth/stripe";
import Stripe from "stripe";
import {
  admin,
  anonymous,
  bearer,
  deviceAuthorization,
  emailOTP,
  genericOAuth,
  jwt,
  magicLink,
  multiSession,
  oneTimeToken,
  organization,
  phoneNumber,
  twoFactor,
  username,
} from "better-auth/plugins";
import { createIronlatch } from "../../src/server";
import { components } from "./_generated/api";
import type { DataModel } from "./_generated/dataModel";
import type { MutationCtx } from "./_generated/server";

/**
 * Test "mail provider": posts to this deployment's /test/outbox route. Calling
 * fetch also exercises ironlatch's escalation from mutation to action.
 */
async function mail(msg: { to: string; kind: string; url?: string; token?: string; code?: string }) {
  await fetch(`${process.env.CONVEX_SITE_URL}/test/outbox`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(msg),
  });
}

export const ironlatch = createIronlatch<DataModel>(components.ironlatch, {
  options: () => {
    const site = process.env.CONVEX_SITE_URL!;
    return {
      secret: process.env.BETTER_AUTH_SECRET,
      // Served both directly and through the examples' proxies: build
      // callback URLs for whichever host the request came through. The
      // forwarded host is only taken from a proxy holding IRONLATCH_PROXY_SECRET.
      baseURL: {
        allowedHosts: [new URL(site).host, "localhost:4173", "localhost:3000", "localhost:3001"],
        fallback: site,
      },
      advanced: { trustedProxyHeaders: true },
      // 5173 is the e2e suite's origin; 4173, 3000 and 3001 are the Vite,
      // Next.js and TanStack Start examples in examples/.
      trustedOrigins: [
        "http://localhost:5173",
        "http://localhost:4173",
        "http://localhost:3000",
        "http://localhost:3001",
        "https://*.ironlatch.dev",
      ],
      emailAndPassword: {
        enabled: true,
        sendResetPassword: ({ user, url, token }) => mail({ to: user.email, kind: "reset", url, token }),
      },
      emailVerification: {
        sendOnSignUp: process.env.IRONLATCH_VERIFY_ON_SIGNUP === "on",
        sendVerificationEmail: ({ user, url, token }) =>
          mail({ to: user.email, kind: "verify", url, token }),
      },
      user: {
        changeEmail: { enabled: true, updateEmailWithoutVerification: true },
        deleteUser: { enabled: true },
      },
      rateLimit: {
        enabled: true,
        // The end-to-end suite runs from one IP, so relax Better Auth's tight
        // default rules; one path keeps a strict rule to test limiting.
        customRules: {
          "/is-username-available": { window: 60, max: 3 },
          "/sign-in/*": { window: 10, max: 100 },
          "/sign-up/*": { window: 10, max: 100 },
          "/change-*": { window: 10, max: 100 },
          "/request-password-reset": { window: 60, max: 100 },
          "/send-verification-email": { window: 60, max: 100 },
          "/email-otp/*": { window: 60, max: 100 },
          "/device": { window: 10, max: 100 },
        },
      },
      databaseHooks: {
        user: {
          create: {
            // Test hook: "admin+" addresses become admins.
            before: async (user) =>
              user.email.startsWith("admin+") ? { data: { ...user, role: "admin" } } : undefined,
          },
        },
        account: {
          create: {
            // Test hook: fail account creation mid sign-up to prove the rollback path.
            before: async () => {
              if (process.env.IRONLATCH_TEST_FAIL_ACCOUNT === "on") {
                throw new Error("test: account creation failed");
              }
            },
          },
        },
      },
      plugins: [
        username(),
        twoFactor(),
        organization({
          sendInvitationEmail: (data) => mail({ to: data.email, kind: "invite", token: data.id }),
        }),
        admin(),
        anonymous(),
        magicLink({
          sendMagicLink: ({ email, url, token }) => mail({ to: email, kind: "magic", url, token }),
        }),
        emailOTP({
          sendVerificationOTP: ({ email, otp, type }) => mail({ to: email, kind: `otp-${type}`, code: otp }),
        }),
        phoneNumber({
          sendOTP: ({ phoneNumber: to, code }) => mail({ to, kind: "sms", code }),
          signUpOnVerification: {
            getTempEmail: (phone) => `${phone.replace(/\D/g, "")}@phone.example.com`,
          },
        }),
        deviceAuthorization({ verificationUri: "/device" }),
        oneTimeToken(),
        multiSession(),
        jwt(),
        bearer(),
        apiKey({ enableSessionForAPIKeys: true }),
        passkey({ rpID: new URL(site).hostname, rpName: "ironlatch", origin: site }),
        stripe({
          // Points at the mock Stripe API that this deployment serves under /v1/.
          stripeClient: new Stripe("sk_test_mock", {
            host: new URL(site).hostname,
            protocol: "https",
            port: 443,
            httpClient: Stripe.createFetchHttpClient(),
            maxNetworkRetries: 0,
          }),
          stripeWebhookSecret: process.env.IRONLATCH_TEST_STRIPE_WHSEC ?? "",
          // Off: creating the customer needs the network, which would take user
          // creation out of a transaction, and SCIM requires one. Stripe creates
          // the customer at the first upgrade instead.
          createCustomerOnSignUp: false,
          subscription: { enabled: true, plans: [{ name: "pro", priceId: "price_pro" }] },
        }),
        scim({
          connections: [
            {
              id: "live",
              credentials: [{ type: "bearer", id: "live-token", token: process.env.IRONLATCH_SCIM_TOKEN ?? "" }],
            },
          ],
        }),
        genericOAuth({
          config: [
            {
              providerId: "mock",
              clientId: "mock-client",
              clientSecret: "mock-secret",
              authorizationUrl: `${site}/mock-oauth/authorize`,
              tokenUrl: `${site}/mock-oauth/token`,
              userInfoUrl: `${site}/mock-oauth/userinfo`,
              scopes: ["openid", "email"],
            },
          ],
        }),
      ],
    };
  },
  tokenTtlSeconds: Number(process.env.IRONLATCH_TOKEN_TTL ?? 900),
  leakedPasswordCheck: process.env.IRONLATCH_LEAKED_CHECK !== "off",
  argon2: process.env.IRONLATCH_ARGON !== "off",
  // Mirror Better Auth users into the app's own `users` table.
  triggers: {
    user: {
      onCreate: async (ctx, user) => {
        await ctx.db.insert("users", {
          authId: user.id,
          email: user.email,
          name: user.name,
          role: user.role ?? undefined,
          signIns: 0,
        });
      },
      onUpdate: async (ctx, user) => {
        const row = await mirrorOf(ctx, user.id);
        if (row) await ctx.db.patch(row._id, { email: user.email, name: user.name, role: user.role ?? undefined });
      },
      onDelete: async (ctx, user) => {
        const row = await mirrorOf(ctx, user.id);
        if (row) await ctx.db.delete(row._id);
      },
    },
    session: {
      onCreate: async (ctx, session) => {
        const row = await mirrorOf(ctx, session.userId);
        if (row) await ctx.db.patch(row._id, { signIns: row.signIns + 1 });
      },
    },
  },
});

function mirrorOf(ctx: MutationCtx, authId: string) {
  return ctx.db
    .query("users")
    .withIndex("by_authId", (q) => q.eq("authId", authId))
    .unique();
}

export const { ironlatchQuery, ironlatchMutation, ironlatchAction, ironlatchTrigger } =
  ironlatch.functions();
