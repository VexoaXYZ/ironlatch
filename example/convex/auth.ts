// In an app this is `import { createIronlatch } from "ironlatch";`
import { apiKey } from "@better-auth/api-key";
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

export const ironlatch = createIronlatch(components.ironlatch, {
  options: () => {
    const site = process.env.CONVEX_SITE_URL!;
    return {
      secret: process.env.BETTER_AUTH_SECRET,
      trustedOrigins: ["http://localhost:5173", "https://*.ironlatch.dev"],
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
  leakedPasswordCheck: process.env.IRONLATCH_LEAKED_CHECK !== "off",
  argon2: process.env.IRONLATCH_ARGON !== "off",
});

export const { ironlatchQuery, ironlatchMutation, ironlatchAction } = ironlatch.functions();
