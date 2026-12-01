/**
 * Test-only Stripe API under /v1/ on this deployment, for @better-auth/stripe.
 * Stateless: customers and subscriptions are derived from their ids. Checkout
 * sessions are recorded in the test outbox so the suite can send the matching
 * signed webhook.
 */
import { httpAction } from "./_generated/server";
import { internal } from "./_generated/api";

const now = () => Math.floor(Date.now() / 1000);

function parseForm(body: string) {
  const out: Record<string, string> = {};
  for (const [k, v] of new URLSearchParams(body)) out[k] = v;
  return out;
}
function nested(form: Record<string, string>, prefix: string) {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(form)) {
    const m = new RegExp(`^${prefix}\\[(.+)\\]$`).exec(k);
    if (m) out[m[1]!] = v;
  }
  return out;
}
const list = (data: unknown[] = []) => ({ object: "list", data, has_more: false, url: "/v1/list" });

export function mockSubscription(id: string, customer = "cus_mock") {
  const start = now() - 60;
  return {
    id,
    object: "subscription",
    customer,
    status: "active",
    cancel_at_period_end: false,
    cancel_at: null,
    canceled_at: null,
    ended_at: null,
    trial_start: null,
    trial_end: null,
    metadata: {},
    current_period_start: start,
    current_period_end: start + 30 * 86400,
    items: {
      object: "list",
      data: [
        {
          id: `si_${id}`,
          object: "subscription_item",
          quantity: 1,
          current_period_start: start,
          current_period_end: start + 30 * 86400,
          price: {
            id: "price_pro",
            object: "price",
            lookup_key: null,
            product: "prod_pro",
            unit_amount: 1000,
            currency: "usd",
            recurring: { interval: "month", interval_count: 1 },
          },
        },
      ],
    },
  };
}

export const mockStripe = httpAction(async (ctx, request) => {
  if (process.env.IRONLATCH_TEST_MODE !== "on") return new Response("test mode is off", { status: 404 });
  const url = new URL(request.url);
  const path = url.pathname;
  const form = request.method === "POST" ? parseForm(await request.text()) : {};
  const json = (body: unknown, status = 200) => Response.json(body, { status });

  if (path === "/v1/customers/search" || (path === "/v1/customers" && request.method === "GET")) return json(list());
  if (path === "/v1/customers" && request.method === "POST") {
    const email = form.email ?? "unknown@example.com";
    return json({ id: `cus_${email.replace(/[^a-zA-Z0-9]/g, "")}`, object: "customer", email, name: form.name ?? null, metadata: nested(form, "metadata") });
  }
  let m = /^\/v1\/customers\/([^/]+)$/.exec(path);
  if (m) return json({ id: m[1], object: "customer", email: null, deleted: false, metadata: nested(form, "metadata") });

  if (path === "/v1/prices") return json(list());
  m = /^\/v1\/prices\/([^/]+)$/.exec(path);
  if (m) return json(mockSubscription("x").items.data[0]!.price);

  if (path === "/v1/subscriptions") return json(list());
  m = /^\/v1\/subscriptions\/([^/]+)$/.exec(path);
  if (m) return json(mockSubscription(m[1]!));
  if (path === "/v1/subscription_schedules") return json(list());

  if (path === "/v1/checkout/sessions" && request.method === "POST") {
    const session = {
      id: `cs_test_${now()}`,
      object: "checkout.session",
      mode: form.mode,
      customer: form.customer ?? null,
      client_reference_id: form.client_reference_id ?? null,
      metadata: nested(form, "metadata"),
      url: "https://checkout.stripe.test/session",
    };
    await ctx.runMutation(internal.testing.record, {
      to: form.customer ?? "stripe",
      kind: "stripe-checkout",
      token: JSON.stringify(session),
    });
    return json(session);
  }
  if (path === "/v1/billing_portal/sessions" && request.method === "POST") {
    return json({ id: "bps_test", object: "billing_portal.session", url: "https://billing.stripe.test/portal" });
  }

  return json({ error: { type: "invalid_request_error", message: `mock: no route ${request.method} ${path}` } }, 404);
});
