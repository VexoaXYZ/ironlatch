import { httpRouter } from "convex/server";
import { internal } from "./_generated/api";
import { ironlatch } from "./auth";
import {
  headersHttp,
  oauthAuthorize,
  oauthToken,
  oauthUserinfo,
  outboxHttp,
} from "./testing";
import { appHttp } from "./testPage";
import { mockIdp } from "./mockIdp";
import { mockStripe } from "./mockStripe";

const http = httpRouter();
ironlatch.registerRoutes(http, internal.auth, { node: internal.authNode.ironlatchNode });

// Test-only routes (refuse unless IRONLATCH_TEST_MODE=on).
http.route({ path: "/test/outbox", method: "POST", handler: outboxHttp });
http.route({ path: "/test/headers", method: "GET", handler: headersHttp });
http.route({ path: "/test/app", method: "GET", handler: appHttp });
http.route({ pathPrefix: "/mock-idp/", method: "GET", handler: mockIdp });
http.route({ pathPrefix: "/mock-idp/", method: "POST", handler: mockIdp });
http.route({ pathPrefix: "/v1/", method: "GET", handler: mockStripe });
http.route({ pathPrefix: "/v1/", method: "POST", handler: mockStripe });
http.route({ path: "/mock-oauth/authorize", method: "GET", handler: oauthAuthorize });
http.route({ path: "/mock-oauth/token", method: "POST", handler: oauthToken });
http.route({ path: "/mock-oauth/userinfo", method: "GET", handler: oauthUserinfo });

export default http;
