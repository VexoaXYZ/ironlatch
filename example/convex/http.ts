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

const http = httpRouter();
ironlatch.registerRoutes(http, internal.auth);

// Test-only routes (refuse unless IRONLATCH_TEST_MODE=on).
http.route({ path: "/test/outbox", method: "POST", handler: outboxHttp });
http.route({ path: "/test/headers", method: "GET", handler: headersHttp });
http.route({ path: "/mock-oauth/authorize", method: "GET", handler: oauthAuthorize });
http.route({ path: "/mock-oauth/token", method: "POST", handler: oauthToken });
http.route({ path: "/mock-oauth/userinfo", method: "GET", handler: oauthUserinfo });

export default http;
