import { httpRouter } from "convex/server";
import { internal } from "./_generated/api";
import { ironlatch } from "./auth";

const http = httpRouter();
ironlatch.registerRoutes(http, internal.auth);

export default http;
