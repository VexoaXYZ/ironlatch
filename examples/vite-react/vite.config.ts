import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  // Same-origin auth: forward /api/auth to the deployment. In production use
  // your host's rewrite (Vercel, Netlify, Cloudflare) to the same target.
  const proxy = { "/api/auth": { target: env.VITE_CONVEX_SITE_URL, changeOrigin: true } };
  return { plugins: [react()], server: { proxy }, preview: { proxy } };
});
