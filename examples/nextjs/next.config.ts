import type { NextConfig } from "next";

const config: NextConfig = {
  // This example lives inside the ironlatch repo; keep Next from treating the
  // repo root as the workspace.
  turbopack: { root: __dirname },
};

export default config;
