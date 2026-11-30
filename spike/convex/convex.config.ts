import { defineApp } from "convex/server";
import noopc from "./noopc/convex.config";

const app = defineApp();
app.use(noopc);

export default app;
