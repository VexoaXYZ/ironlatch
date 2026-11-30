import { defineApp } from "convex/server";
// In an app this is `import ironlatch from "ironlatch/convex.config";`
import ironlatch from "../../src/component/convex.config";

const app = defineApp();
app.use(ironlatch);

export default app;
