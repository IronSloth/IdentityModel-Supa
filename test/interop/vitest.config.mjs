import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["*.test.mjs"],
    expect: { requireAssertions: true },
    coverage: {
      provider: "v8",
      include: ["interop.mjs"],
      // Text only, so a run leaves no report files behind.
      reporter: ["text"],
      thresholds: { statements: 80, branches: 80, functions: 80, lines: 80 },
    },
  },
});
