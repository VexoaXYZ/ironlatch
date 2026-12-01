import { describe, expect, it } from "vitest";
import { escalationLog, RequestState } from "../src/server/state";

describe("escalationLog", () => {
  const refusal = () => new Error("Can't use cryptographic randomness in queries and mutations.");

  it("escalates when the error is logged as the message", () => {
    const s = new RequestState("query");
    escalationLog(s, { disabled: true })("error", refusal() as unknown as string);
    expect(s.escalateTo).toBe("action");
  });

  it("escalates when the error is an extra argument, and still calls the user logger", () => {
    const s = new RequestState("mutation");
    const seen: unknown[] = [];
    escalationLog(s, { log: (...a) => seen.push(a) })("error", "Error", refusal());
    expect(s.escalateTo).toBe("action");
    expect(seen).toHaveLength(1);
  });
});

describe("RequestState.noteRuntimeError", () => {
  it("moves a query that hits randomness or fetch up to an action", () => {
    const s = new RequestState("query");
    s.noteRuntimeError(new Error("Can't use cryptographic randomness in queries and mutations. Please consider using an action."));
    expect(s.escalateTo).toBe("action");
  });

  it("moves a query that only queries refuse up to a mutation", () => {
    const s = new RequestState("query");
    s.noteRuntimeError(new Error("Can't use Date.now() in queries"));
    expect(s.escalateTo).toBe("mutation");
  });

  it("never lowers the mode or reacts to unrelated errors", () => {
    const s = new RequestState("action");
    s.noteRuntimeError(new Error("Can't use fetch() in queries and mutations"));
    expect(s.escalateTo).toBeNull();
    const m = new RequestState("mutation");
    m.noteRuntimeError(new Error("Invalid password"));
    m.noteRuntimeError("plain string");
    expect(m.escalateTo).toBeNull();
  });

  it("ignores request-controlled text", () => {
    const s = new RequestState("query");
    s.noteRuntimeError("Can't use fetch() in queries and mutations");
    const api = new Error("Can't use fetch() in queries and mutations");
    api.name = "APIError";
    s.noteRuntimeError(api);
    s.noteRuntimeError(new Error("invalid callbackURL: Can't use fetch() in queries and mutations"));
    expect(s.escalateTo).toBeNull();
  });
});
