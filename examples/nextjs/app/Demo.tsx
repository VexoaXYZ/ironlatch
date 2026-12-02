"use client";
import { useQuery } from "convex/react";
import { makeFunctionReference } from "convex/server";
import { useState, type FormEvent } from "react";
import { authClient } from "./auth";

// In your app: `import { api } from "../convex/_generated/api"` and `api.me.whoami`.
const whoami = makeFunctionReference<"query", Record<string, never>, { userId: string; sessionId: string } | null>(
  "me:whoami",
);

const tokenSubject = makeFunctionReference<"query", Record<string, never>, string | null>("me:tokenSubject");

export function Demo({ title }: { title: string }) {
  const { data: session, isPending } = authClient.useSession();
  const me = useQuery(whoami, {});
  const subject = useQuery(tokenSubject, {});
  const [error, setError] = useState("");

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const email = String(form.get("email"));
    const password = String(form.get("password"));
    const mode = (e.nativeEvent as SubmitEvent).submitter?.getAttribute("value");
    const res =
      mode === "sign-up"
        ? await authClient.signUp.email({ email, password, name: email.split("@")[0]! })
        : await authClient.signIn.email({ email, password });
    setError(res.error?.message ?? "");
  }

  return (
    <main style={{ fontFamily: "system-ui", maxWidth: 420, margin: "48px auto", lineHeight: 1.6 }}>
      <h1>{title}</h1>
      <p>
        Session: <b data-testid="session">{isPending ? "loading" : (session?.user.email ?? "signed out")}</b>
      </p>
      <p>
        Convex sees: <b data-testid="convex">{me === undefined ? "loading" : (me?.userId ?? "nobody")}</b>
      </p>
      <p>
        Token names: <b data-testid="token">{subject === undefined ? "loading" : (subject ?? "nobody")}</b>
      </p>
      {session ? (
        <button data-testid="sign-out" onClick={() => authClient.signOut()}>
          Sign out
        </button>
      ) : (
        <form onSubmit={submit} style={{ display: "grid", gap: 8 }}>
          <input name="email" type="email" placeholder="email" required />
          <input name="password" type="password" placeholder="password" required minLength={8} />
          <button type="submit" value="sign-up" data-testid="sign-up">
            Sign up
          </button>
          <button type="submit" value="sign-in" data-testid="sign-in">
            Sign in
          </button>
        </form>
      )}
      <p data-testid="error" style={{ color: "crimson" }}>
        {error}
      </p>
    </main>
  );
}
