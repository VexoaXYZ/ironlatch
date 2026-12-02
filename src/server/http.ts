import { v, type Infer } from "convex/values";

export const requestValidator = v.object({
  method: v.string(),
  url: v.string(),
  headers: v.array(v.array(v.string())),
  body: v.union(v.string(), v.null()),
  // Rate-limit keys the HTTP route already counted and allowed for this request.
  granted: v.optional(v.array(v.string())),
  // Function handle of `ironlatchTrigger`, for actions, which have no `ctx.db`.
  trigger: v.optional(v.string()),
});
export type SerializedRequest = Infer<typeof requestValidator>;

export type SerializedResponse = {
  status: number;
  headers: string[][];
  body: string;
};

export async function serializeRequest(request: Request): Promise<SerializedRequest> {
  const headers: string[][] = [];
  request.headers.forEach((value, key) => headers.push([key, value]));
  const body =
    request.method === "GET" || request.method === "HEAD" ? null : await request.text();
  return { method: request.method, url: request.url, headers, body };
}

export function toRequest(req: SerializedRequest): Request {
  const headers = new Headers();
  for (const [k, val] of req.headers) headers.append(k!, val!);
  return new Request(req.url, { method: req.method, headers, body: req.body ?? undefined });
}

export async function serializeResponse(res: Response): Promise<SerializedResponse> {
  const headers: string[][] = [];
  res.headers.forEach((value, key) => {
    if (key !== "set-cookie") headers.push([key, value]);
  });
  const cookies =
    typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  for (const c of cookies) headers.push(["set-cookie", c]);
  return { status: res.status, headers, body: await res.text() };
}

export function toResponse(res: SerializedResponse, extra?: Headers): Response {
  const headers = new Headers();
  for (const [k, val] of res.headers) headers.append(k!, val!);
  extra?.forEach((val, k) => headers.set(k, val));
  const empty = res.status === 204 || res.status === 304 || (res.status >= 300 && res.status < 400 && res.body === "");
  return new Response(empty ? null : res.body, { status: res.status, headers });
}
