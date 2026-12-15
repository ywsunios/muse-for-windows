// Pure JS relay logic shared between Cloudflare Workers (Durable Objects)
// and the local Node test/e2e harness.
//
// Security properties:
// - Never writes commands, responses, tokens, or payloads to disk / storage.
// - Rejects requests without a configured RELAY_KEY (503, fail-closed).
// - Constant-time comparison for both RELAY_KEY and SHA-256 authHash.
// - Worker/DO never sees the raw session_token or E2EE plaintext.

export const MAX_MESSAGE_BYTES = 24 * 1024 * 1024; // 24 MiB (CF WS limit is 32 MiB)
const AUTH_HASH_RE = /^[0-9a-f]{64}$/;
const textEncoder = new TextEncoder();

export function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const ab = textEncoder.encode(a);
  const bb = textEncoder.encode(b);
  const maxLen = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < maxLen; i++) {
    const av = i < ab.length ? ab[i] : 0;
    const bv = i < bb.length ? bb[i] : 0;
    diff |= av ^ bv;
  }
  return diff === 0;
}

export function parseBearerAuth(headerValue) {
  if (typeof headerValue !== "string") return null;
  const trimmed = headerValue.trim();
  if (trimmed.length < 8 || trimmed.slice(0, 7).toLowerCase() !== "bearer ") {
    return null;
  }
  const token = trimmed.slice(7).trim();
  const sep = token.lastIndexOf(":");
  if (sep <= 0 || sep === token.length - 1) {
    return null;
  }
  const relayKey = token.slice(0, sep);
  const authHash = token.slice(sep + 1);
  if (!relayKey || !AUTH_HASH_RE.test(authHash)) {
    return null;
  }
  return { relayKey, authHash };
}

export async function handleWorkerRequest(request, env, getRoomStub) {
  const url = new URL(request.url);

  if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
    return jsonResponse(200, {
      ok: true,
      service: "muse-control-relay",
      version: "0.2.0",
    });
  }

  if (url.pathname !== "/ws") {
    return jsonResponse(404, {
      ok: false,
      code: "NOT_FOUND",
      error: "Route not found",
    });
  }

  if (request.method !== "GET") {
    return jsonResponse(405, {
      ok: false,
      code: "METHOD_NOT_ALLOWED",
      error: "GET required for WebSocket upgrade",
    });
  }

  const configuredRelayKey = typeof env?.RELAY_KEY === "string" ? env.RELAY_KEY : "";
  if (!configuredRelayKey) {
    return jsonResponse(503, {
      ok: false,
      code: "RELAY_NOT_CONFIGURED",
      error: "RELAY_KEY secret is not configured on this Worker",
    });
  }

  const role = url.searchParams.get("role");
  if (role !== "agent" && role !== "client") {
    return jsonResponse(400, {
      ok: false,
      code: "INVALID_ROLE",
      error: "Query parameter role must be 'agent' or 'client'",
    });
  }

  const authHeader =
    request.headers.get("authorization") || request.headers.get("x-relay-auth");
  const parsed = parseBearerAuth(authHeader);
  if (!parsed) {
    return jsonResponse(401, {
      ok: false,
      code: "INVALID_AUTH_HEADER",
      error: "Authorization: Bearer <relay_key>:<auth_hash> header is required",
    });
  }

  if (!timingSafeEqualStr(parsed.relayKey, configuredRelayKey)) {
    return jsonResponse(401, {
      ok: false,
      code: "INVALID_RELAY_KEY",
      error: "Relay key rejected",
    });
  }

  const upgrade = request.headers.get("upgrade");
  if (!upgrade || upgrade.toLowerCase() !== "websocket") {
    return jsonResponse(426, {
      ok: false,
      code: "UPGRADE_REQUIRED",
      error: "Expected Upgrade: websocket",
    });
  }

  const headers = new Headers(request.headers);
  headers.delete("authorization");
  headers.delete("x-relay-auth");
  headers.set("x-muse-role", role);
  headers.set("x-muse-auth-hash", parsed.authHash);

  const forwarded = new Request(request.url, {
    method: request.method,
    headers,
  });

  const stub = getRoomStub(env);
  return stub.fetch(forwarded);
}

function safeClose(ws, code, reason) {
  try {
    ws.close(code, reason);
  } catch {
    // Socket may already be closing or closed.
  }
}

export class RelayRoomCore {
  constructor(ctx) {
    this.ctx = ctx;
  }

  activeAgentSocket(excluding = null) {
    const agents = this.ctx.getWebSockets("agent").filter((s) => s !== excluding);
    if (agents.length === 0) return null;
    return agents[agents.length - 1];
  }

  async fetch(request, createWebSocketPair) {
    const role = request.headers.get("x-muse-role");
    const authHash = request.headers.get("x-muse-auth-hash");
    if ((role !== "agent" && role !== "client") || !AUTH_HASH_RE.test(authHash || "")) {
      return jsonResponse(400, {
        ok: false,
        code: "INVALID_ROOM_HEADERS",
        error: "Missing validated role or auth hash",
      });
    }

    if (role === "agent") {
      for (const oldAgent of this.ctx.getWebSockets("agent")) {
        safeClose(oldAgent, 4000, "AGENT_REPLACED");
      }
      for (const client of this.ctx.getWebSockets("client")) {
        const meta = client.deserializeAttachment();
        if (!meta || !timingSafeEqualStr(meta.authHash, authHash)) {
          safeClose(client, 4401, "TOKEN_ROTATED");
        }
      }

      const [clientWs, serverWs] = createWebSocketPair();
      this.ctx.acceptWebSocket(serverWs, ["agent"]);
      serverWs.serializeAttachment({ role: "agent", authHash });
      return new Response(null, { status: 101, webSocket: clientWs });
    }

    // role === "client"
    const agent = this.activeAgentSocket();
    if (!agent) {
      return jsonResponse(503, {
        ok: false,
        code: "AGENT_OFFLINE",
        error: "Windows agent is not connected",
      });
    }
    const agentMeta = agent.deserializeAttachment();
    if (!agentMeta || !timingSafeEqualStr(authHash, agentMeta.authHash)) {
      return jsonResponse(403, {
        ok: false,
        code: "TOKEN_MISMATCH",
        error: "Session token does not match the active Windows agent",
      });
    }

    const clientId = crypto.randomUUID();
    const [clientWs, serverWs] = createWebSocketPair();
    this.ctx.acceptWebSocket(serverWs, ["client", `cid:${clientId}`]);
    serverWs.serializeAttachment({ role: "client", authHash, clientId });
    return new Response(null, { status: 101, webSocket: clientWs });
  }

  async webSocketMessage(ws, message) {
    if (typeof message !== "string") {
      safeClose(ws, 1003, "TEXT_FRAMES_ONLY");
      return;
    }
    if (message === "ping") {
      try {
        ws.send("pong");
      } catch {
        // ignore send errors
      }
      return;
    }
    if (message.length > MAX_MESSAGE_BYTES || textEncoder.encode(message).length > MAX_MESSAGE_BYTES) {
      safeClose(ws, 1009, "MESSAGE_TOO_LARGE");
      return;
    }

    let envelope;
    try {
      envelope = JSON.parse(message);
    } catch {
      safeClose(ws, 1007, "INVALID_JSON");
      return;
    }
    if (
      !envelope ||
      typeof envelope !== "object" ||
      Array.isArray(envelope) ||
      envelope.v !== 1 ||
      typeof envelope.id !== "string" ||
      envelope.id.length === 0 ||
      envelope.id.length > 128 ||
      typeof envelope.n !== "string" ||
      typeof envelope.c !== "string"
    ) {
      safeClose(ws, 1007, "INVALID_ENVELOPE");
      return;
    }

    const meta = ws.deserializeAttachment();
    if (!meta || (meta.role !== "agent" && meta.role !== "client")) {
      safeClose(ws, 1008, "MISSING_ATTACHMENT");
      return;
    }

    if (meta.role === "client") {
      const agent = this.activeAgentSocket();
      if (!agent) {
        safeClose(ws, 4503, "AGENT_OFFLINE");
        return;
      }
      const agentMeta = agent.deserializeAttachment();
      if (!agentMeta || !timingSafeEqualStr(meta.authHash, agentMeta.authHash)) {
        safeClose(ws, 4401, "TOKEN_ROTATED");
        return;
      }
      const routed = {
        v: 1,
        id: envelope.id,
        n: envelope.n,
        c: envelope.c,
        cid: meta.clientId,
      };
      agent.send(JSON.stringify(routed));
      return;
    }

    // meta.role === "agent"
    if (typeof envelope.cid !== "string" || envelope.cid.length === 0 || envelope.cid.length > 128) {
      return;
    }
    const targets = this.ctx.getWebSockets(`cid:${envelope.cid}`);
    if (!targets || targets.length === 0) {
      return;
    }
    const target = targets[0];
    const targetMeta = target.deserializeAttachment();
    if (!targetMeta || !timingSafeEqualStr(targetMeta.authHash, meta.authHash)) {
      safeClose(target, 4401, "TOKEN_ROTATED");
      return;
    }
    const clean = {
      v: 1,
      id: envelope.id,
      n: envelope.n,
      c: envelope.c,
    };
    target.send(JSON.stringify(clean));
  }

  handleDisconnect(ws) {
    const meta = ws.deserializeAttachment();
    if (meta?.role === "agent" && !this.activeAgentSocket(ws)) {
      for (const client of this.ctx.getWebSockets("client")) {
        safeClose(client, 4503, "AGENT_DISCONNECTED");
      }
    }
  }

  async webSocketClose(ws) {
    this.handleDisconnect(ws);
  }

  async webSocketError(ws) {
    this.handleDisconnect(ws);
  }
}
