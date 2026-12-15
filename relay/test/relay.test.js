import test from "node:test";
import assert from "node:assert/strict";
import {
  RelayRoomCore,
  handleWorkerRequest,
  timingSafeEqualStr,
} from "../src/relay-core.js";

class MockWebSocket {
  constructor(peerRef) {
    this.peerRef = peerRef;
    this.attachment = null;
    this.sent = [];
    this.closed = null;
    this.onCloseCallbacks = [];
  }
  serializeAttachment(val) {
    this.attachment = structuredClone(val);
  }
  deserializeAttachment() {
    return this.attachment ? structuredClone(this.attachment) : null;
  }
  send(data) {
    this.peerRef.current.sent.push(data);
  }
  close(code, reason) {
    if (this.closed) return;
    this.closed = { code, reason };
    for (const cb of this.onCloseCallbacks) cb();
  }
}

function createMockPair() {
  const clientRef = { current: null };
  const serverRef = { current: null };
  const client = new MockWebSocket(serverRef);
  const server = new MockWebSocket(clientRef);
  clientRef.current = client;
  serverRef.current = server;
  return [client, server];
}

// Simulates Durable Object WebSocket Hibernation by reinstantiating
// RelayRoomCore while preserving ONLY ctx-managed WebSockets & attachments.
class MockHibernatingContext {
  constructor() {
    this.sockets = []; // { ws, tags }
    Object.defineProperty(this, "storage", {
      get() {
        throw new Error("ctx.storage must NEVER be accessed by the relay!");
      },
    });
  }

  acceptWebSocket(ws, tags = []) {
    const entry = { ws, tags: [...tags] };
    this.sockets.push(entry);
    ws.onCloseCallbacks.push(() => {
      this.sockets = this.sockets.filter((s) => s.ws !== ws);
    });
  }

  getWebSockets(tag) {
    const open = this.sockets.filter((s) => !s.ws.closed);
    if (!tag) return open.map((s) => s.ws);
    return open.filter((s) => s.tags.includes(tag)).map((s) => s.ws);
  }
}

function makeRoomRunner(ctx) {
  return {
    async fetch(req) {
      // Monkey-patch Response so Node accepts status 101 in mock
      const origResponse = globalThis.Response;
      globalThis.Response = class MockResponse {
        constructor(body, init = {}) {
          this.status = init.status ?? 200;
          this.webSocket = init.webSocket ?? null;
          this.headers = new Headers(init.headers || {});
          this._body = body;
        }
        async json() {
          return JSON.parse(this._body);
        }
      };
      try {
        const room = new RelayRoomCore(ctx);
        return await room.fetch(req, createMockPair);
      } finally {
        globalThis.Response = origResponse;
      }
    },
    async deliverMessage(ws, data) {
      // Fresh instance simulates waking from DO hibernation
      const room = new RelayRoomCore(ctx);
      await room.webSocketMessage(ws, data);
    },
    async deliverClose(ws) {
      const room = new RelayRoomCore(ctx);
      await room.webSocketClose(ws);
    },
  };
}

const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);
const RELAY_KEY = "test_relay_key_0123456789";

function wsReq(role, relayKey, authHash) {
  return new Request(`https://relay.example.com/ws?role=${role}`, {
    method: "GET",
    headers: {
      upgrade: "websocket",
      authorization: `Bearer ${relayKey}:${authHash}`,
    },
  });
}

test("timingSafeEqualStr compares strings safely", () => {
  assert.equal(timingSafeEqualStr("abc", "abc"), true);
  assert.equal(timingSafeEqualStr("abc", "abd"), false);
  assert.equal(timingSafeEqualStr("abc", "abcd"), false);
});

test("/health succeeds without secrets", async () => {
  const res = await handleWorkerRequest(
    new Request("https://relay.example.com/health"),
    {},
    () => {
      throw new Error("should not hit DO");
    }
  );
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
});

test("rejects missing RELAY_KEY config (503 fail-closed)", async () => {
  const res = await handleWorkerRequest(wsReq("agent", RELAY_KEY, HASH_A), {}, () => {});
  assert.equal(res.status, 503);
  const body = await res.json();
  assert.equal(body.code, "RELAY_NOT_CONFIGURED");
});

test("rejects invalid RELAY_KEY with 401 before touching DO", async () => {
  const env = { RELAY_KEY };
  const res = await handleWorkerRequest(
    wsReq("client", "wrong_key_1234567890", HASH_A),
    env,
    () => {
      throw new Error("should not reach DO");
    }
  );
  assert.equal(res.status, 401);
  const body = await res.json();
  assert.equal(body.code, "INVALID_RELAY_KEY");
});

test("rejects client with 503 when agent is offline, and 403 on session token mismatch", async () => {
  const ctx = new MockHibernatingContext();
  const runner = makeRoomRunner(ctx);
  const env = { RELAY_KEY };

  // 1. Agent offline -> 503
  const offlineRes = await handleWorkerRequest(
    wsReq("client", RELAY_KEY, HASH_A),
    env,
    () => runner
  );
  assert.equal(offlineRes.status, 503);

  // 2. Agent connects with HASH_A
  const agentRes = await handleWorkerRequest(
    wsReq("agent", RELAY_KEY, HASH_A),
    env,
    () => runner
  );
  assert.equal(agentRes.status, 101);

  // 3. Client connects with wrong session hash HASH_B -> 403
  const mismatchRes = await handleWorkerRequest(
    wsReq("client", RELAY_KEY, HASH_B),
    env,
    () => runner
  );
  assert.equal(mismatchRes.status, 403);
});

test("routes opaque E2EE envelopes across hibernation and kicks old clients on token rotation", async () => {
  const ctx = new MockHibernatingContext();
  const runner = makeRoomRunner(ctx);
  const env = { RELAY_KEY };

  const agentRes = await handleWorkerRequest(
    wsReq("agent", RELAY_KEY, HASH_A),
    env,
    () => runner
  );
  assert.equal(agentRes.status, 101);
  const agentClientSide = agentRes.webSocket;
  const agentServerSide = ctx.getWebSockets("agent")[0];

  const clientRes = await handleWorkerRequest(
    wsReq("client", RELAY_KEY, HASH_A),
    env,
    () => runner
  );
  assert.equal(clientRes.status, 101);
  const cliClientSide = clientRes.webSocket;
  const cliServerSide = ctx.getWebSockets("client")[0];

  // Ping auto-response fallback
  await runner.deliverMessage(agentServerSide, "ping");
  assert.deepEqual(agentClientSide.sent.pop(), "pong");

  // Client sends encrypted command envelope (fresh RelayRoomCore = hibernation wake)
  const reqEnv = { v: 1, id: "req-1", n: "nonce123", c: "ciphertext123" };
  await runner.deliverMessage(cliServerSide, JSON.stringify(reqEnv));
  assert.equal(agentClientSide.sent.length, 1);
  const deliveredToAgent = JSON.parse(agentClientSide.sent[0]);
  assert.equal(deliveredToAgent.id, "req-1");
  assert.equal(deliveredToAgent.c, "ciphertext123");
  assert.ok(typeof deliveredToAgent.cid === "string" && deliveredToAgent.cid.length > 0);

  // Agent replies with encrypted response + cid
  const respEnv = {
    v: 1,
    id: "req-1",
    n: "nonce456",
    c: "resp_cipher456",
    cid: deliveredToAgent.cid,
  };
  await runner.deliverMessage(agentServerSide, JSON.stringify(respEnv));
  assert.equal(cliClientSide.sent.length, 1);
  const deliveredToCli = JSON.parse(cliClientSide.sent[0]);
  assert.deepEqual(deliveredToCli, {
    v: 1,
    id: "req-1",
    n: "nonce456",
    c: "resp_cipher456",
  });
  assert.equal("cid" in deliveredToCli, false);

  // Token rotation: agent reconnects with HASH_B -> old client closed 4401, old agent closed 4000
  const agentRes2 = await handleWorkerRequest(
    wsReq("agent", RELAY_KEY, HASH_B),
    env,
    () => runner
  );
  assert.equal(agentRes2.status, 101);
  assert.equal(agentServerSide.closed.code, 4000);
  assert.equal(cliServerSide.closed.code, 4401);

  // New client connects with HASH_B, then agent disconnects -> client gets 4503
  const clientRes2 = await handleWorkerRequest(
    wsReq("client", RELAY_KEY, HASH_B),
    env,
    () => runner
  );
  assert.equal(clientRes2.status, 101);
  const agent2Server = ctx.getWebSockets("agent")[0];
  const cli2Server = ctx.getWebSockets("client")[0];
  await runner.deliverClose(agent2Server);
  assert.equal(cli2Server.closed.code, 4503);
});
