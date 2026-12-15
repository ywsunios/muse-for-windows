import { DurableObject } from "cloudflare:workers";
import { RelayRoomCore, handleWorkerRequest } from "./relay-core.js";

function createPairArray() {
  const pair = new WebSocketPair();
  return [pair[0], pair[1]];
}

export class RelayRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.core = new RelayRoomCore(ctx);
    // Keepalive without waking the Durable Object from hibernation.
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair("ping", "pong")
    );
  }

  async fetch(request) {
    return this.core.fetch(request, createPairArray);
  }

  async webSocketMessage(ws, message) {
    return this.core.webSocketMessage(ws, message);
  }

  async webSocketClose(ws) {
    return this.core.webSocketClose(ws);
  }

  async webSocketError(ws) {
    return this.core.webSocketError(ws);
  }
}

export default {
  async fetch(request, env) {
    return handleWorkerRequest(request, env, (e) => {
      const id = e.RELAY_ROOM.idFromName("default");
      return e.RELAY_ROOM.get(id);
    });
  },
};
