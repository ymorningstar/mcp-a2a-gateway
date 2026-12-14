import { createServer, type IncomingMessage, type ServerResponse } from "node:http";

import { afterEach, describe, expect, it } from "vitest";

import { A2AError, sendMessage } from "../src/a2a.js";

interface Stub {
  url: string;
  close: () => Promise<void>;
  lastHeaders?: IncomingMessage["headers"];
  lastBody?: string;
}

const open: Stub[] = [];

function stubAgent(handler: (request: IncomingMessage, response: ServerResponse, body: string) => void): Promise<Stub> {
  return new Promise((resolve, reject) => {
    const stub: Stub = {
      url: "",
      close: () => new Promise((done) => server.close(() => done())),
    };
    const server = createServer((request, response) => {
      let body = "";
      request.setEncoding("utf8");
      request.on("data", (chunk: string) => {
        body += chunk;
      });
      request.on("end", () => {
        stub.lastHeaders = request.headers;
        stub.lastBody = body;
        handler(request, response, body);
      });
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address === null || typeof address === "string") {
        reject(new Error("no port"));
        return;
      }
      stub.url = `http://127.0.0.1:${address.port}/a2a`;
      open.push(stub);
      resolve(stub);
    });
  });
}

afterEach(async () => {
  await Promise.all(open.splice(0).map((stub) => stub.close()));
});

describe("sendMessage", () => {
  it("posts a message/send and returns joined text parts", async () => {
    const stub = await stubAgent((_request, response) => {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({
        jsonrpc: "2.0",
        id: "x",
        result: { parts: [{ kind: "text", text: "line one" }, { kind: "text", text: "line two" }] },
      }));
    });
    const text = await sendMessage({ url: stub.url, token: "secret-token" }, "hello");
    expect(text).toBe("line one\nline two");
    const body = JSON.parse(stub.lastBody!) as Record<string, unknown>;
    expect(body.method).toBe("message/send");
    expect((body.params as Record<string, unknown>).message).toMatchObject({
      role: "user",
      parts: [{ kind: "text", text: "hello" }],
    });
    expect(stub.lastHeaders?.authorization).toBe("Bearer secret-token");
  });

  it("raises protocol errors for JSON-RPC errors and missing text", async () => {
    const errorStub = await stubAgent((_request, response) => {
      response.end(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "agent busy" } }));
    });
    await expect(sendMessage({ url: errorStub.url }, "x")).rejects.toThrow(/agent busy/);

    const emptyStub = await stubAgent((_request, response) => {
      response.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { metadata: {} } }));
    });
    await expect(sendMessage({ url: emptyStub.url }, "x")).rejects.toMatchObject({ kind: "protocol" });
  });

  it("raises transport errors on HTTP failures", async () => {
    const stub = await stubAgent((_request, response) => {
      response.writeHead(503).end("down");
    });
    await expect(sendMessage({ url: stub.url }, "x")).rejects.toMatchObject({ kind: "transport" });
  });

  it("rejects oversized responses", async () => {
    const stub = await stubAgent((_request, response) => {
      response.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { parts: [{ text: "y".repeat(200) }] } }));
    });
    await expect(sendMessage({ url: stub.url, maxResponseBytes: 50 }, "x")).rejects.toMatchObject({ kind: "too-large" });
  });

  it("times out slow agents", async () => {
    const stub = await stubAgent((_request, response) => {
      setTimeout(() => response.end("{}"), 500);
    });
    await expect(sendMessage({ url: stub.url, timeoutMs: 20 }, "x")).rejects.toMatchObject({ kind: "timeout" });
  });

  it("wraps network failures as transport errors", async () => {
    const failingFetch = (() => Promise.reject(new Error("ECONNREFUSED"))) as typeof fetch;
    await expect(sendMessage({ url: "http://127.0.0.1:1/a2a", fetchImpl: failingFetch }, "x"))
      .rejects.toBeInstanceOf(A2AError);
  });
});
