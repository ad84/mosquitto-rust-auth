import http from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";

const port = parsePort(process.env.MOSQUITTO_RUST_AUTH_FIXTURE_PORT, 5081);
const tlsCertPath = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_TLS_CERT ?? "";
const tlsKeyPath = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_TLS_KEY ?? "";
const tlsPort = parsePort(process.env.MOSQUITTO_RUST_AUTH_FIXTURE_TLS_PORT, 5443);
const expectedUser = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_USERNAME ?? "test_user";
const expectedPassword = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_PASSWORD ?? "test_password";
const expectedClientId = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_CLIENT_ID ?? "test-client";
const allowedTopic = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_ALLOWED_TOPIC ?? "test/topic";
const deniedTopic = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_DENIED_TOPIC ?? "denied/topic";
const expectedJwt = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_JWT ?? "test-jwt";
const publishAccess = String(parsePort(process.env.MOSQUITTO_RUST_AUTH_FIXTURE_PUBLISH_ACCESS, 2));
const subscribeAccess = String(parsePort(process.env.MOSQUITTO_RUST_AUTH_FIXTURE_SUBSCRIBE_ACCESS, 4));
const faultRoute = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_FAULT_ROUTE ?? "";
const faultMode = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_FAULT_MODE ?? "";
let nextConnectionId = 1;

const activeSockets = new Map();
let stats = freshStats();

function parsePort(raw, fallback) {
  const parsed = Number.parseInt(raw ?? "", 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function json(response, statusCode, payload) {
  response.writeHead(statusCode, { "Content-Type": "application/json" });
  response.end(JSON.stringify(payload));
}

function decision(ok, error = "") {
  return { ok, error };
}

function clientIdAllowed(clientId) {
  return clientId === expectedClientId || clientId.startsWith(`${expectedClientId}-`);
}

function freshStats() {
  return {
    total_requests: 0,
    total_connections: 0,
    distinct_connection_ids: [],
    routes: {
      "/http/user": 0,
      "/http/acl": 0,
      "/jwt/user": 0,
      "/jwt/acl": 0,
    },
  };
}

function routePath(request) {
  return (request.url ?? "/").split("?", 1)[0];
}

function socketInfo(socket) {
  let info = activeSockets.get(socket);
  if (info) {
    return info;
  }

  info = {
    id: nextConnectionId++,
    remoteAddress: socket.remoteAddress ?? "",
    remotePort: socket.remotePort ?? 0,
  };
  activeSockets.set(socket, info);
  socket.on("close", () => {
    activeSockets.delete(socket);
  });
  return info;
}

function recordRequest(request) {
  const path = routePath(request);
  if (!(path in stats.routes)) {
    return path;
  }

  const connection = socketInfo(request.socket);
  stats.total_requests += 1;
  stats.routes[path] += 1;

  if (!stats.distinct_connection_ids.includes(connection.id)) {
    stats.distinct_connection_ids.push(connection.id);
    stats.total_connections += 1;
  }

  return path;
}

function statsPayload() {
  return {
    total_requests: stats.total_requests,
    total_connections: stats.total_connections,
    distinct_connection_ids: [...stats.distinct_connection_ids],
    active_connections: activeSockets.size,
    routes: { ...stats.routes },
  };
}

function writeMalformedJson(response, statusCode) {
  response.writeHead(statusCode, { "Content-Type": "application/json" });
  response.end('{"ok":');
}

function maybeInjectFault(path, response) {
  if (!faultRoute || path !== faultRoute) {
    return false;
  }

  switch (faultMode) {
    case "500":
      json(response, 500, decision(false, "forced failure"));
      return true;
    case "malformed-json":
      writeMalformedJson(response, 200);
      return true;
    default:
      return false;
  }
}

function bearerToken(request) {
  const header = request.headers.authorization ?? "";
  const prefix = "Bearer ";
  return header.startsWith(prefix) ? header.slice(prefix.length) : "";
}

async function readJson(request) {
  let body = "";

  for await (const chunk of request) {
    body += chunk;
  }

  if (body === "") {
    return {};
  }

  try {
    const parsed = JSON.parse(body);
    return parsed ?? {};
  } catch {
    return null;
  }
}

function aclAllowed(payload, expectedIdentity) {
  if (!payload || !clientIdAllowed(payload.clientid ?? "")) {
    return false;
  }

  if (expectedIdentity && payload.username !== expectedIdentity) {
    return false;
  }

  const access = String(payload.acc ?? "");
  if (payload.topic === deniedTopic) {
    return false;
  }

  return payload.topic === allowedTopic && (access === publishAccess || access === subscribeAccess);
}

async function handleRequest(request, response) {
  const path = routePath(request);

  if (path === "/health") {
    json(response, 200, decision(true));
    return;
  }

  if (path === "/test/reset") {
    stats = freshStats();
    json(response, 200, decision(true));
    return;
  }

  if (path === "/test/stats") {
    json(response, 200, statsPayload());
    return;
  }

  recordRequest(request);

  if (maybeInjectFault(path, response)) {
    return;
  }

  if (path === "/http/user") {
    const payload = await readJson(request);
    if (payload == null) {
      json(response, 500, decision(false, "bad request"));
      return;
    }

    const allowed =
      payload.username === expectedUser &&
      payload.password === expectedPassword &&
      clientIdAllowed(payload.clientid ?? "");
    json(response, 200, decision(allowed, allowed ? "" : "wrong credentials"));
    return;
  }

  if (path === "/http/acl") {
    const payload = await readJson(request);
    if (payload == null) {
      json(response, 500, decision(false, "bad request"));
      return;
    }

    const allowed = aclAllowed(payload, expectedUser);
    json(response, 200, decision(allowed, allowed ? "" : "acl denied"));
    return;
  }

  if (path === "/jwt/user") {
    const token = bearerToken(request);
    json(response, 200, decision(token === expectedJwt, token === expectedJwt ? "" : "wrong token"));
    return;
  }

  if (path === "/jwt/acl") {
    const payload = await readJson(request);
    if (payload == null) {
      json(response, 500, decision(false, "bad request"));
      return;
    }

    const allowed = bearerToken(request) === expectedJwt && aclAllowed(payload, "");
    json(response, 200, decision(allowed, allowed ? "" : "acl denied"));
    return;
  }

  json(response, 404, decision(false, "not found"));
}

const server = http.createServer(handleRequest);

server.on("connection", (socket) => {
  socketInfo(socket);
});

server.listen(port, "0.0.0.0", () => {
  console.log(`mosquitto-rust-auth backend fixture listening on ${port}`);
});

if (tlsCertPath && tlsKeyPath) {
  const tlsOptions = {
    cert: readFileSync(tlsCertPath),
    key: readFileSync(tlsKeyPath),
  };
  const httpsServer = https.createServer(tlsOptions, handleRequest);
  httpsServer.on("connection", (socket) => {
    socketInfo(socket);
  });
  httpsServer.listen(tlsPort, "0.0.0.0", () => {
    console.log(`mosquitto-rust-auth backend fixture TLS listening on ${tlsPort}`);
  });
}