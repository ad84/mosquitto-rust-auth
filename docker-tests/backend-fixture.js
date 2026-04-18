import http from "node:http";

const port = parsePort(process.env.MOSQUITTO_RUST_AUTH_FIXTURE_PORT, 5081);
const expectedUser = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_USERNAME ?? "test_user";
const expectedPassword = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_PASSWORD ?? "test_password";
const expectedClientId = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_CLIENT_ID ?? "test-client";
const allowedTopic = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_ALLOWED_TOPIC ?? "test/topic";
const deniedTopic = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_DENIED_TOPIC ?? "denied/topic";
const expectedJwt = process.env.MOSQUITTO_RUST_AUTH_FIXTURE_JWT ?? "test-jwt";
const publishAccess = String(parsePort(process.env.MOSQUITTO_RUST_AUTH_FIXTURE_PUBLISH_ACCESS, 2));
const subscribeAccess = String(parsePort(process.env.MOSQUITTO_RUST_AUTH_FIXTURE_SUBSCRIBE_ACCESS, 4));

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
  if (!payload || payload.clientid !== expectedClientId) {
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

const server = http.createServer(async (request, response) => {
  if (request.url === "/health") {
    json(response, 200, decision(true));
    return;
  }

  if (request.url === "/http/user") {
    const payload = await readJson(request);
    if (payload == null) {
      json(response, 500, decision(false, "bad request"));
      return;
    }

    const allowed =
      payload.username === expectedUser &&
      payload.password === expectedPassword &&
      payload.clientid === expectedClientId;
    json(response, 200, decision(allowed, allowed ? "" : "wrong credentials"));
    return;
  }

  if (request.url === "/http/acl") {
    const payload = await readJson(request);
    if (payload == null) {
      json(response, 500, decision(false, "bad request"));
      return;
    }

    const allowed = aclAllowed(payload, expectedUser);
    json(response, 200, decision(allowed, allowed ? "" : "acl denied"));
    return;
  }

  if (request.url === "/jwt/user") {
    const token = bearerToken(request);
    json(response, 200, decision(token === expectedJwt, token === expectedJwt ? "" : "wrong token"));
    return;
  }

  if (request.url === "/jwt/acl") {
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
});

server.listen(port, "0.0.0.0", () => {
  console.log(`mosquitto-rust-auth backend fixture listening on ${port}`);
});