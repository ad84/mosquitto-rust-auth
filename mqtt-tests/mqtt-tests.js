import mqtt from "mqtt";
import { readFile } from "node:fs/promises";

const brokerUrl = process.env.MOSQUITTO_RUST_AUTH_MQTT_URL ?? "mqtt://broker:1883";
const username = process.env.MOSQUITTO_RUST_AUTH_MQTT_USERNAME ?? "test_user";
const password = process.env.MOSQUITTO_RUST_AUTH_MQTT_PASSWORD ?? "test_password";
const useCredentials = !/^(0|false|no)$/i.test(process.env.MOSQUITTO_RUST_AUTH_MQTT_USE_CREDENTIALS ?? "true");
const clientId = process.env.MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID ?? "test_client";
const topic = process.env.MOSQUITTO_RUST_AUTH_MQTT_TOPIC ?? "test/topic";
const message = process.env.MOSQUITTO_RUST_AUTH_MQTT_MESSAGE ?? "allowed";
const expectFailure = /^(1|true|yes)$/i.test(process.env.MOSQUITTO_RUST_AUTH_EXPECT_FAILURE ?? "false");
const allowPublishFailureTimeout = /^(1|true|yes)$/i.test(process.env.MOSQUITTO_RUST_AUTH_ALLOW_PUBLISH_FAILURE_TIMEOUT ?? "false");
const scenario = process.env.MOSQUITTO_RUST_AUTH_MQTT_SCENARIO ?? (expectFailure ? "connect-failure" : "publish-allow");
const clientCount = parsePositiveInt(process.env.MOSQUITTO_RUST_AUTH_MQTT_CLIENT_COUNT, 1);
const qos = parseNonNegativeInt(process.env.MOSQUITTO_RUST_AUTH_MQTT_QOS, 0);
const caPath = process.env.MOSQUITTO_RUST_AUTH_MQTT_CA_FILE ?? "";
const certPath = process.env.MOSQUITTO_RUST_AUTH_MQTT_CERT_FILE ?? "";
const keyPath = process.env.MOSQUITTO_RUST_AUTH_MQTT_KEY_FILE ?? "";
const wsPath = process.env.MOSQUITTO_RUST_AUTH_MQTT_WS_PATH ?? "/";

function parsePositiveInt(value, defaultValue) {
  if (!value) {
    return defaultValue;
  }

  const parsed = Number.parseInt(value, 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : defaultValue;
}

function parseNonNegativeInt(value, defaultValue) {
  if (!value) {
    return defaultValue;
  }

  const parsed = Number.parseInt(value, 10);
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : defaultValue;
}

function isSecure(url) {
  return url.startsWith("mqtts://") || url.startsWith("wss://");
}

function isWebsocket(url) {
  return url.startsWith("ws://") || url.startsWith("wss://");
}

async function connectOptions() {
  const options = {
    protocolVersion: 5,
    connectTimeout: 7000,
    reconnectPeriod: 0,
    clean: true,
  };

  if (useCredentials) {
    options.username = username;
    options.password = password;
  }

  if (isWebsocket(brokerUrl)) {
    options.path = wsPath;
  }

  if (isSecure(brokerUrl)) {
    if (!caPath) {
      throw new Error("MOSQUITTO_RUST_AUTH_MQTT_CA_FILE is required for mqtts:// and wss:// tests");
    }

    options.ca = await readFile(caPath);
    options.rejectUnauthorized = true;

    if (certPath || keyPath) {
      if (!certPath || !keyPath) {
        throw new Error("MOSQUITTO_RUST_AUTH_MQTT_CERT_FILE and MOSQUITTO_RUST_AUTH_MQTT_KEY_FILE must be set together");
      }

      options.cert = await readFile(certPath);
      options.key = await readFile(keyPath);
    }
  }

  return options;
}

function closeClient(client, force = false) {
  return new Promise((resolve) => {
    let done = false;
    let timer;

    const finish = () => {
      if (done) {
        return;
      }

      done = true;
      clearTimeout(timer);
      client.off("close", finish);
      client.off("end", finish);
      client.off("error", finish);
      resolve();
    };

    timer = setTimeout(finish, 2000);
    client.on("close", finish);
    client.on("end", finish);
    client.on("error", finish);

    try {
      client.end(force, {}, finish);
    } catch {
      finish();
    }
  });
}

function subscriptionCode(subscription) {
  if (!subscription || typeof subscription !== "object") {
    return undefined;
  }

  if (typeof subscription.qos === "number") {
    return subscription.qos;
  }

  if (typeof subscription.reasonCode === "number") {
    return subscription.reasonCode;
  }

  return undefined;
}

function subscriptionResult(granted, subscribeTopic) {
  if (!Array.isArray(granted)) {
    return undefined;
  }

  return granted.find((entry) => entry?.topic === subscribeTopic) ?? granted[0];
}

async function expectConnectFailure(options) {
  await new Promise((resolve, reject) => {
    const client = mqtt.connect(brokerUrl, options);
    let done = false;

    const finish = (ok, detail) => {
      if (done) {
        return;
      }
      done = true;
      cleanup();
      closeClient(client, true).then(() => {
        if (ok) {
          resolve();
          return;
        }

        reject(new Error(detail));
      }, reject);
    };

    const onConnect = () => finish(false, "connection unexpectedly succeeded");
    const onError = () => finish(true, "received expected connection failure");
    const onClose = () => finish(true, "connection closed as expected");
    const timer = setTimeout(() => finish(false, "timed out waiting for connection failure"), 10000);

    const cleanup = () => {
      clearTimeout(timer);
      client.off("connect", onConnect);
      client.off("error", onError);
      client.off("close", onClose);
    };

    client.on("connect", onConnect);
    client.on("error", onError);
    client.on("close", onClose);
  });
}

async function connectClient(options) {
  return new Promise((resolve, reject) => {
    const client = mqtt.connect(brokerUrl, options);
    let done = false;

    const finish = (error) => {
      if (done) {
        return;
      }
      done = true;
      cleanup();
      if (error) {
        closeClient(client, true).finally(() => {
          reject(error instanceof Error ? error : new Error(String(error)));
        });
        return;
      }

      resolve(client);
    };

    const onConnect = () => finish();
    const onError = (error) => finish(new Error(`connection failed: ${error.message}`));
    const timer = setTimeout(() => finish(new Error("timed out waiting for connection")), 10000);

    const cleanup = () => {
      clearTimeout(timer);
      client.off("connect", onConnect);
      client.off("error", onError);
    };

    client.on("connect", onConnect);
    client.on("error", onError);
  });
}

async function publishConnected(client, publishTopic, publishMessage) {
  await new Promise((resolve, reject) => {
    const fail = (error) => {
      cleanup();
      reject(error instanceof Error ? error : new Error(String(error)));
    };

    const onError = (error) => fail(new Error(`client error after connect: ${error.message}`));
    const timer = setTimeout(() => fail(new Error("timed out waiting for publish")), 10000);

    const cleanup = () => {
      clearTimeout(timer);
      client.off("error", onError);
    };

    client.publish(publishTopic, publishMessage, { qos }, (error) => {
      if (error) {
        fail(new Error(`publish failed: ${error.message}`));
        return;
      }

      cleanup();
      resolve();
    });

    client.on("error", onError);
  });
}

async function expectPublishFailure(client, publishTopic, publishMessage) {
  await new Promise((resolve, reject) => {
    const succeed = () => {
      cleanup();
      resolve();
    };

    const fail = (error) => {
      cleanup();
      reject(error instanceof Error ? error : new Error(String(error)));
    };

    const onError = () => succeed();
    const onClose = () => succeed();
    const timer = setTimeout(() => {
      if (allowPublishFailureTimeout) {
        succeed();
        return;
      }

      fail(new Error("timed out waiting for publish failure"));
    }, 10000);

    const cleanup = () => {
      clearTimeout(timer);
      client.off("error", onError);
      client.off("close", onClose);
    };

    client.publish(publishTopic, publishMessage, { qos: Math.max(qos, 1) }, (error, packet) => {
      if (error) {
        succeed();
        return;
      }

      if (typeof packet?.reasonCode === "number" && packet.reasonCode >= 0x80) {
        succeed();
        return;
      }

      reject(new Error("publish unexpectedly succeeded"));
    });

    client.on("error", onError);
    client.on("close", onClose);
  });
}

async function subscribeConnected(client, subscribeTopic) {
  return new Promise((resolve, reject) => {
    const fail = (error) => {
      cleanup();
      reject(error instanceof Error ? error : new Error(String(error)));
    };

    const onError = (error) => fail(new Error(`client error after connect: ${error.message}`));
    const timer = setTimeout(() => fail(new Error("timed out waiting for subscribe ack")), 10000);

    const cleanup = () => {
      clearTimeout(timer);
      client.off("error", onError);
    };

    client.subscribe(subscribeTopic, { qos }, (error, granted) => {
      if (error) {
        fail(new Error(`subscribe failed: ${error.message}`));
        return;
      }

      const result = subscriptionResult(granted, subscribeTopic);
      const code = subscriptionCode(result);
      if (typeof code !== "number") {
        fail(new Error("subscribe failed: broker did not return a subscription result"));
        return;
      }

      if (code >= 0x80) {
        fail(new Error(`subscribe rejected with code ${code}`));
        return;
      }

      cleanup();
      resolve(result);
    });

    client.on("error", onError);
  });
}

async function expectSubscribeFailure(client, subscribeTopic) {
  await new Promise((resolve, reject) => {
    const succeed = () => {
      cleanup();
      resolve();
    };

    const fail = (error) => {
      cleanup();
      reject(error instanceof Error ? error : new Error(String(error)));
    };

    const onError = () => succeed();
    const onClose = () => succeed();
    const timer = setTimeout(() => fail(new Error("timed out waiting for subscribe rejection")), 10000);

    const cleanup = () => {
      clearTimeout(timer);
      client.off("error", onError);
      client.off("close", onClose);
    };

    client.subscribe(subscribeTopic, { qos }, (error, granted) => {
      if (error) {
        succeed();
        return;
      }

      const result = subscriptionResult(granted, subscribeTopic);
      const code = subscriptionCode(result);
      if (typeof code !== "number") {
        fail(new Error("subscribe unexpectedly returned no broker result"));
        return;
      }

      if (code < 0x80) {
        fail(new Error(`subscribe unexpectedly succeeded with code ${code}`));
        return;
      }

      succeed();
    });

    client.on("error", onError);
    client.on("close", onClose);
  });
}

async function runPublishAllow(baseOptions) {
  const client = await connectClient({ ...baseOptions, clientId });

  try {
    await publishConnected(client, topic, message);
  } finally {
    await closeClient(client);
  }

  console.log(`publish succeeded via ${brokerUrl}`);
}

async function runPublishBurst(baseOptions) {
  const results = await Promise.all(
    Array.from({ length: clientCount }, async (_, index) => {
      const burstClientId = `${clientId}-${index + 1}`;
      const client = await connectClient({ ...baseOptions, clientId: burstClientId });

      try {
        await publishConnected(client, topic, `${message}-${index + 1}`);
      } finally {
        await closeClient(client);
      }

      return burstClientId;
    }),
  );

  console.log(`burst publish succeeded for ${results.length} clients via ${brokerUrl}`);
}

async function runPublishDeny(baseOptions) {
  const client = await connectClient({ ...baseOptions, clientId });

  try {
    await expectPublishFailure(client, topic, message);
  } finally {
    await closeClient(client);
  }

  console.log(`expected publish failure confirmed for ${brokerUrl}`);
}

async function runSubscribeAllow(baseOptions) {
  const client = await connectClient({ ...baseOptions, clientId });

  try {
    await subscribeConnected(client, topic);
  } finally {
    await closeClient(client);
  }

  console.log(`subscribe succeeded via ${brokerUrl}`);
}

async function runSubscribeDeny(baseOptions) {
  const client = await connectClient({ ...baseOptions, clientId });

  try {
    await expectSubscribeFailure(client, topic);
  } finally {
    await closeClient(client);
  }

  console.log(`expected subscribe failure confirmed for ${brokerUrl}`);
}

async function runScenario() {
  const options = await connectOptions();

  switch (scenario) {
    case "connect-failure":
      await expectConnectFailure({ ...options, clientId });
      console.log(`expected connection failure confirmed for ${brokerUrl}`);
      return;
    case "publish-allow":
      await runPublishAllow(options);
      return;
    case "publish-burst":
      await runPublishBurst(options);
      return;
    case "publish-deny":
      await runPublishDeny(options);
      return;
    case "subscribe-allow":
      await runSubscribeAllow(options);
      return;
    case "subscribe-deny":
      await runSubscribeDeny(options);
      return;
    default:
      throw new Error(`unknown mqtt test scenario: ${scenario}`);
  }
}

await runScenario();