# Playground

This folder gives you a small manual sandbox with two services:

- a Mosquitto broker built from this repo's existing `broker` Docker target
- a Node-RED instance that implements the plugin's HTTP auth and ACL endpoints

The broker listens on `localhost:1883`.
Node-RED listens on `http://localhost:1880`.

## Start

From this folder:

```sh
cp .env.example .env
docker compose up --build
```

The `.env` file is optional. If you do not create one, the defaults from `compose.yaml` are used.

## Default behavior

The seeded Node-RED flow answers these endpoints:

- `POST /http/user`
- `POST /http/acl`

Default credentials and topic rules:

- username: `play_user`
- password: `play_password`
- client id: `play-client`
- allowed topic: `play/topic`
- denied topic: `denied/topic`

Allowed ACL access values default to:

- publish: `2`
- subscribe: `4`

Those defaults can be changed in `.env`.

## Manual checks

User auth should return `{"ok":true}`:

```sh
curl -s http://localhost:1880/http/user \
  -H 'content-type: application/json' \
  -d '{"username":"play_user","password":"play_password","clientid":"play-client"}'
```

ACL should return `{"ok":true}` for the allowed topic:

```sh
curl -s http://localhost:1880/http/acl \
  -H 'content-type: application/json' \
  -d '{"username":"play_user","clientid":"play-client","topic":"play/topic","acc":2}'
```

ACL should return `{"ok":false}` for the denied topic:

```sh
curl -s http://localhost:1880/http/acl \
  -H 'content-type: application/json' \
  -d '{"username":"play_user","clientid":"play-client","topic":"denied/topic","acc":2}'
```

If you have `mosquitto_pub` installed on the host, an allowed publish looks like this:

```sh
mosquitto_pub -h localhost -p 1883 -u play_user -P play_password -i play-client -t play/topic -m hello
```

## Notes

- Node-RED data is bind-mounted from `./node-red/data`, so your flow edits persist.
- The initial flow file is `./node-red/data/flows.json`.
- The playground is isolated from `docker-tests/` and does not change the automated test setup.