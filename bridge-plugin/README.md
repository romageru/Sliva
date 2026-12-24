# SlivaWorldBridge

Paper 1.21.4 / Java 21 plugin project for the SlivaWorld store.

## Build
Install Maven and JDK 21, then run from this directory:

```bash
mvn clean package
```

The shaded plugin jar will be in `target/slivaworld-bridge-1.0.0.jar`.

## Install
1. Build the jar.
2. Stop the Paper server.
3. Put the jar in `plugins/`.
4. Start the server once to generate `plugins/SlivaWorldBridge/config.yml`.
5. Set `api.base-url` to the store URL and set `api.token` to the exact secret configured as Render's `BRIDGE_TOKEN`.
6. Restart the server and run `/swbridge` as an operator.

Do not paste the token into chat or commit it to GitHub.

## Current scope
This is the plugin-side bridge foundation. It reports server heartbeat and polls the store API for console-command tasks. The matching authenticated API endpoints, admin console controls, and payment-confirmation / donation-fulfilment flow must be deployed on the store before the connection can work. No real payment is considered successful by this plugin. Donation delivery will only be enabled after a trusted payment provider webhook confirms an order server-side.
