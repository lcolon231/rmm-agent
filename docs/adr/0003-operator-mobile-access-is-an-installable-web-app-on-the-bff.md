# Operator mobile access is an installable web app on the BFF, not a native client

Status: accepted (not implemented yet)

An **operator** reaches NodeLink from an Android phone through the existing dashboard, installed as a progressive web app (a web manifest, icons, and a network-only service worker). There is no native Android client. The dashboard is a backend for frontend: its Next.js server holds the operator's bearer token and the browser never does, so a phone signed in through it adds no new credential holder and no second authentication flow. The phone is treated as just another browser. The **operator session** has the same idle timeout and absolute ceiling, sign-in still requires a second factor, and **step-up** and **approval policy** still gate actions. A lost phone is handled by revoking its session.

The phone is an on-call companion, not a full console. It can view alerts and endpoints, acknowledge and resolve an **alert**, and restart an **endpoint**. Script runs, shell sessions, agent revocation, and account or tenancy changes stay desk-only. Pages come from the existing webhook **alert notifications**, sent to a push service (ntfy). The app delivers no notifications itself.

## Considered Options

- **Native Kotlin/Compose app calling `/api/v1` directly.** This would allow native push and offline views, but the bearer token, MFA, and step-up flows would all live on the phone. That makes the phone a second credential holder with its own threat model, and a second client to keep in step with every API change.
- **Trusted Web Activity (the web app wrapped as an APK).** This only earns its keep with a Play Store listing, which a single operator against their own deployment does not need.
- **Caching fleet data in the service worker for offline viewing.** Stale health data is misleading on call, and a lost phone would hold a copy of the fleet. The service worker is network-only and shows a single offline screen that says nothing was changed.

## Consequences

- Notification content is limited to what the alert webhook payload carries: alert id, endpoint id, `check_key`, states, and result status. There is no hostname or client name. ntfy can template the title, message and priority, but not the click URL, so tapping a notification opens `/alerts` rather than the specific alert.
- Each phone-ready page is a responsive version of a dashboard page, built on the redesign's shared components. No separate mobile routes exist to drift out of sync.
- Revisit this decision if NodeLink is ever shipped to other MSPs with a mobile app as a deliverable. That changes the distribution, configurability and push-delivery requirements this decision relied on.
