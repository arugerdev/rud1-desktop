// SSE persistente; reconnect 1→2→4…60s; 401 backs off duro 60s.
import { net } from "electron";

import { isNotificationEnabled } from "./preferences-manager";
import { SseParser, type SseEvent } from "./sse-parser";
import { onToastAction, pushToast, type ToastKind } from "./toast-overlay";
import { t } from "./i18n";

const STREAM_PATH = "/api/v1/notifications/stream";
const INITIAL_RECONNECT_MS = 1_000;
const MAX_RECONNECT_MS = 60_000;
const UNAUTH_RECONNECT_MS = 60_000;

interface CloudNotification {
  id: string;
  category: "alert" | "security" | "organization" | "system";
  title: string;
  body: string | null;
  link: string | null;
  metadata: unknown;
  createdAt: string;
}

function isCloudNotification(value: unknown): value is CloudNotification {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.id === "string" &&
    typeof v.title === "string" &&
    typeof v.category === "string"
  );
}

export interface NotificationStreamManagerDeps {
  /** Origen donde está abierto ahora el panel, sin barra final. */
  baseUrl: () => string;
  /** Disparado al click; recibe URL absoluta para navegar. */
  onNotificationClick: (url: string) => void;
}

export class NotificationStreamManager {
  private readonly deps: NotificationStreamManagerDeps;
  private abortController: AbortController | null = null;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private nextDelayMs = INITIAL_RECONNECT_MS;
  private running = false;
  private dedupeIds = new Set<string>();

  constructor(deps: NotificationStreamManagerDeps) {
    this.deps = deps;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.nextDelayMs = INITIAL_RECONNECT_MS;
    void this.connect();
  }

  stop(): void {
    this.running = false;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.abortController) {
      this.abortController.abort();
      this.abortController = null;
    }
  }

  /** El panel ha cambiado de dominio: la conexión abierta va con la sesión del otro. */
  restart(): void {
    if (!this.running) return;
    this.stop();
    this.start();
  }

  private scheduleReconnect(ms: number): void {
    if (!this.running) return;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      void this.connect();
    }, ms);
    if (typeof this.reconnectTimer.unref === "function") {
      this.reconnectTimer.unref();
    }
  }

  private bumpReconnectDelay(): number {
    const current = this.nextDelayMs;
    this.nextDelayMs = Math.min(current * 2, MAX_RECONNECT_MS);
    return current;
  }

  private async connect(): Promise<void> {
    if (!this.running) return;
    const controller = new AbortController();
    this.abortController = controller;
    // Tras un restart() manda la conexión nueva; esta ya no reprograma nada.
    const isCurrent = () => this.running && this.abortController === controller;
    const url = `${this.deps.baseUrl()}${STREAM_PATH}`;

    let response: Response;
    try {
      response = await net.fetch(url, {
        signal: controller.signal,
        // `useSessionCookies` is implicit for net.fetch — same posture
        // as the BrowserWindow's HTTP layer. We don't need to forward
        // anything manually. The `cache` field isn't on net.fetch's
        // typed RequestInit, but the response has cache-control: no-store
        // server-side so intermediaries won't cache anyway.
        headers: { accept: "text/event-stream" },
      });
    } catch (err) {
      if (isCurrent()) {
        this.scheduleReconnect(this.bumpReconnectDelay());
      }
      void err;
      return;
    }

    if (!isCurrent()) return;

    if (response.status === 401) {
      // User hasn't signed in yet (or session expired). Back off.
      this.scheduleReconnect(UNAUTH_RECONNECT_MS);
      return;
    }
    if (!response.ok || !response.body) {
      this.scheduleReconnect(this.bumpReconnectDelay());
      return;
    }

    // Successful connection — reset the backoff so the next fault
    // starts at 1 s again.
    this.nextDelayMs = INITIAL_RECONNECT_MS;

    const reader = response.body.getReader();
    const parser = new SseParser((event) => this.handleEvent(event));
    try {
      while (isCurrent()) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) parser.push(value);
      }
      parser.flush();
    } catch {
      // Network blip — fall through to reconnect.
    } finally {
      try {
        reader.cancel().catch(() => undefined);
      } catch {
        /* ignore */
      }
    }
    if (isCurrent()) {
      // Server closed cleanly (probably the 25 min cap) — retry soon
      // without bumping the backoff.
      this.scheduleReconnect(INITIAL_RECONNECT_MS);
    }
  }

  private handleEvent(event: SseEvent): void {
    switch (event.event) {
      case "notification":
        this.handleNotification(event.data);
        break;
      case "hello":
      case "bye":
      case "error":
        // Lifecycle events from the server. We don't surface them —
        // the reconnect loop already handles disconnects and the
        // user doesn't care about the handshake.
        break;
      default:
        // Future event types arrive here; ignore until handled.
        break;
    }
  }

  private handleNotification(rawData: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawData);
    } catch {
      return;
    }
    if (!isCloudNotification(parsed)) return;

    // Per-id dedup — the server's watermark guarantees no
    // re-delivery in normal operation, but a clock skew could
    // theoretically replay a row on the boundary tick.
    if (this.dedupeIds.has(parsed.id)) return;
    this.dedupeIds.add(parsed.id);
    if (this.dedupeIds.size > 256) {
      // Bound the cache. Since the watermark advances we'll never
      // need to keep more than one poll's worth of ids.
      this.dedupeIds = new Set();
    }

    // `cloud` category isn't tracked by the local preferences-manager
    // (which only knows about firstBoot/vpn/usb local lifecycle
    // events). Honour the explicit local-side opt-outs by mapping
    // cloud-side `system` notifications onto the `firstBoot` toggle
    // — operators who disabled first-boot toasts almost certainly
    // also don't want generic system noise.
    if (parsed.category === "system" && !isNotificationEnabled("firstBoot")) {
      return;
    }

    const linkAbsolute = parsed.link
      ? (parsed.link.startsWith("http") ? parsed.link : `${this.deps.baseUrl()}${parsed.link}`)
      : null;

    const action = linkAbsolute
      ? { label: t("notifications.cloudOpen"), channel: `cloud-notif:open:${parsed.id}` }
      : undefined;

    const autoDismissMs =
      parsed.category === "alert" || parsed.category === "security" ? 9_000 : 6_000;
    pushToast({
      kind: kindForCategory(parsed.category),
      title: parsed.title,
      body: parsed.body ?? "",
      autoDismissMs,
      action,
    });

    if (action && linkAbsolute) {
      const off = onToastAction(
        action.channel,
        () => {
          this.deps.onNotificationClick(linkAbsolute);
          off();
        },
        { ttlMs: autoDismissMs + 1_000 },
      );
    }
  }
}

function kindForCategory(category: CloudNotification["category"]): ToastKind {
  switch (category) {
    case "alert":
    case "security":
      return "error";
    case "organization":
      return "info";
    case "system":
    default:
      return "info";
  }
}
