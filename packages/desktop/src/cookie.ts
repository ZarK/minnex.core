/** The token of a launch: 32 random bytes in base64url without padding (contracts/surfaces.md, Token). */
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
/** A paired remote gateway device token: base64url secret, at least 32 characters. */
const REMOTE_TOKEN = /^[A-Za-z0-9_-]{32,256}$/;
const APP_ID = /^[a-z][a-z0-9]*$/;
const COOKIE_VALUE_SAFE = /^[^\s;,\x00-\x1f\x7f]+$/;

/** The cookie of the app's local loopback UI: minnex_<app>_token (contracts/surfaces.md). Never used for remote gateways. */
export function cookieName(app: string): string {
  return `minnex_${app}_token`;
}

/** The HTTPS gateway session cookie name for one app: minnex_<app>_gw. */
export function gatewayAppCookieName(app: string): string {
  if (!APP_ID.test(app) || app === "node") {
    throw new Error(`Invalid app id for gateway cookie: ${app}`);
  }
  return `minnex_${app}_gw`;
}

/** The explicit suite-wide HTTPS gateway cookie name (issued ONLY for devices holding a `suite` grant). */
export const GATEWAY_SUITE_COOKIE_NAME = "minnex_gw" as const;

/** Whether a string has the form of a launch token. */
export function isLaunchToken(value: string): boolean {
  return TOKEN.test(value);
}

/** Whether a string has the form of a paired remote gateway token. */
export function isRemoteToken(value: string): boolean {
  return REMOTE_TOKEN.test(value);
}

function duration(ms: number): string {
  return ms < 1000 ? `${ms} ms` : `${Math.round(ms / 1000)} s`;
}

/** The cookie key check gave up waiting: the keychain lookup may still be open (macOS still asks the person). */
export class CookieKeyTimeoutError extends Error {
  override name = "CookieKeyTimeoutError";
}

/**
 * Thrown when persistent credential storage is refused because OS encryption is unavailable or Linux Electron
 * `safeStorage` selected the unprotected `basic_text` fallback.
 */
export class InsecureStorageBackendError extends Error {
  override name = "InsecureStorageBackendError";
  readonly code = "insecure_storage_backend" as const;
  readonly backend: string;

  constructor(backend: string, message?: string) {
    super(
      message ??
        `OS credential encryption is not available (${backend}): an OS keyring is required to persist paired credentials.`,
    );
    this.backend = backend;
  }
}

/**
 * Whether Restart after a failed cookie key check must start a new process. Chromium looks the key up in the login
 * keychain once per process and keeps the answer, so after a refusal (Deny, a locked keychain that cannot ask, a broken
 * key) a restart of the server alone fails the same way. After a timeout the lookup is still open and may still succeed,
 * so a restart of the server is enough.
 */
export function cookieKeyFailureNeedsNewProcess(error: unknown): boolean {
  return !(error instanceof CookieKeyTimeoutError);
}

/** Runs work(), or rejects with timedOut() after timeoutMs. */
async function withTimeout<T>(work: () => Promise<T>, timeoutMs: number, timedOut: () => Error): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(timedOut()), timeoutMs);
  });
  try {
    return await Promise.race([work(), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** Sets the token cookie with set(), or rejects after timeoutMs, so the shell shows its crash screen instead of waiting. */
export async function setTokenCookie(set: () => Promise<void>, timeoutMs: number): Promise<void> {
  await withTimeout(set, timeoutMs, () => new Error(`The sign-in cookie was not stored within ${duration(timeoutMs)}.`));
}

/** The part of Electron's safeStorage that checkSafeStorage uses. */
export interface AsyncSafeStorage {
  isAsyncEncryptionAvailable(): Promise<boolean>;
  encryptStringAsync(plainText: string): Promise<Buffer>;
  decryptStringAsync(encrypted: Buffer): Promise<{ result: string }>;
  /** Electron Linux API returning the active secret backend (e.g. "gnome_libsecret", "kwallet6", "basic_text"). */
  getSelectedStorageBackend?(): string;
}

/** Synchronous Electron safeStorage surface (supported alongside AsyncSafeStorage for cross-app compatibility). */
export interface SyncSafeStorage {
  isEncryptionAvailable(): boolean;
  encryptString(plainText: string): Buffer;
  decryptString(encrypted: Buffer): string;
  getSelectedStorageBackend?(): string;
}

/** Either async or sync Electron safeStorage. */
export type RemoteSafeStorage = AsyncSafeStorage | SyncSafeStorage;

export interface SafeStorageBackendStatus {
  available: boolean;
  persistentAllowed: boolean;
  backend: string | null;
  code?: "insecure_storage_backend";
  reason?: string;
}

/**
 * Inspects Electron `safeStorage` to verify that persistent token encryption is backed by a real OS keyring.
 * On Linux, Electron's `isEncryptionAvailable()` can return `true` even when `getSelectedStorageBackend()` falls back
 * to `"basic_text"`; this check refuses persistent disk storage whenever `basic_text` or unavailable encryption is detected.
 */
export async function inspectSafeStorageBackend(
  storage: RemoteSafeStorage | null | undefined,
  platform: string = process.platform,
): Promise<SafeStorageBackendStatus> {
  if (!storage) {
    return {
      available: false,
      persistentAllowed: false,
      backend: "unavailable",
      code: "insecure_storage_backend",
      reason: "OS credential encryption is not available.",
    };
  }

  let backend: string | null = null;
  if (typeof storage.getSelectedStorageBackend === "function") {
    const raw = storage.getSelectedStorageBackend();
    if (typeof raw === "string" && raw.trim().length > 0) {
      backend = raw.trim();
    }
  }

  if (backend === "basic_text") {
    return {
      available: false,
      persistentAllowed: false,
      backend: "basic_text",
      code: "insecure_storage_backend",
      reason:
        "OS credential encryption is not available: Linux safeStorage selected basic_text. Configure GNOME Keyring or KWallet to save paired connections across restarts.",
    };
  }

  let available = false;
  if ("isAsyncEncryptionAvailable" in storage && typeof storage.isAsyncEncryptionAvailable === "function") {
    available = await storage.isAsyncEncryptionAvailable();
  } else if ("isEncryptionAvailable" in storage && typeof storage.isEncryptionAvailable === "function") {
    available = storage.isEncryptionAvailable();
  }

  if (!available) {
    return {
      available: false,
      persistentAllowed: false,
      backend: backend ?? "unavailable",
      code: "insecure_storage_backend",
      reason: "OS credential encryption is not available.",
    };
  }

  if (platform === "linux" && backend === "unknown") {
    return {
      available: false,
      persistentAllowed: false,
      backend: "unknown",
      code: "insecure_storage_backend",
      reason:
        "OS credential encryption is not available: no protected Linux keyring was detected. Configure GNOME Keyring or KWallet to save paired connections across restarts.",
    };
  }

  return {
    available: true,
    persistentAllowed: true,
    backend,
  };
}

/**
 * Makes sure the app's cookie key is usable: encrypts and decrypts a short text with Electron's safeStorage, which uses
 * the same key as the cookie store. On macOS that key is the "<Product> Safe Storage" item in the login keychain, and
 * the first start creates it. The token cookie is a session cookie and never reaches the disk, so without this check the
 * key would be created only when the app first stores a cookie that lasts, and a locked or refused keychain would go
 * unnoticed. When the keychain is locked, macOS asks for its password; when it refuses, or nobody answers within
 * timeoutMs, this rejects and the shell shows its crash screen.
 */
export async function checkSafeStorage(storage: AsyncSafeStorage, productName: string, timeoutMs: number): Promise<void> {
  const reason = `The app's key in the login keychain ("${productName} Safe Storage")`;
  await withTimeout(
    async () => {
      if (!(await storage.isAsyncEncryptionAvailable())) throw new Error(`${reason} is not available: the keychain refused it.`);
      const probe = "minnex-desktop";
      let sealed: Buffer;
      try {
        sealed = await storage.encryptStringAsync(probe);
      } catch (error) {
        throw new Error(`${reason} could not be used: the login keychain may be locked, or access to the key was denied (${(error instanceof Error ? error.message : String(error)).replace(/\.$/, "")}).`);
      }
      if (sealed.includes(Buffer.from(probe))) throw new Error(`${reason} did not encrypt.`);
      const { result } = await storage.decryptStringAsync(sealed);
      if (result !== probe) throw new Error(`${reason} did not decrypt what it encrypted.`);
    },
    timeoutMs,
    () => new CookieKeyTimeoutError(`${reason} was not available within ${duration(timeoutMs)}. The login keychain may be locked, or access to the key was denied.`),
  );
}

/** The details for session.cookies.set(): HttpOnly, SameSite=Strict, Path=/, for the local loopback app URL only. */
export function tokenCookieDetails(app: string, url: string, token: string): {
  url: string;
  name: string;
  value: string;
  path: string;
  httpOnly: true;
  secure: false;
  sameSite: "strict";
} {
  if (!isLaunchToken(token)) throw new Error("The token file does not hold a launch token.");
  return { url, name: cookieName(app), value: token, path: "/", httpOnly: true, secure: false, sameSite: "strict" };
}

/** Electron `session.cookies.set()` payload for a gateway-issued HTTPS viewer session cookie. */
export interface GatewaySessionCookieDetails {
  url: string;
  name: string;
  value: string;
  path: string;
  httpOnly: true;
  secure: true;
  sameSite: "lax" | "strict";
  expirationDate?: number;
}

function parseHttpsGatewayBase(app: string, gatewayUrl: string): { origin: string; hostname: string; expectedPath: string } {
  if (!APP_ID.test(app) || app === "node") {
    throw new Error(`Invalid app id for remote cookie: ${app}`);
  }
  let parsed: URL;
  try {
    parsed = new URL(gatewayUrl);
  } catch {
    throw new Error(`Invalid remote gateway URL: ${gatewayUrl}`);
  }
  const expectedPath = `/${app}/`;
  if (
    parsed.protocol !== "https:" ||
    parsed.username ||
    parsed.password ||
    parsed.pathname !== expectedPath ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    throw new Error(`Remote gateway URL must be https://<host>/<app>/: ${gatewayUrl}`);
  }
  return {
    origin: parsed.origin,
    hostname: parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase(),
    expectedPath: app === "home" ? "/" : expectedPath,
  };
}

/**
 * Builds Electron `session.cookies.set()` details for a gateway-scoped HTTPS app cookie (`minnex_<app>_gw`,
 * `Path=/<app>/; Secure; HttpOnly; SameSite=Lax`). Never uses the local loopback launch cookie name
 * (`minnex_<app>_token`).
 */
export function remoteTokenCookieDetails(app: string, gatewayUrl: string, token: string): GatewaySessionCookieDetails {
  if (!isRemoteToken(token)) throw new Error("The paired credential does not hold a valid remote token.");
  const { origin, expectedPath } = parseHttpsGatewayBase(app, gatewayUrl);
  return {
    url: `${origin}${expectedPath}`,
    name: gatewayAppCookieName(app),
    value: token,
    path: expectedPath,
    httpOnly: true,
    secure: true,
    sameSite: "lax",
  };
}

/**
 * Strictly parses and validates `Set-Cookie` response header(s) returned by `POST /pair/session` on a Minnex.Node
 * HTTPS gateway.
 *
 * Security invariants enforced:
 * - Only accepts `minnex_<expectedApp>_gw` (`Path=/<expectedApp>/`) and, when issued for a suite grant,
 *   `minnex_gw` (`Path=/`).
 * - Strictly rejects local launch cookie names (`minnex_<app>_token`), other apps' gateway cookies, missing `Secure`
 *   or `HttpOnly` attributes, `SameSite=None`, mismatched `Path`, and cross-host `Domain` attributes.
 * - Requires that `minnex_<expectedApp>_gw` is present.
 */
export function parseGatewaySetCookieHeaders(
  setCookieHeaders: string | ReadonlyArray<string> | undefined,
  gatewayUrl: string,
  expectedApp: string,
  nowMs: number = Date.now(),
): GatewaySessionCookieDetails[] {
  const { origin, hostname, expectedPath } = parseHttpsGatewayBase(expectedApp, gatewayUrl);
  const expectedAppCookie = gatewayAppCookieName(expectedApp);
  const forbiddenLaunchCookie = cookieName(expectedApp);

  const rawList =
    setCookieHeaders === undefined
      ? []
      : Array.isArray(setCookieHeaders)
        ? setCookieHeaders
        : [setCookieHeaders];

  if (rawList.length === 0) {
    throw new Error("Remote gateway POST /pair/session returned no Set-Cookie headers.");
  }

  const byName = new Map<string, GatewaySessionCookieDetails>();

  for (const rawHeader of rawList) {
    if (typeof rawHeader !== "string" || rawHeader.trim().length === 0) continue;
    const parts = rawHeader.split(";").map((part) => part.trim()).filter(Boolean);
    if (parts.length === 0) continue;

    const first = parts[0]!;
    const eqIndex = first.indexOf("=");
    if (eqIndex <= 0) {
      throw new Error("Malformed Set-Cookie header from remote gateway.");
    }
    const name = first.slice(0, eqIndex).trim();
    const value = first.slice(eqIndex + 1).trim();

    if (name === forbiddenLaunchCookie || /^minnex_[a-z0-9]+_token$/i.test(name)) {
      throw new Error(`Refusing local launch cookie "${name}" on remote gateway origin.`);
    }
    if (name !== expectedAppCookie && name !== GATEWAY_SUITE_COOKIE_NAME) {
      if (name.toLowerCase().startsWith("minnex_")) {
        throw new Error(`Refusing unexpected Minnex gateway cookie "${name}" for app "${expectedApp}".`);
      }
      continue;
    }
    if (!value || !COOKIE_VALUE_SAFE.test(value)) {
      throw new Error(`Gateway cookie "${name}" has an empty or invalid value.`);
    }

    let secure = false;
    let httpOnly = false;
    let cookiePath: string | null = null;
    let sameSite: "lax" | "strict" | null = null;
    let expirationDate: number | undefined;

    for (let i = 1; i < parts.length; i++) {
      const attr = parts[i]!;
      const attrEq = attr.indexOf("=");
      const attrName = (attrEq >= 0 ? attr.slice(0, attrEq) : attr).trim().toLowerCase();
      const attrVal = attrEq >= 0 ? attr.slice(attrEq + 1).trim() : "";

      if (attrName === "secure") {
        secure = true;
      } else if (attrName === "httponly") {
        httpOnly = true;
      } else if (attrName === "path") {
        cookiePath = attrVal;
      } else if (attrName === "samesite") {
        const lower = attrVal.toLowerCase();
        if (lower === "lax") sameSite = "lax";
        else if (lower === "strict") sameSite = "strict";
        else {
          throw new Error(`Gateway cookie "${name}" uses unsupported SameSite=${attrVal}.`);
        }
      } else if (attrName === "domain") {
        const normalizedDomain = attrVal.replace(/^\./, "").toLowerCase();
        if (normalizedDomain !== hostname) {
          throw new Error(`Gateway cookie "${name}" has mismatched Domain attribute "${attrVal}".`);
        }
      } else if (attrName === "max-age") {
        const seconds = Number(attrVal);
        if (Number.isFinite(seconds) && seconds > 0) {
          expirationDate = Math.floor(nowMs / 1000) + Math.floor(seconds);
        }
      } else if (attrName === "expires") {
        if (expirationDate === undefined) {
          const parsedDate = Date.parse(attrVal);
          if (!Number.isNaN(parsedDate) && parsedDate > nowMs) {
            expirationDate = Math.floor(parsedDate / 1000);
          }
        }
      }
    }

    if (!secure) {
      throw new Error(`Gateway cookie "${name}" is missing the Secure attribute.`);
    }
    if (!httpOnly) {
      throw new Error(`Gateway cookie "${name}" is missing the HttpOnly attribute.`);
    }
    if (sameSite === null) {
      throw new Error(`Gateway cookie "${name}" is missing a safe SameSite attribute (Lax or Strict).`);
    }

    const requiredPath = name === GATEWAY_SUITE_COOKIE_NAME ? "/" : expectedPath;
    if (cookiePath !== requiredPath) {
      throw new Error(`Gateway cookie "${name}" must have Path=${requiredPath}, got ${cookiePath ?? "(none)"}.`);
    }

    byName.set(name, {
      url: `${origin}${requiredPath}`,
      name,
      value,
      path: requiredPath,
      httpOnly: true,
      secure: true,
      sameSite,
      ...(expirationDate !== undefined ? { expirationDate } : {}),
    });
  }

  if (!byName.has(expectedAppCookie)) {
    throw new Error(`Remote gateway POST /pair/session did not issue required cookie "${expectedAppCookie}".`);
  }

  const ordered: GatewaySessionCookieDetails[] = [byName.get(expectedAppCookie)!];
  const suiteCookie = byName.get(GATEWAY_SUITE_COOKIE_NAME);
  if (suiteCookie) {
    ordered.push(suiteCookie);
  }
  return ordered;
}
