import { setTimeout as delay } from "node:timers/promises";
import { endpoint, errors, maxPage, retryable, revision, slug } from "./contract.mjs";

const attempts = 3;
const maxBody = 65536;

/** Carries a stable code and never the request, response or credential. */
export class AdminError extends Error {
  constructor(code) {
    super("Admin request failed: " + code);
    this.name = "AdminError";
    this.code = code;
  }
}

function check(condition, code = "invalid") {
  if (!condition) throw new AdminError(code);
}

const matches = (pattern, value) => typeof value === "string" && !value.endsWith("\n") && pattern.test(value);

function readRecord(value) {
  check(matches(slug, value?.label) && typeof value.enabled === "boolean" &&
    matches(revision, value.version), "invalid_response");
  return { label: value.label, enabled: value.enabled, version: value.version };
}

async function send(form, timeoutMs) {
  let text = "";
  try {
    const response = await fetch(endpoint, {
      method: "POST", body: form, redirect: "error", signal: AbortSignal.timeout(timeoutMs),
    });
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new AdminError(errors[response.status] ?? "invalid_response");
    }
    const decoder = new TextDecoder();
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.length;
      check(size <= maxBody, "invalid_response");
      text += decoder.decode(chunk, { stream: true });
    }
  } catch (error) {
    // Fetch errors can describe the request. Replace them.
    throw error instanceof AdminError ? error : new AdminError("unavailable");
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new AdminError("invalid_response");
  }
}

// One client per realm and service credential. No call can select another realm.
export function demoAdmin({ realm, credential, timeoutMs = 2000, retryDelayMs = 100 }) {
  check(matches(slug, realm));
  // Realm credentials only. Least privilege excludes the platform operator.
  check(typeof credential === "string" && credential.startsWith(realm + "-") &&
    /^[a-z0-9-]+:[A-Za-z0-9_-]{43}$/.test(credential) && !credential.endsWith("\n"));
  check(Number.isInteger(timeoutMs) && timeoutMs > 0 && timeoutMs <= 10000);
  check(Number.isInteger(retryDelayMs) && retryDelayMs >= 0 && retryDelayMs <= 1000);

  async function call(kind, operation, fields) {
    const limit = retryable.includes(operation) ? attempts : 1;
    for (let attempt = 1; ; attempt++) {
      try {
        return await send(new URLSearchParams({ credential, realm, kind, operation, ...fields }), timeoutMs);
      } catch (error) {
        if (error.code !== "unavailable" || attempt >= limit) throw error;
        await delay(retryDelayMs * 2 ** (attempt - 1));
      }
    }
  }

  function records(kind) {
    async function change(operation, id, fields = {}) {
      check(matches(slug, id));
      check(!("label" in fields) || matches(slug, fields.label));
      check(!("version" in fields) || matches(revision, fields.version));
      return call(kind, operation, { id, ...fields });
    }

    async function list({ limit = maxPage, cursor } = {}) {
      check(Number.isInteger(limit) && limit >= 1 && limit <= maxPage);
      check(cursor === undefined || matches(slug, cursor));
      const page = await call(kind, "list", { limit, ...(cursor === undefined ? {} : { cursor }) });
      check(Array.isArray(page?.items) && page.items.length <= limit, "invalid_response");
      let last = cursor ?? "";
      const items = page.items.map(item => {
        // Strictly increasing IDs guarantee that paging terminates.
        check(matches(slug, item?.id) && item.id > last, "invalid_response");
        last = item.id;
        return { id: item.id, ...readRecord(item) };
      });
      check(page.next === null || (items.length > 0 && page.next === last), "invalid_response");
      return { items, next: page.next };
    }

    return Object.freeze({
      list,
      async *all({ limit } = {}) {
        let cursor;
        do {
          const page = await list({ limit, cursor });
          yield* page.items;
          cursor = page.next;
        } while (cursor !== null);
      },
      read: async id => readRecord(await change("read", id)),
      create: async (id, label) => readRecord(await change("create", id, { label })),
      update: async (id, label, version) => readRecord(await change("update", id, { label, version })),
      disable: async (id, version) => readRecord(await change("disable", id, { version })),
      enable: async (id, version) => readRecord(await change("enable", id, { version })),
      async delete(id, version) {
        check(await change("delete", id, { version }) === null, "invalid_response");
      },
    });
  }

  return Object.freeze({ users: records("user"), clients: records("client") });
}
