const maxBody = 16384;

/** Carries only whether the sign-in is invalid or the issuer gave no usable answer. */
export class AuthError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "AuthError";
    this.code = code;
  }
}

/** Reject with the caller's reason as soon as the signal fires, without stopping the work. */
export function abortable(work, signal) {
  if (!signal) return work;
  return new Promise((resolve, reject) => {
    const stop = () => reject(signal.reason);
    if (signal.aborted) stop();
    else signal.addEventListener("abort", stop, { once: true });
    work.then(resolve, reject).finally(() => signal.removeEventListener("abort", stop));
  });
}

/**
 * Return the parsed body of a 200 answer, or undefined when it is too large or
 * not JSON. Any other status or a transport failure throws.
 */
export function getJson(url, timeoutMs, access) {
  return request(url, timeoutMs, { headers: access ? { authorization: "Bearer " + access } : {} }, [401, 403]);
}

/** Send a form once. HTTP 400 and 401 mean that the issuer refused it. */
export function postForm(url, timeoutMs, form, authorization) {
  const headers = authorization ? { authorization } : {};
  return request(url, timeoutMs, { method: "POST", headers, body: new URLSearchParams(form) }, [400, 401]);
}

async function request(url, timeoutMs, options, refusals) {
  const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(timeoutMs), ...options });
  const chunks = [];
  let size = 0;
  try {
    if (refusals.includes(response.status)) throw new AuthError("denied", "denied");
    if (response.status !== 200) throw new AuthError("unavailable", "unavailable");
    for await (const chunk of response.body) {
      size += chunk.length;
      if (size > maxBody) return undefined;
      chunks.push(chunk);
    }
  } finally {
    if (!response.bodyUsed) await response.body?.cancel();
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)));
  } catch {
    return undefined;
  }
}
