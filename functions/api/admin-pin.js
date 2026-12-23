const enc = new TextEncoder();
async function sign(value, secret) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const bytes = await crypto.subtle.sign("HMAC", key, enc.encode(value));
  return Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
}
export async function onRequestPost({ request, env }) {
  try {
    const { pin } = await request.json();
    const expected = String(env.ADMIN_PASSWORD || '').trim();
    if (!expected || !/^\d{8}$/.test(expected)) {
      return Response.json({ valid: false, error: "Admin PIN is not configured." }, { status: 503 });
    }
    if (typeof pin !== "string" || !/^\d{8}$/.test(pin) || pin !== expected) {
      return Response.json({ valid: false }, { status: 401 });
    }
    const expires = String(Date.now() + 60 * 60 * 1000);
    const token = expires + "." + await sign(expires, expected);
    return Response.json({ valid: true }, {
      headers: {
        "Cache-Control": "no-store",
        "Set-Cookie": "wae_admin=" + token + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=3600"
      }
    });
  } catch {
    return Response.json({ valid: false }, { status: 400 });
  }
}
