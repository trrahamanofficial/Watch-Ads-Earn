export async function onRequestPost({ request, env }) {
  try {
    const { pin } = await request.json();
    const expected = env.ADMIN_PASSWORD;
    if (!expected || !/^\d{8}$/.test(expected)) {
      return Response.json({ valid: false, error: "Admin PIN is not configured." }, { status: 503 });
    }
    if (typeof pin !== "string" || !/^\d{8}$/.test(pin) || pin !== expected) {
      return Response.json({ valid: false }, { status: 401 });
    }
    return Response.json({ valid: true }, {
      headers: { "Cache-Control": "no-store" }
    });
  } catch {
    return Response.json({ valid: false }, { status: 400 });
  }
}
