// Cloudflare Pages project has global_fetch_strictly_public enabled to avoid Supabase O2O DNS 1016.\nconst enc = new TextEncoder();
async function signature(value, secret) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const bytes = await crypto.subtle.sign("HMAC", key, enc.encode(value));
  return Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
}
async function authorized(request, env) {
  const secret = env.ADMIN_PASSWORD;
  if (!secret || !/^\d{8}$/.test(secret)) return false;
  const cookie = request.headers.get("Cookie") || "";
  const token = cookie.split(";").map(x => x.trim()).find(x => x.startsWith("wae_admin="))?.slice(10);
  if (!token) return false;
  const [expires, sig] = token.split(".");
  if (!expires || !sig || Number(expires) < Date.now()) return false;
  return sig === await signature(expires, secret);
}
async function sb(env, path, options = {}) {
  const url = env.SUPABASE_URL || env.VITE_SUPABASE_URL;
  const key = env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error("Supabase URL / service role key missing in Cloudflare secrets.");
  const response = await fetch(url.replace(/\/$/, "") + "/rest/v1/" + path, {
    ...options,
    headers: { apikey: key, Authorization: "Bearer " + key, "Content-Type": "application/json", ...(options.headers || {}) }
  });
  const body = await response.text();
  let data; try { data = body ? JSON.parse(body) : null; } catch { data = body; }
  if (!response.ok) throw new Error(data?.message || data?.error || body || "Supabase request failed");
  return data;
}
async function rpc(env, name, args) { return sb(env, "rpc/" + name, { method: "POST", body: JSON.stringify(args) }); }
async function dashboardData(env) {
  const [wallets, withdrawals, redemptions, referrals, rewards, stock, users] = await Promise.all([
    sb(env, "wallets?select=user_id,balance,lifetime_earned&limit=50"),
    sb(env, "withdrawal_requests?select=id,user_id,points,payout_method,payout_details,status,created_at&order=created_at.desc&limit=50"),
    sb(env, "redemptions?select=id,user_id,points_spent,status,created_at&order=created_at.desc&limit=50"),
    sb(env, "referrals?select=id,referrer_id,referred_id,status,created_at&order=created_at.desc&limit=50"),
    sb(env, "reward_catalog?select=id,title,points_cost,reward_type,active,created_at&order=created_at.asc&limit=50"),
    rpc(env, "admin_reward_stock_summary", {}),
    sb(env, "profiles?select=id,display_name,role,created_at,referral_code&limit=100").then(profiles => (profiles||[]).map(p => ({user_id:p.id,display_name:p.display_name,role:p.role,joined_at:p.created_at,referral_code:p.referral_code,balance:(wallets||[]).find(w=>w.user_id===p.id)?.balance||0,email:""})))
  ]);
  return { wallets, withdrawals, redemptions, referrals, rewards, stock, users };
}
export async function onRequestPost({ request, env }) {
  if (!(await authorized(request, env))) return Response.json({ error: "Admin session expired. Enter PIN again." }, { status: 401 });
  try {
    const body = await request.json();
    let result;
    switch (body.action) {
      case "data": result = { data: await dashboardData(env) }; break;
      case "save_reward":
        if (!body.reward?.title || !Number.isInteger(body.reward.points_cost) || body.reward.points_cost < 1 || !["upi","redeem_code"].includes(body.reward.reward_type)) throw new Error("Reward title, type and points are required.");
        if (body.reward.id) await rpc(env,"admin_update_reward",{p_reward_id:body.reward.id,p_title:body.reward.title,p_description:"",p_points_cost:body.reward.points_cost,p_reward_type:body.reward.reward_type,p_active:!!body.reward.active});
        else await rpc(env,"admin_create_reward",{p_title:body.reward.title,p_description:"",p_points_cost:body.reward.points_cost,p_reward_type:body.reward.reward_type,p_active:!!body.reward.active});
        { const d=await dashboardData(env); result={rewards:d.rewards,stock:d.stock}; } break;
      case "toggle_reward":
        await rpc(env,"admin_set_reward_active",{p_reward_id:body.reward_id,p_active:!!body.active});
        { const d=await dashboardData(env); result={rewards:d.rewards}; } break;
      case "add_code":
        if (!body.reward_id || typeof body.code!=="string" || body.code.trim().length<4) throw new Error("Select a reward and enter a valid code.");
        await rpc(env,"admin_add_reward_code",{p_reward_id:body.reward_id,p_code:body.code.trim()});
        { const d=await dashboardData(env); result={stock:d.stock}; } break;
      case "review_withdrawal":
        if (!body.request_id || !["approved","rejected","paid"].includes(body.status)) throw new Error("Invalid withdrawal action.");
        await rpc(env,"admin_review_withdrawal",{p_request_id:body.request_id,p_action:body.status});
        { const d=await dashboardData(env); result={withdrawals:d.withdrawals}; } break;
      default: return Response.json({error:"Unknown admin action."},{status:400});
    }
    return Response.json(result,{headers:{"Cache-Control":"no-store"}});
  } catch (error) {
    return Response.json({error:error.message||"Admin request failed."},{status:500,headers:{"Cache-Control":"no-store"}});
  }
}