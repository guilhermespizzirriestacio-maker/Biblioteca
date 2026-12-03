import { getStore } from "@netlify/blobs";
import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

export const config = { path: "/api/*" };

const json = (o, s = 200) =>
  new Response(JSON.stringify(o), {
    status: s,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });

const sign = (secret) => {
  const exp = String(Date.now() + 12 * 3600 * 1000);
  return exp + "." + createHmac("sha256", secret).update(exp).digest("hex");
};
const verify = (secret, tok) => {
  const [exp, sig] = String(tok).split(".");
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const good = createHmac("sha256", secret).update(exp).digest("hex");
  return sig.length === good.length && timingSafeEqual(Buffer.from(sig), Buffer.from(good));
};
const hashPw = (pw, salt) => scryptSync(String(pw), salt, 64).toString("hex");

export default async (req) => {
  const s = getStore({ name: "biblioteca", consistency: "strong" });
  const url = new URL(req.url);
  const route = url.pathname.replace(/^\/api\/?/, "");
  const auth = await s.get("auth", { type: "json" });

  if (route === "status") return json({ setup: !auth });

  if (req.method === "POST" && (route === "setup" || route === "login")) {
    const { password = "" } = await req.json().catch(() => ({}));
    if (route === "setup") {
      if (auth) return json({ erro: "A senha já foi definida." }, 409);
      if (String(password).length < 6) return json({ erro: "A senha precisa ter pelo menos 6 caracteres." }, 400);
      const salt = randomBytes(16).toString("hex");
      const rec = { salt, hash: hashPw(password, salt), secret: randomBytes(32).toString("hex") };
      await s.setJSON("auth", rec);
      return json({ token: sign(rec.secret) });
    }
    if (!auth) return json({ erro: "Defina a senha primeiro." }, 409);
    await new Promise((r) => setTimeout(r, 800));
    const ok = timingSafeEqual(Buffer.from(hashPw(password, auth.salt), "hex"), Buffer.from(auth.hash, "hex"));
    if (!ok) return json({ erro: "Senha incorreta." }, 401);
    return json({ token: sign(auth.secret) });
  }

  const tok = (req.headers.get("authorization") || "").replace("Bearer ", "");
  if (!auth || !verify(auth.secret, tok)) return json({ erro: "Não autorizado." }, 401);

  if (route === "data" && req.method === "GET") {
    const out = {};
    for (const c of ["items", "users", "loans"]) {
      const { blobs } = await s.list({ prefix: c + "/" });
      out[c] = (await Promise.all(blobs.map((b) => s.get(b.key, { type: "json" })))).filter(Boolean);
    }
    out.cfg = await s.get("cfg/main", { type: "json" });
    return json(out);
  }

  if (route === "rec") {
    const k = url.searchParams.get("k") || "";
    if (!/^(items|users|loans)\/.{1,200}$/.test(k) && k !== "cfg/main") return json({ erro: "Chave inválida." }, 400);
    if (req.method === "PUT") {
      await s.setJSON(k, await req.json());
      return json({ ok: true });
    }
    if (req.method === "DELETE") {
      await s.delete(k);
      return json({ ok: true });
    }
  }

  if (route === "password" && req.method === "POST") {
    const { password = "" } = await req.json().catch(() => ({}));
    if (String(password).length < 6) return json({ erro: "A senha precisa ter pelo menos 6 caracteres." }, 400);
    const salt = randomBytes(16).toString("hex");
    const rec = { salt, hash: hashPw(password, salt), secret: randomBytes(32).toString("hex") };
    await s.setJSON("auth", rec);
    return json({ token: sign(rec.secret) });
  }

  return json({ erro: "Rota inválida." }, 404);
};
