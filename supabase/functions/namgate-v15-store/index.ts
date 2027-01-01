Deno.serve(async (req) => {
  const bytes = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(req.headers.get("x-gateway") || ""),
  );
  const digest = Array.from(new Uint8Array(bytes), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
  if (digest !== "__STORE_DIGEST__") return new Response(null, { status: 403 });
  const url = new URL(req.url);
  const table = url.pathname.split("/").pop();
  if (
    ![
      "namgate_v15_watchlist",
      "found_domains",
      "namgate_checks",
      ...(req.method === "GET" ? ["namgate_queue"] : []),
    ].includes(table || "") ||
    !["POST", "PATCH", "GET"].includes(req.method)
  )
    return new Response(null, { status: 400 });
  if (
    req.method === "PATCH" &&
    !/^eq\.[a-z]{5,8}\.(com|ir)$/.test(url.searchParams.get("domain") || "")
  )
    return new Response(null, { status: 400 });
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  return fetch(
    Deno.env.get("SUPABASE_URL") + "/rest/v1/" + table + url.search,
    {
      method: req.method,
      headers: {
        apikey: key,
        Authorization: "Bearer " + key,
        "Content-Type": "application/json",
        Prefer: req.headers.get("Prefer") || "",
      },
      body: req.method === "GET" ? undefined : await req.text(),
    },
  );
});
