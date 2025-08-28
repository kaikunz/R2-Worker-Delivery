const SECRET_KEY = "kinmha112!@"; 

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const rawPath = url.pathname;
    const pathname = cleanPathname(rawPath);
    const expires = url.searchParams.get("e");
    const sig = url.searchParams.get("h");

    if (!expires || !sig || Date.now() > parseInt(expires) * 1000) {
      return new Response("contact: support@kaichan.co", { status: 403 });
    }
    const expectedSig = await generateSignature(pathname + expires, SECRET_KEY);
    if (sig !== expectedSig) {
      return new Response("contact: support@kaichan.co", { status: 403 });
    }

    const key = decodeURIComponent(pathname.slice(1));
    const rangeHeader = request.headers.get("Range");
    const cache = caches.default;

    if (rangeHeader) {
      const m = rangeHeader.match(/bytes=(\d+)-(\d*)/);
      const start = m ? Number(m[1]) : 0;
      const end = m && m[2] ? Number(m[2]) : undefined;

      const object = await env.BUCKET.get(key, {
        range: {
          offset: start,
          length: end !== undefined ? end - start + 1 : undefined
        }
      });
      if (!object) {
        return new Response("contact: support@kaichan.co", { status: 404 });
      }

      const totalSize = object.size;
      const chunkSize = object.body.length;
      const headers = new Headers();
      headers.set("Content-Type", object.httpMetadata?.contentType || "application/octet-stream");
      headers.set("Content-Range", `bytes ${start}-${end ?? (totalSize - 1)}/${totalSize}`);
      headers.set("Accept-Ranges", "bytes");
      headers.set("Content-Length", String(chunkSize));
      headers.set("Cache-Control", "private, max-age=0, must-revalidate");
      headers.set("Vary", "Range");

      return new Response(object.body, {
        status: 206,
        headers
      });
    }

    const strippedUrl = new URL(request.url);
    strippedUrl.search = "";
    const cacheKey = new Request(strippedUrl.toString(), request);

    let response = await cache.match(cacheKey);
    if (response) {
      response = new Response(response.body, response);
      response.headers.set("X-Worker-Cache", "HIT");
      return response;
    }

    const object = await env.BUCKET.get(key);
    if (!object || !object.body) {
      return new Response("contact: support@kaichan.co", { status: 404 });
    }

    const headers = new Headers();
    headers.set("Content-Type", object.httpMetadata?.contentType || "application/octet-stream");
    headers.set("Content-Length", String(object.size));
    headers.set("Accept-Ranges", "bytes");
    headers.set("Cache-Control", "public, max-age=86400, immutable");
    headers.set("X-Worker-Cache", "MISS");

    response = new Response(object.body, { headers });
    ctx.waitUntil(cache.put(cacheKey, response.clone()));
    return response;
  }
};

function cleanPathname(pathname) {
  return pathname.replace(/^\/[^\/:]+:[^\/]+/, '');
}

async function generateSignature(input, secret) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(input));
  return Array.from(new Uint8Array(signature)).map(b => b.toString(16).padStart(2, "0")).join("");
}

