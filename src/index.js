/**
 * ASD URL Checker — Cloudflare Worker
 *
 *   GET /                 정적 페이지 (public/index.html, Workers Static Assets)
 *   GET /api/check?url=…  c=62 URL 평판 조회 결과(JSON)
 *       &domain=…         (선택) Domain 값을 직접 지정
 */
import { queryUrl3, RESULT_NAMES } from "./c62.js";
import { createPsl } from "./psl.js";
import PSL_TEXT from "./public_suffix_list.dat";

// 결과를 엣지 캐시에 두는 시간(초). 응답 TTL이 더 짧으면 그 값을 쓴다.
const CACHE_SECONDS = 600;

// Public Suffix List 전체(ICANN + PRIVATE)로 TLD를 검증하고 Domain(등록 가능 도메인)을 정한다.
// 원본 스크립트(replay_c62.mjs)는 항상 마지막 두 레이블을 쓰므로 co.kr 같은 경우 Domain이 달라진다.
const psl = createPsl(PSL_TEXT);

const HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

function json(data, status = 200, extraHeaders = {}) {
    return new Response(JSON.stringify(data, null, 2), {
        status,
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            ...extraHeaders,
        },
    });
}

/** 사용자가 넣은 URL/호스트 문자열에서 소문자 ASCII(퓨니코드) 호스트 이름을 뽑는다. */
function extractHostname(input) {
    const raw = input.trim();

    if (!raw) {
        throw new Error("URL을 입력해 주세요.");
    }

    let url;

    try {
        url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`);
    } catch {
        throw new Error("URL 형식이 올바르지 않습니다.");
    }

    // new URL()이 IDN을 퓨니코드로 바꾸고 소문자로 만든다. 끝의 '.'은 뺀다.
    const host = url.hostname.replace(/\.$/, "");

    if (IPV4_RE.test(host)) {
        return host;
    }

    if (!HOSTNAME_RE.test(host)) {
        throw new Error(`조회할 수 없는 호스트 이름입니다: ${host || "(비어 있음)"}`);
    }

    const tld = host.slice(host.lastIndexOf(".") + 1);

    if (!psl.isKnownTld(tld)) {
        throw new Error(`존재하지 않는 TLD입니다: .${tld}`);
    }

    return host;
}

function deriveDomain(fullDomain) {
    if (IPV4_RE.test(fullDomain)) {
        return fullDomain;
    }

    const { domain, suffix } = psl.registrableDomain(fullDomain);

    if (!domain) {
        throw new Error(`${fullDomain}은(는) 공용 접미사(${suffix})라 조회할 도메인이 없습니다.`);
    }

    return domain;
}

function describe(record) {
    return { ...record, resultName: RESULT_NAMES[record.result] ?? "알 수 없음" };
}

async function handleCheck(request, ctx) {
    const params = new URL(request.url).searchParams;
    let fullDomain;
    let domain;

    try {
        fullDomain = extractHostname(params.get("url") ?? "");
        domain = params.get("domain") ? extractHostname(params.get("domain")) : deriveDomain(fullDomain);
    } catch (err) {
        return json({ ok: false, error: err.message }, 400);
    }

    if (fullDomain !== domain && !fullDomain.endsWith(`.${domain}`)) {
        return json({ ok: false, error: `Domain(${domain})이 FullDomain(${fullDomain})의 상위 도메인이 아닙니다.` }, 400);
    }

    const cache = caches.default;
    const cacheKey = new Request(`https://cache.internal/c62/${encodeURIComponent(domain)}/${encodeURIComponent(fullDomain)}`);
    const cached = await cache.match(cacheKey);

    if (cached) {
        const data = await cached.json();
        return json({ ...data, cached: true });
    }

    let result;

    try {
        result = await queryUrl3(domain, fullDomain);
    } catch (err) {
        const message = err.name === "TimeoutError" ? "업스트림 응답 시간 초과 (15초)" : err.message;
        return json({ ok: false, error: `조회 실패: ${message}`, domain, fullDomain }, 502);
    }

    const data = {
        ok: true,
        queriedAt: new Date().toISOString(),
        query: { domain, fullDomain },
        hashOk: result.hashOk,
        ttl: result.ttl,
        domain: describe(result.domain),
        fullDomain: describe(result.fullDomain),
        paths: result.paths.map(describe),
    };

    const maxAge = Math.max(0, Math.min(CACHE_SECONDS, result.ttl || CACHE_SECONDS));

    if (result.hashOk && maxAge > 0) {
        ctx.waitUntil(
            cache.put(
                cacheKey,
                new Response(JSON.stringify(data), {
                    headers: { "Content-Type": "application/json", "Cache-Control": `max-age=${maxAge}` },
                }),
            ),
        );
    }

    return json({ ...data, cached: false });
}

export default {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);

        if (url.pathname === "/api/check") {
            if (request.method !== "GET") {
                return json({ ok: false, error: "GET만 지원합니다." }, 405, { Allow: "GET" });
            }

            return handleCheck(request, ctx);
        }

        // 그 밖의 경로는 정적 자산으로 넘긴다.
        return env.ASSETS.fetch(request);
    },
};
