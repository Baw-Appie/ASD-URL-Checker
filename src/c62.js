export const DEFAULT_HOST = "gms001.ahnlab.com";

// ───────────────────────── 바이트 유틸 ─────────────────────────

function hex(str) {
    const out = new Uint8Array(str.length / 2);

    for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(str.substr(i * 2, 2), 16);
    }

    return out;
}

export function toHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function concat(...parts) {
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;

    for (const p of parts) {
        out.set(p, off);
        off += p.length;
    }

    return out;
}

function equalBytes(a, b) {
    if (a.length !== b.length) {
        return false;
    }

    for (let i = 0; i < a.length; i++) {
        if (a[i] !== b[i]) {
            return false;
        }
    }

    return true;
}

function randomBytes(n) {
    return crypto.getRandomValues(new Uint8Array(n));
}

function readU32BE(b, off) {
    return ((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0;
}

function writeU32BE(b, v, off) {
    b[off] = v >>> 24;
    b[off + 1] = (v >>> 16) & 0xff;
    b[off + 2] = (v >>> 8) & 0xff;
    b[off + 3] = v & 0xff;
}

const utf8 = new TextEncoder();

// ───────────────────────── 프로토콜 상수 ─────────────────────────

const RSA_N = BigInt("0xdbeb2f0e1d3eb43bd9d8a28e63e74b1a794ccacc2f3b02fde3f0af14f93566e9");
const RSA_E = 65537n;

const IV = hex("11020344050677080910112213142516");
const SALT = concat(utf8.encode("JKCJSWOTHSUS"), new Uint8Array([0x19, 0x73, 0x05, 0x17]));

// URL k= (전역 옵션 값)
const K_PARAM = "1";

// ClientVersionInfo 평문 템플릿 (57바이트), 라이선스 문자열 25바이트는 모두 0
const CLIENT_VERSION_INFO_PT = hex(
    "0300350000000a0000000000bc66000002001c000100050080000000000019000000000000000000000000000000000000000000000000000000",
);

// p 평문 템플릿 (16바이트), +0x08 고정 식별자 8바이트는 요청마다 난수로 채움
const P_PT = hex("48486e2d000000000000000000000000");
const CLIENT_ID_OFFSET = 8;

// ───────────────────────── SEED-128 (RFC 4269) ─────────────────────────

const S1 = hex(
    [
        "a985d6d3541dac255d43181e51fcca632844209de0e2c817a58f037bbb13d2ee",
        "708c3fa832ddf674ec950b575c5bbd01241c739810ccf2d92ce772839bd186c9",
        "6050a3eb0db69e4fb75ac678a612afd561c3b441527d8d081f9900190453f7e1",
        "fd762f27b08b0eaba26e934d697c090abfeff3c58714fe64de2e4b1a06216b66",
        "02f5928a0cb37ed07a4796e52680addfa13037ae36152238f4a7454c81e98497",
        "35cbce3c7111c78975fbdaf8945982c4ff493967c0cfd7b80f8e4223916cdba4",
        "34f148c26f3d2d40be3ebcc1aaba4e553bdc687f9cd84a5677a0ed46b52b65fa",
        "e3b9b19f5ef9e6b231ea6d5fe4f0cd88163a58d462290733e81b0579906a2a9a",
    ].join(""),
);

const S2 = hex(
    [
        "38e82da6cfdeb3b8af6055c7446f6b5bc36233b529a0e2a7d39111061cbc364b",
        "ef886ca817c416f4c245e1d63f3d8e98284ef63ea5f90ddfd82b667a272ff172",
        "42d441c07367ac8bf7ad801fca2caa34d20beee95d9418f857ae08c513cd86b9",
        "ff7dc131f58a6ab1d120d7022204687107db9d9961bee659dd5190dc9aa3abd0",
        "810f471ae3ec8dbf967b5ca2a163234dc89e9c3a0c2eba6e9f5af292f34978cc",
        "15fb70757f351003646dc674d5b4ea097619fe4012e0bd05fa01f02a5ea95643",
        "8514899bb0e5487997fc1e82218c1b5f7754b21d254f0046ed5852eb7edac9fd",
        "3095653cb6e4bb7c0e5039263284699337e724a4cb530a87d94c838fce3b4ab7",
    ].join(""),
);

const M0 = 0xfc;
const M1 = 0xf3;
const M2 = 0xcf;
const M3 = 0x3f;

function seedG(x) {
    const y0 = S1[x & 0xff];
    const y1 = S2[(x >>> 8) & 0xff];
    const y2 = S1[(x >>> 16) & 0xff];
    const y3 = S2[(x >>> 24) & 0xff];

    const z0 = (y0 & M0) ^ (y1 & M1) ^ (y2 & M2) ^ (y3 & M3);
    const z1 = (y0 & M1) ^ (y1 & M2) ^ (y2 & M3) ^ (y3 & M0);
    const z2 = (y0 & M2) ^ (y1 & M3) ^ (y2 & M0) ^ (y3 & M1);
    const z3 = (y0 & M3) ^ (y1 & M0) ^ (y2 & M1) ^ (y3 & M2);

    return ((z3 << 24) | (z2 << 16) | (z1 << 8) | z0) >>> 0;
}

function seedKeySchedule(key) {
    let k0 = readU32BE(key, 0);
    let k1 = readU32BE(key, 4);
    let k2 = readU32BE(key, 8);
    let k3 = readU32BE(key, 12);
    let kc = 0x9e3779b9;
    const roundKeys = [];

    for (let i = 1; i <= 16; i++) {
        roundKeys.push([
            seedG((k0 + k2 - kc) >>> 0),
            seedG((k1 - k3 + kc) >>> 0),
        ]);

        if (i % 2 === 1) {
            // (K0 ‖ K1) >>> 8
            const t = k0;
            k0 = ((k0 >>> 8) | (k1 << 24)) >>> 0;
            k1 = ((k1 >>> 8) | (t << 24)) >>> 0;
        } else {
            // (K2 ‖ K3) <<< 8
            const t = k2;
            k2 = ((k2 << 8) | (k3 >>> 24)) >>> 0;
            k3 = ((k3 << 8) | (t >>> 24)) >>> 0;
        }

        kc = ((kc << 1) | (kc >>> 31)) >>> 0;
    }

    return roundKeys;
}

function seedBlock(block, roundKeys) {
    let l0 = readU32BE(block, 0);
    let l1 = readU32BE(block, 4);
    let r0 = readU32BE(block, 8);
    let r1 = readU32BE(block, 12);

    for (const [rk0, rk1] of roundKeys) {
        let t0 = (r0 ^ rk0) >>> 0;
        let t1 = (r1 ^ rk1) >>> 0;

        t1 = seedG((t1 ^ t0) >>> 0);
        t0 = seedG((t0 + t1) >>> 0);
        t1 = seedG((t1 + t0) >>> 0);
        t0 = (t0 + t1) >>> 0;

        const nl0 = r0;
        const nl1 = r1;
        r0 = (l0 ^ t0) >>> 0;
        r1 = (l1 ^ t1) >>> 0;
        l0 = nl0;
        l1 = nl1;
    }

    const out = new Uint8Array(16);
    writeU32BE(out, r0, 0);
    writeU32BE(out, r1, 4);
    writeU32BE(out, l0, 8);
    writeU32BE(out, l1, 12);
    return out;
}

export function seedCbcEncrypt(key, plaintext) {
    const roundKeys = seedKeySchedule(key);
    const padLen = 16 - (plaintext.length % 16);
    const data = concat(plaintext, new Uint8Array(padLen).fill(padLen));
    const out = new Uint8Array(data.length);
    let prev = IV;

    for (let off = 0; off < data.length; off += 16) {
        const block = new Uint8Array(16);

        for (let i = 0; i < 16; i++) {
            block[i] = data[off + i] ^ prev[i];
        }

        prev = seedBlock(block, roundKeys);
        out.set(prev, off);
    }

    return out;
}

export function seedCbcDecrypt(key, ciphertext) {
    if (ciphertext.length === 0 || ciphertext.length % 16 !== 0) {
        throw new Error(`암호문 길이가 16의 배수가 아님: ${ciphertext.length}`);
    }

    const roundKeys = seedKeySchedule(key).reverse();
    const out = new Uint8Array(ciphertext.length);
    let prev = IV;

    for (let off = 0; off < ciphertext.length; off += 16) {
        const block = ciphertext.subarray(off, off + 16);
        const dec = seedBlock(block, roundKeys);

        for (let i = 0; i < 16; i++) {
            out[off + i] = dec[i] ^ prev[i];
        }

        prev = block;
    }

    const n = out[out.length - 1];

    if (n < 1 || n > 16 || !out.subarray(out.length - n).every((b) => b === n)) {
        throw new Error("PKCS#7 패딩이 올바르지 않음 (키 또는 SEED 구현 오류)");
    }

    return out.subarray(0, out.length - n);
}

// ───────────────────────── 인코딩 / 무결성 / RSA ─────────────────────────

export function b64encode(bytes) {
    let bin = "";

    for (const b of bytes) {
        bin += String.fromCharCode(b);
    }

    return btoa(bin).replaceAll("/", "_");
}

export function b64decode(str) {
    const bin = atob(str.trim().replaceAll("_", "/"));
    const out = new Uint8Array(bin.length);

    for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
    }

    return out;
}

async function integrityHash(plaintext) {
    const digest = await crypto.subtle.digest("SHA-256", concat(plaintext, SALT));
    return new Uint8Array(digest);
}

function modPow(base, exp, mod) {
    let result = 1n;
    base %= mod;

    while (exp > 0n) {
        if (exp & 1n) {
            result = (result * base) % mod;
        }

        base = (base * base) % mod;
        exp >>= 1n;
    }

    return result;
}

/** 세션키 K를 서버 공개키로 감싼다: 00 02 ‖ PS(0이 아닌 난수 13B) ‖ 00 ‖ K (32바이트) */
function wrapSessionKey(key) {
    const ps = new Uint8Array(32 - 3 - key.length);

    for (let i = 0; i < ps.length; i++) {
        let b = 0;

        while (b === 0) {
            b = randomBytes(1)[0];
        }

        ps[i] = b;
    }

    const block = concat(new Uint8Array([0x00, 0x02]), ps, new Uint8Array([0x00]), key);
    const c = modPow(BigInt("0x" + toHex(block)), RSA_E, RSA_N);
    return hex(c.toString(16).padStart(64, "0"));
}

// ───────────────────────── c=62 페이로드 ─────────────────────────

/**
 * 요청 평문: u16 type=0 ‖ u16 total ‖ (u16 off, u16 len) × 2 ‖ Domain\0 ‖ FullDomain\0 ‖ 1B
 * 마지막 1바이트는 원본 클라이언트의 off-by-one 버그로 붙는 값이며, c= 요청에서는 0x00이다.
 */
export function buildUrl3Request(domain, fullDomain) {
    const dom = concat(utf8.encode(domain), new Uint8Array([0]));
    const full = concat(utf8.encode(fullDomain), new Uint8Array([0]));
    const total = 12 + dom.length + full.length + 1;
    const header = new Uint8Array(12);
    const view = new DataView(header.buffer);

    view.setUint16(0, 0, true);
    view.setUint16(2, total, true);
    view.setUint16(4, 0, true);
    view.setUint16(6, dom.length, true);
    view.setUint16(8, dom.length, true);
    view.setUint16(10, full.length, true);

    return concat(header, dom, full, new Uint8Array([0]));
}

export const RESULT_NAMES = {
    0: "판정 없음 (경로를 로컬에서 확인)",
    1: "신뢰/허용",
    2: "악성 (차단)",
    4: "DB에 없음",
    7: "분류 (정책 0x2000이면 차단)",
    8: "차단 안 함 + 탐지 보고",
    11: "분류 (정책 0x4000이면 차단)",
    12: "분류 (정책 0x10000이면 차단)",
};

export function parseUrl3Response(pt) {
    if (pt.length < 0x36) {
        throw new Error(`응답 길이가 0x36보다 짧음: ${pt.length}`);
    }

    const view = new DataView(pt.buffer, pt.byteOffset, pt.byteLength);

    const record = (base, idx) => ({
        urlSeq: view.getBigUint64(base, true).toString(),
        ctime: view.getUint32(0x14 + idx * 4, true),
        pcCount: view.getUint32(0x1c + idx * 4, true),
        allow: view.getUint32(0x24 + idx * 4, true),
        block: view.getUint32(0x2c + idx * 4, true),
        result: pt[0x34 + idx],
    });

    const paths = [];

    for (let off = 0x36; off + 0x11 <= pt.length; off += 0x11) {
        paths.push({
            crc64: toHex(pt.subarray(off, off + 8)),
            urlSeq: view.getBigUint64(off + 8, true).toString(),
            result: pt[off + 16],
        });
    }

    return {
        ttl: view.getUint32(0, true),
        domain: record(0x04, 0),
        fullDomain: record(0x0c, 1),
        paths,
    };
}

/** 응답 본문("<B64 hash>,<B64 ct>,\0")을 복호화하고 무결성을 확인한다. */
export async function decryptResponseBody(key, bodyText) {
    const parts = bodyText.replace(/\0+$/, "").split(",").filter(Boolean);

    if (parts.length < 2) {
        throw new Error(`응답 본문 형식이 예상과 다름: ${JSON.stringify(bodyText.slice(0, 200))}`);
    }

    const pt = seedCbcDecrypt(key, b64decode(parts[1]));
    const hashOk = equalBytes(await integrityHash(pt), b64decode(parts[0]));
    return { pt, hashOk };
}

// ───────────────────────── 요청 만들기 / 보내기 ─────────────────────────

function createSession() {
    const key = randomBytes(16);
    const pPt = new Uint8Array(P_PT);
    pPt.set(randomBytes(8), CLIENT_ID_OFFSET);

    return {
        key,
        wrappedKey: b64encode(wrapSessionKey(key)),
        clientVersionInfo: b64encode(seedCbcEncrypt(key, CLIENT_VERSION_INFO_PT)),
        p: b64encode(seedCbcEncrypt(key, pPt)),
    };
}

/** 조회 요청(경로·헤더)과 응답 복호화에 쓸 세션키를 만든다. */
export async function buildRequest(domain, fullDomain, host = DEFAULT_HOST) {
    const session = createSession();
    const pt = buildUrl3Request(domain, fullDomain);
    const ct = seedCbcEncrypt(session.key, pt);
    const cookie =
        `data=${b64encode(await integrityHash(pt))},${b64encode(ct)},` +
        `${session.wrappedKey},${session.clientVersionInfo},`;

    // p 값에는 표준 Base64의 '+', '='가 들어갈 수 있다. 원본 클라이언트와 같게 인코딩하지 않고 그대로 보낸다.
    const url = `http://${host}/jk?c=62&p=${session.p}&k=${K_PARAM}`;

    // Workers의 fetch는 Host·Connection 헤더를 직접 지정할 수 없으므로 뺀다.
    const headers = {
        Accept: "*/*",
        "User-Agent": "MeDCore",
        Cookie: cookie,
        Pragma: "no-cache",
        "Cache-Control": "no-cache",
    };

    return { key: session.key, url, headers, requestPt: pt };
}

/** c=62 조회를 보내고 복호화·파싱한 결과를 돌려준다. */
export async function queryUrl3(domain, fullDomain, { host = DEFAULT_HOST, timeoutMs = 15000 } = {}) {
    const req = await buildRequest(domain, fullDomain, host);

    const res = await fetch(req.url, {
        method: "GET",
        headers: req.headers,
        signal: AbortSignal.timeout(timeoutMs),
    });

    const body = new Uint8Array(await res.arrayBuffer());

    if (!res.ok) {
        throw new Error(`업스트림 응답 HTTP ${res.status}`);
    }

    if (body.length === 0) {
        throw new Error("업스트림 응답 본문 없음");
    }

    // 응답 본문은 ASCII(Base64)이므로 latin1 디코딩과 같다.
    let bodyText = "";

    for (const b of body) {
        bodyText += String.fromCharCode(b);
    }

    const { pt, hashOk } = await decryptResponseBody(req.key, bodyText);

    return {
        hashOk,
        responsePt: toHex(pt),
        requestPt: toHex(req.requestPt),
        ...parseUrl3Response(pt),
    };
}
