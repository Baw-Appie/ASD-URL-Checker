/**
 * Public Suffix List(https://publicsuffix.org/list/) 매칭
 *
 * 알고리즘은 https://github.com/publicsuffix/list/wiki/Format 의 규칙을 따른다.
 *   - 일반 규칙(com, co.kr), 와일드카드 규칙(*.ck), 예외 규칙(!www.ck)
 *   - 맞는 규칙이 없으면 기본 규칙 "*"(마지막 레이블 하나)를 쓴다
 *   - 예외 규칙이 맞으면 그 규칙에서 가장 왼쪽 레이블을 뺀 것이 공용 접미사다
 *
 * 입력 호스트 이름은 소문자 ASCII(퓨니코드)여야 한다. 목록의 유니코드 규칙은 읽을 때 퓨니코드로 바꾼다.
 */

function toAscii(rule) {
    if (/^[\x00-\x7f]*$/.test(rule)) {
        return rule;
    }

    // URL 파서가 IDNA(UTS #46) 변환을 해 준다.
    return new URL(`http://${rule}`).hostname;
}

/**
 * PSL 원문을 읽어 매처를 만든다.
 * @param {string} text public_suffix_list.dat 내용
 * @param {{ includePrivate?: boolean }} [options] PRIVATE DOMAINS 구역(github.io 등)도 쓸지 여부 (기본 true)
 */
export function createPsl(text, { includePrivate = true } = {}) {
    const rules = new Set();
    const wildcards = new Set();
    const exceptions = new Set();
    const tlds = new Set();

    for (const rawLine of text.split("\n")) {
        const line = rawLine.trim();

        if (line.startsWith("// ===BEGIN PRIVATE DOMAINS===") && !includePrivate) {
            break;
        }

        if (!line || line.startsWith("//")) {
            continue;
        }

        // 규칙은 첫 공백 앞까지다.
        const rule = line.split(/\s/)[0].toLowerCase();

        if (rule.startsWith("!")) {
            exceptions.add(toAscii(rule.slice(1)));
        } else if (rule.startsWith("*.")) {
            wildcards.add(toAscii(rule.slice(2)));
        } else {
            rules.add(toAscii(rule));
        }
    }

    for (const r of [...rules, ...wildcards, ...exceptions]) {
        tlds.add(r.slice(r.lastIndexOf(".") + 1));
    }

    /**
     * 호스트의 공용 접미사를 찾는다.
     * @returns {{ suffix: string, listed: boolean }} listed=false이면 목록에 없는 TLD라 기본 규칙 "*"를 쓴 것
     */
    function publicSuffix(host) {
        const labels = host.split(".");

        // 왼쪽(긴 후보)부터 검사하면 처음 맞는 것이 가장 긴 규칙이다.
        for (let i = 0; i < labels.length; i++) {
            const candidate = labels.slice(i).join(".");

            if (exceptions.has(candidate)) {
                return { suffix: labels.slice(i + 1).join("."), listed: true };
            }

            if (rules.has(candidate)) {
                return { suffix: candidate, listed: true };
            }

            if (i + 1 < labels.length && wildcards.has(labels.slice(i + 1).join("."))) {
                return { suffix: candidate, listed: true };
            }
        }

        return { suffix: labels[labels.length - 1], listed: false };
    }

    /**
     * 등록 가능 도메인(공용 접미사 + 레이블 하나)을 돌려준다.
     * 호스트 자체가 공용 접미사이면 null.
     */
    function registrableDomain(host) {
        const { suffix, listed } = publicSuffix(host);

        if (host === suffix) {
            return { domain: null, suffix, listed };
        }

        const labels = host.split(".");
        const suffixLabels = suffix.split(".").length;
        return { domain: labels.slice(-(suffixLabels + 1)).join("."), suffix, listed };
    }

    return {
        publicSuffix,
        registrableDomain,
        isKnownTld: (tld) => tlds.has(tld),
        size: rules.size + wildcards.size + exceptions.size,
    };
}
