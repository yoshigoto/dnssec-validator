import crypto from 'node:crypto';
import { AsyncLocalStorage } from 'node:async_hooks';
import { Resolver } from 'node:dns/promises';
import { realpathSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { cshake128 } from '@noble/hashes/sha3-addons.js';
import dnsPacket from 'dns-packet';	// https://github.com/mafintosh/dns-packet
import dnsTypes from 'dns-packet/types.js';
import {
    ROOT_SERVER_BOOTSTRAP_IP,
    getReferralNameserverCandidates,
    isValidReferral,
    isInBailiwickGlue,
    isPublicDnsServerAddress as isPublicUnicastAddress,
    normalizeDnsName as normalizeResolverDnsName,
    createDnsResponseCache,
    createQueryBudget,
    queryDirectlyUDP,
    resolveHostnameIPv4Self,
    resolveHostnameIPv6Self
} from 'dns-self-resolver';
import express from 'express';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const app = express();
app.disable('x-powered-by');
// 127.0.0.1 で待ち受け、手前のリバースプロキシ経由で公開する前提。プロキシが付与する X-Forwarded-For から
// 実クライアント IP を得ないと、レート制限が全利用者で共有される単一バケットになってしまう
app.set('trust proxy', process.env.DNSSEC_VALIDATOR_TRUST_PROXY || 'loopback');
app.use(express.json({ limit: '4kb', type: 'application/json' }));
app.use((req, res, next) => {
    res.set({
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
        'Cross-Origin-Opener-Policy': 'same-origin',
        'Cross-Origin-Resource-Policy': 'same-origin',
        'Content-Security-Policy': "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'"
    });
    next();
});

// --- 定数定義 ---
const ROOT_NAMESERVER = ROOT_SERVER_BOOTSTRAP_IP;
const MAX_DOMAIN_LENGTH = 253;
const RATE_LIMIT_REQUESTS_PER_MINUTE = 60;
const rateLimitMap = new Map(); // クライアントキー (IPv4 アドレス / IPv6 /64): { count, resetTime }
const API_VALIDATE_TIMEOUT_MS = 25000; // ホスティング基盤側のゲートウェイタイムアウト(HTMLエラーページ化)より先に必ずJSONで応答するための上限
const MAX_QUERIES_PER_VALIDATION = 1000;
const VALIDATION_RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA', 'SRV'];
const MAX_CONCURRENT_VALIDATIONS = 16; // タイムアウト応答後も続く検証処理を含めた同時実行数の上限
const MAX_CONCURRENT_VALIDATIONS_PER_CLIENT = 2; // 1クライアントで全体の実行枠を占有させない
const MAINTENANCE_INTERVAL_MS = 60000;
const MAX_DNS_RESPONSE_CACHE_ENTRIES = 20000;
// エントリ数の上限は dns-self-resolver が保存時に適用する
const dnssecResponseCache = createDnsResponseCache(MAX_DNS_RESPONSE_CACHE_ENTRIES);
const MAX_RATE_LIMIT_ENTRIES = 10000;
// --- 攻撃者が制御する権威サーバー応答に対する計算量の上限 (KeyTrap / NSEC3 反復回数による CPU 枯渇対策) ---
// CNAME を持つゾーンを探すために、上位の名前へ辿る回数の上限
const MAX_CNAME_PARENT_LOOKUPS = 8;
const MAX_NSEC3_ITERATIONS = 150; // RFC 9276: これを超える反復回数の NSEC3 は検証に使わない
const MAX_NSEC3_HASH_COMPUTATIONS = 512; // 1回の不在証明解析で計算する NSEC3 ハッシュの上限
const MAX_DENIAL_RECORDS = 32; // 1応答から解析対象とする NSEC/NSEC3 (およびその RRSIG) の上限
const MAX_RRSIGS_PER_RRSET = 8; // 1つの RRset について検証を試みる RRSIG の上限
const MAX_DNSKEY_RRSET_SIZE = 32; // これを超える DNSKEY RRset は異常として拒否する
const MAX_DS_RRSET_SIZE = 16; // これを超える DS RRset は異常として拒否する (DS×DNSKEY×RRSIG の組合せ爆発対策)
const MAX_RSA_MODULUS_BYTES = 512; // RFC 3110: RSA 鍵長は 4096 ビットまで
const MAX_RSA_EXPONENT_BYTES = 8; // 巨大な公開指数による検証コスト増大を防ぐ
const MAX_MTL_AUTHENTICATION_PATH_LENGTH = 64;
const MAX_MTL_LADDER_CANDIDATES = 32;
const ML_DSA_44_PUBLIC_KEY_LENGTH = 1312;
const ML_DSA_44_SIGNATURE_LENGTH = 2420;
const MTL_CONDENSED_HEADER_LENGTH = 76;
const MTL_SIGNED_LADDER_HEADER_LENGTH = 36;
const MIN_MTL_FULL_SIGNATURE_LENGTH = MTL_CONDENSED_HEADER_LENGTH + MTL_SIGNED_LADDER_HEADER_LENGTH + 32 + 4 + ML_DSA_44_SIGNATURE_LENGTH;
const MAX_NAMESERVERS_PER_ZONE = 16; // 比較・解決の対象とする NS 名の上限 (大量 NS による増幅対策)
const MAX_PARENT_DS_QUERY_SERVERS = 4;
const MAX_ADDRESSES_PER_NAMESERVER = 32;
// IANA DS Digest Algorithms: Implement for DNSSEC Delegation = MUST (RFC 9904).
const CONSISTENCY_DIGEST_TYPES = new Set([2]);

function getIPv6Hextets(address) {
    const [head, tail] = address.split('%')[0].split('::');
    const toHextets = part => (part ? part.split(':') : []).flatMap(piece => {
        if (!net.isIPv4(piece)) return [parseInt(piece, 16)];
        const octets = piece.split('.').map(Number);
        return [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
    });
    const headHextets = toHextets(head);
    if (tail === undefined) return headHextets;
    const tailHextets = toHextets(tail);
    return [...headHextets, ...new Array(Math.max(0, 8 - headHextets.length - tailHextets.length)).fill(0), ...tailHextets];
}

// 検証リクエストごとの AbortSignal と、再送も含めた DNS メッセージ送信予算。
const validationContext = new AsyncLocalStorage();

// 攻撃者が glue / NS 名の A / AAAA レコードで指定した内部アドレスへ問い合わせないよう、公開アドレス限定のポリシーと
// 検証ごとの送信予算・中断を付けて問い合わせる。宛先の拒否・中断の判定は dns-self-resolver が行い、
// ここでは利用者向けの文言だけを差し替える
const QUERY_ERROR_DETAILS = {
    BLOCKED_ADDRESS: serverIp => `問い合わせ先 ${serverIp} は内部・特殊用途のアドレスのため拒否しました`,
    ABORTED: () => '検証処理の制限時間を超えたため問い合わせを中止しました'
};

async function queryPublicNameserverUDP(domain, serverIp, dnsResponseCache, qType, queryOptions) {
    const { signal, queryBudget } = validationContext.getStore() || {};
    const result = await queryDirectlyUDP(domain, serverIp, dnsResponseCache, qType, {
        // queryDirectlyUDP と同じく boolean (useEdns) も受け付ける。オプションを追加するため、ここでオブジェクトに直す
        ...(typeof queryOptions === 'boolean' ? { useEdns: queryOptions } : queryOptions),
        isAllowedServerIP: isPublicUnicastAddress,
        ...(queryBudget ? { queryBudget } : {}),
        ...(signal ? { signal } : {})
    });
    const detail = QUERY_ERROR_DETAILS[result?.error];
    return detail ? { ...result, detail: detail(serverIp) } : result;
}

function isSameOrAncestorZone(zone, name) {
    const normalizedZone = normalizeDnsName(zone);
    const normalizedName = normalizeDnsName(name);
    return normalizedZone === '' || normalizedZone === normalizedName || normalizedName.endsWith(`.${normalizedZone}`);
}

function isProperAncestorZone(zone, name) {
    return normalizeDnsName(zone) !== normalizeDnsName(name) && isSameOrAncestorZone(zone, name);
}

function hasSignerName(rrsig, zoneName) {
    return typeof rrsig.data.signersName === 'string' && normalizeDnsName(rrsig.data.signersName) === normalizeDnsName(zoneName);
}

// RFC 4034 2.1.1 / RFC 5011: Zone Key ビットが立ち、REVOKE ビットが立っていない鍵だけを RRSIG 検証に使う
function isUsableZoneKey(dnskeyData) {
    const flags = dnskeyData && dnskeyData.flags;
    if (!Number.isInteger(flags) || (flags & 0x0100) === 0 || (flags & 0x0080) !== 0) return false;
    return dnskeyData.protocol === undefined || dnskeyData.protocol === 3;
}

// IPv6 は利用者ごとに /64 が割り当てられるのが一般的なため、/64 単位で集計してアドレスの使い捨てによる回避を防ぐ
function getRateLimitKey(clientIp) {
    const address = String(clientIp || 'unknown').split('%')[0];
    if (address.toLowerCase().startsWith('::ffff:') && net.isIPv4(address.slice(7))) {
        return address.slice(7);
    }
    if (!net.isIPv6(address)) {
        return address;
    }
    return `${getIPv6Hextets(address).slice(0, 4).map(value => value.toString(16)).join(':')}::/64`;
}

function pruneExpiredEntries(now = Date.now()) {
    for (const [key, record] of rateLimitMap) {
        if (now >= record.resetTime) rateLimitMap.delete(key);
    }
    for (const [key, entry] of dnssecResponseCache) {
        if (!entry || !(entry.expiresAt > now)) dnssecResponseCache.delete(key);
    }
}

setInterval(pruneExpiredEntries, MAINTENANCE_INTERVAL_MS).unref();

let activeValidations = 0;
const activeValidationsByClient = new Map();

function getClientKey(req) {
    return getRateLimitKey(req.ip || req.socket.remoteAddress || 'unknown');
}

function withConcurrencyLimit(handler) {
    return async (req, res, next) => {
        const clientKey = getClientKey(req);
        const clientActive = activeValidationsByClient.get(clientKey) || 0;
        if (clientActive >= MAX_CONCURRENT_VALIDATIONS_PER_CLIENT) {
            res.set('Retry-After', '5');
            return res.status(429).json({ error: `同時に実行できる検証は${MAX_CONCURRENT_VALIDATIONS_PER_CLIENT}件までです。前の検証の完了後に再度お試しください。` });
        }
        if (activeValidations >= MAX_CONCURRENT_VALIDATIONS) {
            res.set('Retry-After', '5');
            return res.status(503).json({ error: '現在混み合っています。しばらくしてから再度お試しください。' });
        }
        activeValidations++;
        activeValidationsByClient.set(clientKey, clientActive + 1);
        const abortController = new AbortController();
        res.locals.validationAbortController = abortController;
        try {
            await validationContext.run({
                signal: abortController.signal,
                queryBudget: createQueryBudget(MAX_QUERIES_PER_VALIDATION)
            }, () => handler(req, res, next));
        } finally {
            activeValidations--;
            const remaining = (activeValidationsByClient.get(clientKey) || 1) - 1;
            if (remaining > 0) activeValidationsByClient.set(clientKey, remaining);
            else activeValidationsByClient.delete(clientKey);
        }
    };
}

// --- ドメイン名バリデーション関数 ---
function validateDomainName(domain) {
    if (!domain || typeof domain !== 'string') {
        return { valid: false, error: 'ドメイン名は空ではない文字列である必要があります' };
    }
    
    // DNSインジェクション対策: 危険な文字をフィルタ
    if (/[;\\\"'<>()\[\]{}|`~!@#$%^&*+=\s]/g.test(domain)) {
        return { valid: false, error: 'ドメイン名に無効な文字が含まれています' };
    }
    
    // 長さチェック
    if (domain.length > MAX_DOMAIN_LENGTH) {
        return { valid: false, error: `ドメイン名が長すぎます (最大: ${MAX_DOMAIN_LENGTH}文字)` };
    }
    
    // ドメイン名フォーマットチェック
    const domainRegex = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.?$/i;
    if (!domainRegex.test(domain)) {
        return { valid: false, error: 'ドメイン名の形式が無効です' };
    }
    
    return { valid: true };
}

// --- ドメイン名正規化関数 ---
function normalizeDomainName(domain) {
    return domain.toLowerCase().replace(/\.$/, ''); // 末尾のドット削除、小文字化
}

// --- 一定時間内に応答が送信されなければ、指定された内容で自動的に一度だけ応答するガードを作る ---
function createTimeoutGuardedResponder(res, timeoutMs, buildTimeoutBody) {
    let responded = false;
    const sendJson = (status, body) => {
        if (responded) return;
        responded = true;
        clearTimeout(timeoutTimer);
        res.status(status).json(body);
    };
    const timeoutTimer = setTimeout(() => sendJson(200, buildTimeoutBody()), timeoutMs);
    return sendJson;
}

// --- レート制限チェック関数 ---
function checkRateLimit(clientIp) {
    const now = Date.now();
    
    if (!rateLimitMap.has(clientIp)) {
        if (rateLimitMap.size >= MAX_RATE_LIMIT_ENTRIES) pruneExpiredEntries(now);
        rateLimitMap.set(clientIp, { count: 1, resetTime: now + 60000 });
        return { allowed: true, remaining: RATE_LIMIT_REQUESTS_PER_MINUTE - 1 };
    }
    
    const record = rateLimitMap.get(clientIp);
    if (now >= record.resetTime) {
        // リセット
        rateLimitMap.set(clientIp, { count: 1, resetTime: now + 60000 });
        return { allowed: true, remaining: RATE_LIMIT_REQUESTS_PER_MINUTE - 1 };
    }
    
    if (record.count >= RATE_LIMIT_REQUESTS_PER_MINUTE) {
        const waitSeconds = Math.ceil((record.resetTime - now) / 1000);
        return { allowed: false, remaining: 0, waitSeconds };
    }
    
    record.count++;
    return { allowed: true, remaining: RATE_LIMIT_REQUESTS_PER_MINUTE - record.count };
}

async function getResourceRecord(domain, serverIp, rType, options = {}) {
    const queryUdp = options.queryDirectlyUDP || queryPublicNameserverUDP;
    const queryOptions = { useEdns: true, dnssecOk: true };
    const res = await queryUdp(domain, serverIp, options.dnsResponseCache || dnssecResponseCache, rType, queryOptions);
    if (res.error) {
        throw new Error(`${serverIp}へのDNSクエリ失敗: ${res.error}${res.detail ? ` (${res.detail})` : ''}`);
    }

    const normalizedDomain = normalizeDnsName(domain);
    const answers = res.answers || [];
    const allRrsigRecords = [...answers, ...(res.authorities || []), ...(res.additionals || [])]
        .filter(record => record.type === 'RRSIG' && record.data.algorithm === 19 &&
            Buffer.isBuffer(record.data.signature) && record.data.signature.length >= MIN_MTL_FULL_SIGNATURE_LENGTH)
        .slice(0, MAX_MTL_LADDER_CANDIDATES);
    const mtlSignatureCandidates = allRrsigRecords.map(record => record.data.signature);
    const resourceRecords = [];
    const rrsigRecords = [];
    for (const answer of answers) {
        if (normalizeDnsName(answer.name) !== normalizedDomain) continue;
        if (answer.type === rType) {
            resourceRecords.push(answer);
        } else if (answer.type === 'RRSIG' && answer.data.typeCovered === rType && rrsigRecords.length < MAX_RRSIGS_PER_RRSET) {
            rrsigRecords.push(answer);
        }
    }
    if ((rType === 'DNSKEY' || rType === 'CDNSKEY') && resourceRecords.length > MAX_DNSKEY_RRSET_SIZE) {
        throw new Error(`${serverIp}の${rType} RRsetが多すぎます (${resourceRecords.length}件、上限${MAX_DNSKEY_RRSET_SIZE}件)`);
    }
    if ((rType === 'DS' || rType === 'CDS') && resourceRecords.length > MAX_DS_RRSET_SIZE) {
        throw new Error(`${serverIp}の${rType} RRsetが多すぎます (${resourceRecords.length}件、上限${MAX_DS_RRSET_SIZE}件)`);
    }
    if (resourceRecords.length === 0) rrsigRecords.length = 0;
    const authorityRecords = res.authorities || [];
    const denialRecords = [];
    const denialRrsigRecords = [];
    for (const record of authorityRecords) {
        if ((record.type === 'NSEC' || record.type === 'NSEC3') && denialRecords.length < MAX_DENIAL_RECORDS) {
            denialRecords.push(record);
        } else if (
            record.type === 'RRSIG' &&
            (record.data.typeCovered === 'NSEC' || record.data.typeCovered === 'NSEC3') &&
            denialRrsigRecords.length < MAX_DENIAL_RECORDS * 2
        ) {
            denialRrsigRecords.push(record);
        }
    }
    for (const signature of [...rrsigRecords, ...denialRrsigRecords]) {
        signature.mtlSignatureCandidates = mtlSignatureCandidates;
    }
    return { resourceRecords, rrsigRecords, denialRecords, denialRrsigRecords, rcode: res.rcode };
}

function getAuthorityRecordValue(record) {
    if (record.type === 'DS') {
        return [record.data.keyTag, record.data.algorithm, record.data.digestType, Buffer.from(record.data.digest).toString('hex')];
    }
    if (record.type === 'DNSKEY') {
        return [record.data.flags, record.data.protocol, record.data.algorithm, Buffer.from(record.data.key).toString('hex')];
    }
    if (record.type === 'NS') {
        return [normalizeResolverDnsName(record.data)];
    }
    return [normalizeResolverDnsName(record.name), record.type, JSON.stringify(record.data)];
}

function summarizeAuthorityRecord(record) {
    if (record.type === 'DS') {
        return `Key Tag ${record.data.keyTag} / alg ${record.data.algorithm} / digest ${record.data.digestType}`;
    }
    if (record.type === 'DNSKEY') {
        return `Key Tag ${calculateKeyTag(record.data.algorithm, buildDnskeyFullRdata(record.data))} / alg ${record.data.algorithm} / flags ${record.data.flags}`;
    }
    return normalizeResolverDnsName(record.data);
}

function getGlueAddresses(glue, name) {
    if (glue instanceof Map) return glue.get(name) || [];
    return glue && Object.hasOwn(glue, name) ? glue[name] : [];
}

function addGlueAddress(glue, name, address) {
    if (!Object.hasOwn(glue, name)) {
        Object.defineProperty(glue, name, { value: [], enumerable: true, configurable: true });
    }
    glue[name].push(address);
}

function collectReferralAddresses(nsRecords, additionals, delegatedZone, serverZone) {
    const glue = {};
    const referral = getReferralNameserverCandidates(nsRecords, additionals || [], delegatedZone, {
        gluePolicy: serverZone === '.' ? 'strict' : 'allow-sibling',
        serverZone,
        addressTypes: ['A', 'AAAA']
    });
    for (const record of referral.addressRecords) {
        if (net.isIP(record.data)) addGlueAddress(glue, normalizeResolverDnsName(record.name), record.data);
    }
    return glue;
}

async function compareAuthorityRecordSets(zoneApex, nameservers, recordType, options = {}) {
    const queryUdp = options.queryDirectlyUDP || queryPublicNameserverUDP;
    const dnsResponseCache = options.dnsResponseCache || dnssecResponseCache;
    const normalizedApex = normalizeResolverDnsName(zoneApex);
    const allNameservers = [...new Set(nameservers.map(normalizeResolverDnsName))];
    const targetNameservers = allNameservers.slice(0, MAX_NAMESERVERS_PER_ZONE);
    const resolved = await Promise.all(targetNameservers.map(async name => ({
        name, ...await getComparisonAddresses(name, { ...options, allowFallback: true })
    })));
    const servers = resolved.flatMap(({ name, errors }) => errors.map(error => ({ name, ip: '', status: 'error', error })));
    const targets = resolved.flatMap(({ name, addresses }) => addresses.map(ip => ({ name, ip })));
    const responses = await mapConcurrent(targets, 8, async ({ name, ip: serverIp }) => {
        try {
            const response = await queryUdp(zoneApex, serverIp, dnsResponseCache, recordType, { useEdns: true, dnssecOk: true });
            if (response.error) {
                throw new Error(`${response.error}${response.detail ? ` (${response.detail})` : ''}`);
            }
            if (response.flags & dnsPacket.TRUNCATED_RESPONSE) {
                throw new Error('DNS応答が切り詰められています');
            }
            if (response.rcode !== 'NOERROR') throw new Error(`応答コード: ${response.rcode || '不明'}`);
            if (options.expectAuthoritative && !(response.flags & dnsPacket.AUTHORITATIVE_ANSWER)) {
                throw new Error('権威応答ではありません');
            }
            const sections = recordType === 'NS' ? [...(response.answers || []), ...(response.authorities || [])] : (response.answers || []);
            const records = sections.filter(record => record.type === recordType && normalizeResolverDnsName(record.name) === normalizedApex);
            if (recordType === 'NS' && records.length === 0) {
                throw new Error('NS RRsetが空です');
            }
            if (options.expectAuthoritative && records.length === 0 && ['DS', 'DNSKEY'].includes(recordType)) {
                const soaRecords = (response.authorities || []).filter(record =>
                    record.type === 'SOA' &&
                    (recordType === 'DNSKEY'
                        ? normalizeResolverDnsName(record.name) === normalizedApex
                        : isProperAncestorZone(record.name, normalizedApex)));
                if (soaRecords.length === 0) {
                    throw new Error(`${recordType}不在応答に適切な権威SOAがありません`);
                }
            }
            const values = [...new Set(records.map(record => JSON.stringify(getAuthorityRecordValue(record))))].sort();
            return {
                name,
                ip: serverIp,
                status: 'ok',
                rcode: response.rcode || '',
                recordCount: records.length,
                records: records.map(summarizeAuthorityRecord),
                fingerprint: JSON.stringify(values)
            };
        } catch (error) {
            return { name, ip: serverIp, status: 'error', error: error.message };
        }
    });
    servers.push(...responses);
    servers.sort((a, b) => a.name.localeCompare(b.name) || a.ip.localeCompare(b.ip));

    const successfulServers = servers.filter(server => server.status === 'ok');
    const fingerprints = new Set(successfulServers.map(server => server.fingerprint));
    const complete = options.nameserversComplete !== false && allNameservers.length <= MAX_NAMESERVERS_PER_ZONE &&
        servers.length > 0 && successfulServers.length === servers.length;
    return {
        recordType,
        complete,
        consistent: complete && fingerprints.size === 1,
        hasDifferences: fingerprints.size > 1,
        servers: servers.map(({ fingerprint, ...server }) => server)
    };
}

// --- ヘルパー関数: ネームサーバー名の IP アドレスを自己解決する ---
// IPv4 を優先し、A レコードが無い場合は IPv6 を使う。見つからなければ null を返す。
// resolveHostnameIPv4Self だけが差し替えられている場合は、その関数だけで解決する (IPv6 用の既定関数は使わない)
async function resolveNameserverIp(nameserver, options = {}) {
    if (net.isIP(nameserver)) return nameserver;

    const queryUdp = options.queryDirectlyUDP || queryPublicNameserverUDP;
    const resolveIPv4 = options.resolveHostnameIPv4Self || resolveHostnameIPv4Self;
    const resolveIPv6 = options.resolveHostnameIPv6Self ||
        (options.resolveHostnameIPv4Self ? null : resolveHostnameIPv6Self);
    const { signal, queryBudget } = validationContext.getStore() || {};
    const dependencies = {
        queryDirectlyUDP: queryUdp,
        ...(queryUdp === queryPublicNameserverUDP ? { isAllowedServerIP: isPublicUnicastAddress, signal, queryBudget } : {}),
        knownAddresses: options.knownAddresses,
        dnsResponseCache: options.dnsResponseCache
    };
    const ipv4 = await resolveIPv4(nameserver, dependencies);
    if (ipv4 || !resolveIPv6 || signal?.aborted) return ipv4 || null;
    return await resolveIPv6(nameserver, dependencies) || null;
}

// 名前は互換性のため維持している (IPv4 が無い場合は IPv6 アドレスを返す)
async function getARecord(domain, options = {}) {
    const ipAddress = await resolveNameserverIp(domain, options);
    if (!ipAddress) {
        throw new Error(`A/AAAAレコード取得失敗[${domain}]: ルートからの自己解決でIP アドレスが見つかりません`);
    }
    return ipAddress;
}

// --- ヘルパー関数: ゾーン頂点をルートから辿って取得する ---
async function getZoneApex(domain, options = {}) {
    const queryUdp = options.queryDirectlyUDP || queryPublicNameserverUDP;
    const nameserverOptions = {
        queryDirectlyUDP: queryUdp,
        resolveHostnameIPv4Self: options.resolveHostnameIPv4Self,
        resolveHostnameIPv6Self: options.resolveHostnameIPv6Self,
        knownAddresses: options.knownAddresses
    };
    const dnsResponseCache = options.dnsResponseCache || new Map();
    let currentNs = options.initialNameserver || ROOT_NAMESERVER;
    let parentNs = '';
    let parentNameservers = [];
    let parentGlue = {};
    let parentDelegationComplete = false;
    let childNameservers = [];
    let childGlue = {};
    let childDelegationComplete = false;
    let zoneApex = '';
    let lastDelegationZone = '';
    let rcode = '';
    let hasCnameOrDname = false;
    let dname = null;
    let cname = null;
    let discoveryError = '';

    for (let i = 0; i < 10; i++) {
        const isRootNameserver = currentNs === ROOT_NAMESERVER;
        let currentServerIp;
        try {
            currentServerIp = await resolveNameserverIp(currentNs, { ...nameserverOptions, dnsResponseCache });
        } catch (error) {
            if (!lastDelegationZone) throw error;
            discoveryError = `委任先 [${currentNs}] の IP アドレス取得失敗: ${error.message}`;
            break;
        }
        if (!currentServerIp) {
            if (lastDelegationZone) {
                discoveryError = `委任先 [${currentNs}] の IP アドレスを自己解決できません`;
                break;
            }
            throw new Error(`ネームサーバー [${currentNs}] の IP アドレスを自己解決できません`);
        }
        const res = await queryUdp(domain, currentServerIp, dnsResponseCache, 'SOA');

        if (res.error === 'BLOCKED_ADDRESS' || res.error === 'ABORTED') {
            discoveryError = `委任先 [${currentNs}] への問い合わせを中止しました: ${res.detail || res.error}`;
            break;
        }
        if (res.error === 'TIMEOUT' || res.error === 'SEND_ERROR' || res.error === 'DECODE_ERROR') {
            continue;
        }
        rcode = res.rcode;

        const AUTHORITATIVE_ANSWER = dnsPacket.AUTHORITATIVE_ANSWER || 1024;
        const isAuthoritative = (res.flags & AUTHORITATIVE_ANSWER) !== 0;
        const answers = res.answers || [];
        const authorities = res.authorities || [];
        const additionals = res.additionals || [];
        // SOA の所有者名は問い合わせ名の上位 (または同一) で、かつ現在の委任ゾーン以下でなければ採用しない。
        // 任意の SOA を受け入れると、無関係なゾーン (内部ゾーン等) を検証対象に差し替えられてしまう
        let rejectedSoaOwner = '';
        const acceptSoa = soaRecord => {
            if (isSameOrAncestorZone(soaRecord.name, domain) && isSameOrAncestorZone(lastDelegationZone, soaRecord.name)) {
                zoneApex = soaRecord.name;
                return true;
            }
            rejectedSoaOwner = soaRecord.name;
            return false;
        };
        if (isAuthoritative) {
            // 問い合わせ名の上位にある DNAME (RFC 6672) は、その DNAME を持つゾーンで署名を検証できる。
            // 応答には合成 CNAME も含まれるため、CNAME より先に判定する。書き換え後の名前が長すぎる場合、
            // 権威サーバーは合成 CNAME の代わりに YXDOMAIN とともに DNAME を返す
            if (res.rcode === 'NOERROR' || res.rcode === 'YXDOMAIN') {
                const coveringDname = answers.find(r => r.type === 'DNAME' &&
                    isProperAncestorZone(r.name, domain) && isSameOrAncestorZone(lastDelegationZone, r.name));
                if (coveringDname) {
                    dname = { owner: normalizeResolverDnsName(coveringDname.name), target: normalizeResolverDnsName(coveringDname.data) };
                    break;
                }
            }
            if (res.rcode === 'NOERROR') {
                if (answers.length > 0) {
                    const cnameRecord = answers.find(r => r.type === 'CNAME');
                    if (cnameRecord) {
                        // 問い合わせ名そのものが CNAME の場合は、CNAME を持つゾーンで CNAME RRset の署名を検証できる
                        if (normalizeResolverDnsName(cnameRecord.name) === normalizeResolverDnsName(domain)) {
                            cname = { owner: normalizeResolverDnsName(domain), target: normalizeResolverDnsName(cnameRecord.data) };
                        } else {
                            hasCnameOrDname = true;
                        }
                        break;
                    }
                    const dnameRecord = answers.find(r => r.type === 'DNAME');
                    if (dnameRecord) {
                        hasCnameOrDname = true;
                        break;
                    }
                    const soaRecord = answers.find(r => r.type === 'SOA');
                    if (soaRecord && acceptSoa(soaRecord)) {
                        break;
                    }
                } else if (authorities.length > 0) {
                    const soaRecord = authorities.find(r => r.type === 'SOA');
                    if (soaRecord && acceptSoa(soaRecord)) {
                        break;
                    }
                }
            }
            if (res.rcode === 'NXDOMAIN') {
                if (authorities.length > 0) {
                    const soaRecord = authorities.find(r => r.type === 'SOA');
                    if (soaRecord && acceptSoa(soaRecord)) {
                        break;
                    }
                }
            }
            if (rejectedSoaOwner) {
                discoveryError = `権威サーバーが返した SOA の所有者名 [${rejectedSoaOwner}] は問い合わせ名の上位ゾーンではないため採用しません。`;
                break;
            }
        }
        if (!isAuthoritative && authorities.length > 0) {
            const firstNsRecord = authorities.find(r => r.type === 'NS');
            const nsRecords = firstNsRecord
                ? authorities.filter(r => r.type === 'NS' && normalizeResolverDnsName(r.name) === normalizeResolverDnsName(firstNsRecord.name))
                : [];
            if (nsRecords.length > 0) {
                const delegationZone = normalizeResolverDnsName(nsRecords[0].name);
                if (delegationZone === lastDelegationZone) {
                    discoveryError = `委任点 [${delegationZone}] の referral が繰り返され、委任先の権威 SOA を取得できませんでした。`;
                    break;
                }
                // referral は問い合わせ名の上位で、かつ現在のゾーンより下位の委任でなければならない (bailiwick 検証)
                if (!isValidReferral(delegationZone, lastDelegationZone, domain)) {
                    if (!lastDelegationZone) throw new Error(`問い合わせ名と無関係な委任 [${delegationZone}] が返されました`);
                    discoveryError = `問い合わせ名と無関係な委任 [${delegationZone}] が返されたため、探索を中断しました。`;
                    break;
                }
                parentNameservers = childNameservers;
                parentDelegationComplete = childDelegationComplete;
                parentGlue = childGlue;
                childNameservers = [...new Map(nsRecords.map(record => [normalizeResolverDnsName(record.data), record.data])).values()].slice(0, MAX_NAMESERVERS_PER_ZONE);
                childDelegationComplete = new Set(nsRecords.map(record => normalizeResolverDnsName(record.data))).size <= MAX_NAMESERVERS_PER_ZONE &&
                    !(res.flags & dnsPacket.TRUNCATED_RESPONSE);
                const referralServerZone = isRootNameserver ? '.' : (lastDelegationZone || delegationZone);
                childGlue = collectReferralAddresses(nsRecords, additionals, delegationZone, referralServerZone);
                lastDelegationZone = delegationZone;
                // 委任先ゾーン内のグルーレコードを優先選択し、ホスト名解決による getARecord の循環参照を回避する。
                // IPv4 (A) の glue を優先し、無い場合だけ IPv6 (AAAA) の glue を使う
                let chosenNsRecord = null;
                let chosenNsIp = null;
                const referral = getReferralNameserverCandidates(nsRecords, additionals, nsRecords[0].name, {
                    gluePolicy: 'strict',
                    serverZone: isRootNameserver ? '.' : nsRecords[0].name,
                    addressTypes: ['A', 'AAAA']
                });
                for (const addressType of ['A', 'AAAA']) {
                    for (const { nsRecord, nsName, addressRecords } of referral.candidates) {
                        const glue = addressRecords.find(record =>
                            record.type === addressType && isInBailiwickGlue(record, [nsName], nsRecord.name));
                        if (glue) {
                            chosenNsRecord = nsRecord;
                            chosenNsIp = glue.data;
                            break;
                        }
                    }
                    if (!chosenNsRecord) {
                        const referralAddress = referral.addressRecords.find(record => record.type === addressType);
                        if (referralAddress) {
                            chosenNsRecord = nsRecords.find(record => normalizeResolverDnsName(record.data) === normalizeResolverDnsName(referralAddress.name));
                            chosenNsIp = referralAddress.data;
                        }
                    }
                    if (chosenNsRecord) break;
                }
                if (!chosenNsRecord) {
                    chosenNsRecord = nsRecords[0];
                }
                parentNs = currentNs;
                currentNs = chosenNsIp || chosenNsRecord.data;
            }
        }
    }

    if (dname) {
        // DNAME の所有者名が属するゾーンを検証対象にする。DNAME の配下に名前は存在できないため、
        // 所有者名の探索で再び DNAME に当たる応答は矛盾として扱う
        const ownerInfo = await getZoneApex(dname.owner, { ...options, dnsResponseCache });
        if (!ownerInfo.zoneApex || ownerInfo.dname) {
            return { ...ownerInfo, zoneApex: '', dname: undefined, hasCnameOrDname: true };
        }
        return { ...ownerInfo, dname };
    }

    if (cname) {
        // CNAME の所有者名はゾーン頂点になれない (SOA / NS と共存できない) ため、1 つ上の名前が属するゾーンが
        // CNAME を持つゾーンになる。上の名前も CNAME の場合はさらに上へ辿る (回数を制限する)
        const parentName = cname.owner.split('.').slice(1).join('.');
        const aliasDepth = options.aliasDepth || 0;
        const parentInfo = parentName && aliasDepth < MAX_CNAME_PARENT_LOOKUPS
            ? await getZoneApex(parentName, { ...options, dnsResponseCache, aliasDepth: aliasDepth + 1 })
            : null;
        if (parentInfo && parentInfo.zoneApex && !parentInfo.dname) {
            return { ...parentInfo, cname };
        }
        hasCnameOrDname = true;
    }

    if (!zoneApex && lastDelegationZone && !hasCnameOrDname) {
        zoneApex = lastDelegationZone;
        discoveryError ||= `委任点 [${zoneApex}] の権威 SOA を取得できませんでした。`;
    }

    if (zoneApex && childNameservers.length > 0 && lastDelegationZone !== normalizeResolverDnsName(zoneApex)) {
        parentNameservers = childNameservers;
        parentDelegationComplete = childDelegationComplete;
        parentGlue = childGlue;
        parentNs = parentNameservers[0];
        childNameservers = [];
        childGlue = {};
        childDelegationComplete = false;
        for (const nameserver of parentNameservers) {
            try {
                const serverIp = await getARecord(nameserver, { ...nameserverOptions, dnsResponseCache });
                const response = await queryUdp(zoneApex, serverIp, dnsResponseCache, 'NS', { useEdns: true, dnssecOk: true });
                if (response.error) continue;
                const nsRecords = [...(response.answers || []), ...(response.authorities || [])].filter(record =>
                    record.type === 'NS' && normalizeResolverDnsName(record.name) === normalizeResolverDnsName(zoneApex));
                if (nsRecords.length === 0) continue;
                childNameservers = [...new Map(nsRecords.map(record => [normalizeResolverDnsName(record.data), record.data])).values()].slice(0, MAX_NAMESERVERS_PER_ZONE);
                // This recovery query may return the child's apex NS RRset, not its parent's delegation NS RRset.
                // Keep it for diagnostic queries, but never claim the delegation list is complete from child data.
                childDelegationComplete = false;
                childGlue = collectReferralAddresses(nsRecords, response.additionals, zoneApex, lastDelegationZone || zoneApex);
                currentNs = childNameservers[0];
                break;
            } catch (error) { }
        }
    }

    return { currentNs: currentNs, parentNs: parentNs, parentNameservers, parentGlue, parentDelegationComplete, childNameservers, childGlue, childDelegationComplete, zoneApex: zoneApex, rcode: rcode, hasCnameOrDname: hasCnameOrDname, discoveryError };
}

// --- ヘルパー関数: RRSIG 署名の有効期限チェック ---
function checkSignatureExpiration(rrsig) {
    const now = Math.floor(Date.now() / 1000); // 現在時刻 (秒)
    const expiration = rrsig.data.expiration;
    const inception = rrsig.data.inception;
    
    if (now < inception) {
        return { valid: false, reason: `署名はまだ有効になっていません (有効期限開始: ${new Date(inception * 1000).toISOString()})` };
    }
    if (now > expiration) {
        return { valid: false, reason: `署名の有効期限が切れています (有効期限終了: ${new Date(expiration * 1000).toISOString()})` };
    }
    return { valid: true };
}

// --- ヘルパー関数: RSA署名の検証 ---
function verifyRSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm) {
    try {
        let keyType = '';
        switch (algorithm) {
            case 5:  // RSASHA1
                keyType = 'sha1';
                break;
            case 7:  // RSASHA1-NSEC3-SHA1
                keyType = 'sha1';
                break;
            case 8:  // RSASHA256
                keyType = 'sha256';
                break;
            case 10: // RSASHA512
                keyType = 'sha512';
                break;
            default:
                return { verified: false, reason: `未対応のRSAアルゴリズム [${algorithm}]` };
        }
        
        // DNSKEYのRSA公開鍵(RFC 3110)を解析: Exponent Length + Exponent + Modulus
        let offset = 0;
        let expLen = publicKeyBuffer.readUInt8(0);
        offset = 1;
        if (expLen === 0) {
            expLen = publicKeyBuffer.readUInt16BE(1);
            offset = 3;
        }
        const exponent = publicKeyBuffer.subarray(offset, offset + expLen);
        const modulus = publicKeyBuffer.subarray(offset + expLen);
        if (expLen === 0 || exponent.length !== expLen || expLen > MAX_RSA_EXPONENT_BYTES) {
            return { verified: false, reason: `RSA公開鍵の指数長が不正または大きすぎます (${expLen}バイト)` };
        }
        if (modulus.length === 0 || modulus.length > MAX_RSA_MODULUS_BYTES) {
            return { verified: false, reason: `RSA公開鍵の鍵長が不正または上限 (${MAX_RSA_MODULUS_BYTES * 8}ビット) を超えています` };
        }
        
        // JWK 形式に変換して公開鍵を生成
        const publicKeyObj = crypto.createPublicKey({
            key: { kty: 'RSA', n: modulus.toString('base64url'), e: exponent.toString('base64url') },
            format: 'jwk'
        });
        
        // Node.js crypto.createVerify を使用して署名を検証
        const verifier = crypto.createVerify(keyType.toUpperCase());
        verifier.update(messageBuffer);
        
        const verified = verifier.verify(publicKeyObj, signatureBuffer);
        
        return { 
            verified, 
            reason: verified ? '' : `RSA署名検証に失敗しました。`
        };
    } catch (err) {
        return { verified: false, reason: `RSA署名検証でエラーが発生しました。: ${err.message}` };
    }
}

// --- ヘルパー関数: ECDSA署名の検証 ---
function verifyECDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm) {
    try {
        let curveName = '';
        let hashAlgo = '';
        let coordLen = 0;
        switch (algorithm) {
            case 13: // ECDSAP256SHA256
                curveName = 'P-256';
                hashAlgo = 'sha256';
                coordLen = 32;
                break;
            case 14: // ECDSAP384SHA384
                curveName = 'P-384';
                hashAlgo = 'sha384';
                coordLen = 48;
                break;
            default:
                return { verified: false, reason: `未対応のECDSAアルゴリズム [${algorithm}]` };
        }
        
        // DNSKEY の生の座標 (X||Y) を JWK 形式に変換して公開鍵を生成
        const x = publicKeyBuffer.subarray(0, coordLen);
        const y = publicKeyBuffer.subarray(coordLen, coordLen * 2);
        const publicKey = crypto.createPublicKey({
            key: { kty: 'EC', crv: curveName, x: x.toString('base64url'), y: y.toString('base64url') },
            format: 'jwk'
        });
        
        const verifier = crypto.createVerify(hashAlgo.toUpperCase());
        verifier.update(messageBuffer);
        
        // DNSSECの署名はr||sの固定長(IEEE P1363)形式のため、そのまま検証可能
        const verified = verifier.verify({ key: publicKey, dsaEncoding: 'ieee-p1363' }, signatureBuffer);
        
        return { 
            verified, 
            reason: verified ? '' : `ECDSA署名検証に失敗しました。`
        };
    } catch (err) {
        return { verified: false, reason: `ECDSA署名検証でエラーが発生しました。: ${err.message}` };
    }
}

// --- ヘルパー関数: EdDSA署名の検証 ---
function verifyEdDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm) {
    try {
        let crvName = '';
        switch (algorithm) {
            case 15: // ED25519
                crvName = 'Ed25519';
                break;
            case 16: // ED448
                crvName = 'Ed448';
                break;
            default:
                return { verified: false, reason: `未対応のEdDSAアルゴリズム [${algorithm}]` };
        }
        
        // DNSKEY の生の公開鍵バイト列を JWK (OKP) 形式に変換して公開鍵を生成
        const publicKey = crypto.createPublicKey({
            key: { kty: 'OKP', crv: crvName, x: publicKeyBuffer.toString('base64url') },
            format: 'jwk'
        });
        
        // EdDSAは事前ハッシュを行わないため、createVerifyではなくワンショットAPIを使用する
        const verified = crypto.verify(null, messageBuffer, publicKey, signatureBuffer);
        
        return { 
            verified, 
            reason: verified ? '' : `EdDSA署名検証に失敗しました。`
        };
    } catch (err) {
        return { verified: false, reason: `EdDSA署名検証でエラーが発生しました。: ${err.message}` };
    }
}

// --- ヘルパー関数: ML-DSA-44署名の検証 ---
function verifyMLDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm) {
    if (algorithm !== 18) {
        return { verified: false, reason: `未対応のML-DSAアルゴリズム [${algorithm}]` };
    }

    try {
        const verified = ml_dsa44.verify(signatureBuffer, messageBuffer, publicKeyBuffer);
        return {
            verified,
            reason: verified ? '' : 'ML-DSA-44署名検証に失敗しました。'
        };
    } catch (err) {
        return { verified: false, reason: `ML-DSA-44署名検証でエラーが発生しました。: ${err.message}` };
    }
}

function readMtlUint64(buffer, offset) {
    return buffer.readBigUInt64BE(offset);
}

function parseMtlCondensedSignature(signature) {
    if (!Buffer.isBuffer(signature) || signature.length < MTL_CONDENSED_HEADER_LENGTH) {
        throw new Error('MTL condensed signature is truncated');
    }
    if (signature.readUInt16BE(0) !== 0) throw new Error('MTL condensed signature has unsupported flags');
    const siblingCount = signature.readUInt16BE(MTL_CONDENSED_HEADER_LENGTH - 2);
    if (siblingCount > MAX_MTL_AUTHENTICATION_PATH_LENGTH) {
        throw new Error('MTL authentication path is too long');
    }
    const end = MTL_CONDENSED_HEADER_LENGTH + siblingCount * 16;
    if (signature.length < end) throw new Error('MTL sibling hashes are truncated');
    const leafIndex = readMtlUint64(signature, 50);
    const rungLeft = readMtlUint64(signature, 58);
    const rungRight = readMtlUint64(signature, 66);
    if (leafIndex < rungLeft || leafIndex > rungRight || rungLeft > rungRight) {
        throw new Error('MTL target rung does not contain its leaf');
    }
    return {
        sid: signature.subarray(2, 34),
        randomizer: signature.subarray(34, 50),
        leafIndex,
        rungLeft,
        rungRight,
        siblingCount,
        siblingHashes: Array.from({ length: siblingCount }, (_, index) =>
            signature.subarray(MTL_CONDENSED_HEADER_LENGTH + index * 16, MTL_CONDENSED_HEADER_LENGTH + (index + 1) * 16)),
        end
    };
}

function parseMtlSignedLadder(signature, offset, expectedSid) {
    if (signature.length < offset + MTL_SIGNED_LADDER_HEADER_LENGTH + 2) throw new Error('MTL signed ladder is truncated');
    const flags = signature.readUInt16BE(offset);
    const sid = signature.subarray(offset + 2, offset + 34);
    const rungCount = signature.readUInt16BE(offset + 34);
    if (flags !== 0) throw new Error('MTL signed ladder has unsupported flags');
    if (!sid.equals(expectedSid)) throw new Error('MTL condensed signature and ladder SIDs differ');
    if (rungCount === 0) throw new Error('MTL signed ladder has no rungs');
    const signatureLengthOffset = offset + MTL_SIGNED_LADDER_HEADER_LENGTH + rungCount * 32;
    if (!Number.isSafeInteger(signatureLengthOffset) || signature.length < signatureLengthOffset + 4) {
        throw new Error('MTL rung data is truncated');
    }
    const signedLength = signatureLengthOffset - offset;
    const signatureLength = signature.readUInt32BE(signatureLengthOffset);
    const signatureOffset = signatureLengthOffset + 4;
    if (signatureLength !== ML_DSA_44_SIGNATURE_LENGTH || signature.length !== signatureOffset + signatureLength) {
        throw new Error('MTL underlying ML-DSA-44 signature has an invalid length');
    }
    const rungs = [];
    for (let index = 0; index < rungCount; index++) {
        const rungOffset = offset + MTL_SIGNED_LADDER_HEADER_LENGTH + index * 32;
        const left = readMtlUint64(signature, rungOffset);
        const right = readMtlUint64(signature, rungOffset + 8);
        if (left > right) throw new Error('MTL rung has an invalid index range');
        rungs.push({ left, right, hash: signature.subarray(rungOffset + 16, rungOffset + 32) });
    }
    return {
        sid,
        signedData: signature.subarray(offset, offset + signedLength),
        underlyingSignature: signature.subarray(signatureOffset),
        rungs
    };
}

function mtlLeafHash(sid, randomizer, leafIndex, message) {
    const index = Buffer.alloc(8);
    index.writeBigUInt64BE(leafIndex);
    const input = Buffer.concat([sid, randomizer, index, Buffer.from([0]), message]);
    return Buffer.from(cshake128(input, { dkLen: 16, personalization: Buffer.from('MTLLEAF') }));
}

function mtlInternalHash(sid, left, right, leftHash, rightHash) {
    const input = Buffer.alloc(80);
    sid.copy(input, 0);
    input.writeBigUInt64BE(left, 32);
    input.writeBigUInt64BE(right, 40);
    leftHash.copy(input, 48);
    rightHash.copy(input, 64);
    return Buffer.from(cshake128(input, { dkLen: 16, personalization: Buffer.from('MTLINT') }));
}

function verifyMtlAuthenticationPath(condensed, message, ladder) {
    let nodeLeft = condensed.leafIndex;
    let nodeRight = condensed.leafIndex;
    let nodeHash = mtlLeafHash(condensed.sid, condensed.randomizer, condensed.leafIndex, message);

    for (const siblingHash of condensed.siblingHashes) {
        const span = nodeRight - nodeLeft + 1n;
        const parentSpan = span * 2n;
        let siblingLeft;
        let siblingRight;
        let leftHash;
        let rightHash;
        if ((nodeLeft - condensed.rungLeft) % parentSpan === 0n) {
            siblingLeft = nodeRight + 1n;
            siblingRight = siblingLeft + span - 1n;
            leftHash = nodeHash;
            rightHash = siblingHash;
        } else {
            siblingLeft = nodeLeft - span;
            siblingRight = nodeLeft - 1n;
            leftHash = siblingHash;
            rightHash = nodeHash;
        }
        if (siblingLeft < condensed.rungLeft || siblingRight > condensed.rungRight) {
            throw new Error('MTL authentication path extends outside the target rung');
        }
        const parentLeft = siblingLeft < nodeLeft ? siblingLeft : nodeLeft;
        const parentRight = siblingRight > nodeRight ? siblingRight : nodeRight;
        nodeHash = mtlInternalHash(condensed.sid, parentLeft, parentRight, leftHash, rightHash);
        nodeLeft = parentLeft;
        nodeRight = parentRight;
    }

    if (nodeLeft !== condensed.rungLeft || nodeRight !== condensed.rungRight) {
        throw new Error('MTL authentication path does not reach the target rung');
    }
    const rung = ladder.rungs.find(candidate =>
        candidate.left === condensed.rungLeft && candidate.right === condensed.rungRight);
    if (!rung || !nodeHash.equals(rung.hash)) throw new Error('MTL authentication path does not match the signed rung');
}

function verifyMTLMLDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm, candidates = []) {
    if (algorithm !== 19) {
        return { verified: false, reason: `未対応のMTL-ML-DSAアルゴリズム [${algorithm}]` };
    }
    try {
        if (!Buffer.isBuffer(publicKeyBuffer) || publicKeyBuffer.length !== ML_DSA_44_PUBLIC_KEY_LENGTH) {
            throw new Error('DNSKEY public key has an invalid ML-DSA-44 length');
        }
        if (!Buffer.isBuffer(signatureBuffer)) throw new Error('RRSIG signature is missing');
        const condensed = parseMtlCondensedSignature(signatureBuffer);
        const rungWidth = condensed.rungRight - condensed.rungLeft + 1n;
        if ((rungWidth & (rungWidth - 1n)) !== 0n) {
            throw new Error('MTL target rung is not a perfect binary tree');
        }
        let expectedPathLength = 0;
        for (let width = rungWidth; width > 1n; width >>= 1n) expectedPathLength++;
        if (condensed.siblingCount !== expectedPathLength) {
            throw new Error('MTL authentication path length does not match the target rung');
        }
        const hasSignedLadder = signatureBuffer.length > condensed.end;
        const signatureCandidates = hasSignedLadder
            ? [signatureBuffer]
            : candidates.filter(Buffer.isBuffer).slice(0, MAX_MTL_LADDER_CANDIDATES);
        let candidateFailure = '';
        for (const candidate of signatureCandidates) {
            try {
                const candidateCondensed = parseMtlCondensedSignature(candidate);
                if (candidate.length === candidateCondensed.end) continue;
                if (!candidateCondensed.sid.equals(condensed.sid)) continue;
                const ladder = parseMtlSignedLadder(candidate, candidateCondensed.end, candidateCondensed.sid);
                if (!ladder.rungs.some(rung =>
                    rung.left === candidateCondensed.rungLeft && rung.right === candidateCondensed.rungRight)) {
                    throw new Error('MTL full signature does not contain its target rung');
                }
                if (!ladder.rungs.some(rung => rung.left === condensed.rungLeft && rung.right === condensed.rungRight)) continue;
                verifyMtlAuthenticationPath(condensed, messageBuffer, ladder);
                if (!ml_dsa44.verify(ladder.underlyingSignature, ladder.signedData, publicKeyBuffer)) {
                    throw new Error('MTL-ML-DSA-44 signed ladder signature verification failed');
                }
                return { verified: true, reason: '' };
            } catch (error) {
                candidateFailure = error.message;
            }
        }
        throw new Error(candidateFailure || 'No matching signed MTL ladder was found');
    } catch (error) {
        return { verified: false, reason: `MTL-ML-DSA-44署名検証に失敗しました: ${error.message}` };
    }
}

// --- ヘルパー関数: ドメイン名を DNSワイヤーフォーマットに変換 (正規化・非圧縮) ---
function encodeDomainNameCanonical(domain) {
    const labels = domain.replace(/\.$/, '').toLowerCase().split('.');
    const chunks = [];
    for (const label of labels) {
        if (!label) continue;
        chunks.push(Buffer.from([label.length]), Buffer.from(label, 'ascii'));
    }
    chunks.push(Buffer.from([0x00]));
    return Buffer.concat(chunks);
}

// --- ヘルパー関数: DNSKEYレコードから公開鍵バイト列を取得 ---
function getDnskeyRawKey(dnskeyData) {
    return dnskeyData.key || dnskeyData.publicKey;
}

// --- ヘルパー関数: DNSKEY の完全な RDATA (Flags+Protocol+Algorithm+公開鍵) を復元 (RFC 4034) ---
function buildDnskeyFullRdata(dnskeyData) {
    const headerBuf = Buffer.alloc(4);
    headerBuf.writeUInt16BE(dnskeyData.flags, 0);
    headerBuf.writeUInt8(3, 2); // dns-packet では DNSKEY の Protocol は 3 固定
    headerBuf.writeUInt8(dnskeyData.algorithm, 3);
    return Buffer.concat([headerBuf, getDnskeyRawKey(dnskeyData)]);
}

function dsSummary(data) {
    return { keyTag: data.keyTag, algorithm: data.algorithm, digestType: data.digestType, digest: Buffer.from(data.digest).toString('hex').toLowerCase() };
}

function compareProposedDs(proposals, parentDs) {
    const fingerprint = record => `${record.keyTag}/${record.algorithm}/${record.digestType}/${record.digest}`;
    const parent = new Set(parentDs.map(fingerprint));
    const proposed = new Set(proposals.map(fingerprint));
    return {
        status: proposed.size === 0 ? 'absent' : proposed.size === parent.size && [...proposed].every(value => parent.has(value)) ? 'match' : 'different',
        proposed: proposals,
        toAdd: proposals.filter(record => !parent.has(fingerprint(record))),
        toRemove: parentDs.filter(record => !proposed.has(fingerprint(record)))
    };
}

async function diagnoseDsProposals(zoneApex, parentDsInfo, childIp, options = {}) {
    const parentDsKnown = Boolean(parentDsInfo && parentDsInfo.rcode === 'NOERROR');
    const result = { parentDs: [], parentDsKnown, cds: null, cdnskey: null, notes: [] };
    if (!parentDsKnown) {
        result.notes.push('親側DSを確認できないため、提案との差分は判定できません。');
    } else {
        result.parentDs = parentDsInfo.resourceRecords.filter(record => normalizeDomainName(record.name) === normalizeDomainName(zoneApex)).map(record => dsSummary(record.data));
    }
    const [cdsResponse, cdnskeyResponse] = await Promise.allSettled([
        getResourceRecord(zoneApex, childIp, 'CDS', options),
        getResourceRecord(zoneApex, childIp, 'CDNSKEY', options)
    ]);
    for (const [type, response] of [['cds', cdsResponse], ['cdnskey', cdnskeyResponse]]) {
        if (response.status === 'rejected' || response.value.rcode !== 'NOERROR') {
            result[type] = { status: 'error', error: response.status === 'rejected' ? response.reason.message : `応答コード: ${response.value.rcode}` };
            continue;
        }
        try {
            const records = response.value.resourceRecords.filter(record => normalizeDomainName(record.name) === normalizeDomainName(zoneApex));
            const proposals = records.map(record => {
                const raw = record.data;
                if (!Buffer.isBuffer(raw) || raw.length < 5) throw new Error('RDATAが不正です');
                if (type === 'cds') return dsSummary({ keyTag: raw.readUInt16BE(0), algorithm: raw[2], digestType: raw[3], digest: raw.subarray(4) });
                if (raw[2] !== 3) throw new Error('CDNSKEYのProtocolが3ではありません');
                return { flags: raw.readUInt16BE(0), protocol: raw[2], algorithm: raw[3], key: raw.subarray(4) };
            });
            const isDeletion = proposal => type === 'cds'
                ? proposal.keyTag === 0 && proposal.algorithm === 0 && proposal.digestType === 0 && proposal.digest === '00'
                : proposal.flags === 0 && proposal.algorithm === 0 && proposal.key.length === 1 && proposal.key[0] === 0;
            const deletionCount = proposals.filter(isDeletion).length;
            if (deletionCount && deletionCount !== proposals.length) {
                result[type] = { status: 'invalid', error: '削除要求と他のレコードが混在しています' };
            } else if (deletionCount) {
                result[type] = { status: 'delete', proposed: [], toAdd: [], toRemove: result.parentDs };
            } else if (type === 'cds') {
                const comparison = compareProposedDs(proposals, result.parentDs);
                result[type] = parentDsKnown ? comparison : {
                    ...comparison,
                    status: proposals.length ? 'unverified' : 'absent',
                    toAdd: [],
                    toRemove: []
                };
            } else {
                const digestTypes = [2, ...new Set(result.parentDs.map(record => record.digestType).filter(digestType => digestType === 4))];
                const hashes = { 2: 'sha256', 4: 'sha384' };
                const dsRecords = proposals.flatMap(key => digestTypes.map(digestType => ({
                    keyTag: calculateKeyTag(key.algorithm, buildDnskeyFullRdata(key)),
                    algorithm: key.algorithm,
                    digestType,
                    digest: crypto.createHash(hashes[digestType]).update(encodeDomainNameCanonical(zoneApex)).update(buildDnskeyFullRdata(key)).digest('hex')
                })));
                const comparison = compareProposedDs(dsRecords, result.parentDs);
                result[type] = parentDsKnown ? comparison : {
                    ...comparison,
                    status: proposals.length ? 'unverified' : 'absent',
                    toAdd: [],
                    toRemove: []
                };
                result[type].digestTypes = digestTypes;
            }
        } catch (error) {
            result[type] = { status: 'error', error: error.message };
        }
    }
    const requiredDigests = proposal => proposal?.proposed?.filter(record => CONSISTENCY_DIGEST_TYPES.has(record.digestType))
        .map(record => JSON.stringify(record)).sort();
    const cdsProposal = requiredDigests(result.cds);
    const cdnskeyProposal = requiredDigests(result.cdnskey);
    if (['match', 'different', 'delete', 'unverified'].includes(result.cds?.status) && ['match', 'different', 'delete', 'unverified'].includes(result.cdnskey?.status) &&
        ((result.cds.status === 'delete') !== (result.cdnskey.status === 'delete') || JSON.stringify(cdsProposal) !== JSON.stringify(cdnskeyProposal))) {
        result.notes.push('CDSとCDNSKEYの提案が異なる可能性があります。両方の内容を確認してください。');
    }
    if (result.cds?.status === 'absent' && result.cdnskey?.status === 'absent') result.notes.push('子ゾーンからのDS変更提案はありません。');
    if (result.parentDs.some(record => record.digestType === 1) || result.cds?.proposed?.some(record => record.digestType === 1)) {
        result.notes.push('RFC 9904 では SHA-1 を新しい委任 DS に使用できません。CDNSKEY 由来の候補には含めず、CDS に含まれる場合は公開内容として表示しています。');
    }
    if (result.parentDs.some(record => ![1, 2, 4].includes(record.digestType)) && result.cdnskey?.status !== 'absent') {
        result.notes.push('親DSに未対応のDigest Typeがあり、CDNSKEYからの比較には含めていません。');
    }
    return result;
}

async function resolveWithValidatingResolver(name, options = {}) {
    const server = options.server ?? process.env.DNSSEC_VALIDATOR_VALIDATING_RESOLVER;
    if (!server) throw new Error('DNSSEC検証済みローカルリゾルバーが設定されていません');
    if (!/^(?:127\.0\.0\.1(?::\d+)?|::1|\[::1\](?::\d+)?)$/.test(server)) {
        throw new Error('DNSSEC検証済みリゾルバーにはループバックアドレスを指定してください');
    }
    const resolver = new Resolver({ timeout: 2000, tries: 1 });
    resolver.setServers([server]);
    const signal = validationContext.getStore()?.signal;
    if (signal?.aborted) throw new Error('問い合わせを中止しました');
    const abort = () => resolver.cancel();
    signal?.addEventListener('abort', abort, { once: true });
    try {
        const results = await Promise.allSettled(['resolve4', 'resolve6'].map(async method => {
            try {
                return await resolver[method](name);
            } catch (error) {
                if (error.code === 'ENODATA') return [];
                throw error;
            }
        }));
        const addresses = results.filter(result => result.status === 'fulfilled').flatMap(result => result.value);
        const failures = results.filter(result => result.status === 'rejected').map(result => result.reason);
        if (failures.length) {
            const error = new AggregateError(failures, failures.map(failure => failure.message).join('; '));
            error.addresses = addresses;
            throw error;
        }
        return addresses;
    } finally {
        signal?.removeEventListener('abort', abort);
    }
}

async function mapConcurrent(items, limit, callback) {
    const results = new Array(items.length);
    let next = 0;
    await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
        while (next < items.length) {
            const index = next++;
            results[index] = await callback(items[index]);
        }
    }));
    return results;
}

async function getComparisonAddresses(name, options = {}) {
    const errors = [];
    let addresses = [...new Set(getGlueAddresses(options.glue, name))];
    if (net.isIP(name)) return { addresses: [name], errors };
    try {
        const resolveAddresses = options.resolveAddresses || resolveWithValidatingResolver;
        const resolved = await resolveAddresses(name);
        if (!Array.isArray(resolved) || resolved.some(ip => !net.isIP(ip))) throw new Error('不正なアドレス応答です');
        addresses = [...new Set([...addresses, ...resolved])];
    } catch (error) {
        errors.push(error.message);
        addresses = [...new Set([...addresses, ...(error.addresses || [])])];
        if (options.allowFallback) {
            try {
                addresses = [...new Set([...addresses, await getARecord(name, options)])];
            } catch (fallbackError) {
                errors.push(fallbackError.message);
            }
        }
    }
    if (addresses.length > MAX_ADDRESSES_PER_NAMESERVER) {
        errors.push(`アドレス数が上限${MAX_ADDRESSES_PER_NAMESERVER}件を超えました。`);
        addresses = addresses.slice(0, MAX_ADDRESSES_PER_NAMESERVER);
    }
    if (!addresses.length) errors.push('アドレスを取得できませんでした。');
    return { addresses, errors };
}

async function diagnoseProposalConsistency(zoneApex, parentDsInfo, delegation, options = {}) {
    const result = { status: 'incomplete', servers: [], errors: [] };
    if (!delegation.complete || !delegation.nameservers?.length) {
        result.errors.push('親の委任NS一覧を完全に取得できませんでした。');
    }
    const queryUdp = options.queryDirectlyUDP || queryPublicNameserverUDP;
    const allNameservers = [...new Set((delegation.nameservers || []).map(normalizeResolverDnsName))];
    if (allNameservers.length > MAX_NAMESERVERS_PER_ZONE) result.errors.push('委任NS数が上限を超えました。');
    const resolved = await Promise.all(allNameservers.slice(0, MAX_NAMESERVERS_PER_ZONE).map(async name => ({
        name, ...await getComparisonAddresses(name, { ...options, glue: delegation.glue })
    })));
    for (const { name, errors } of resolved) result.errors.push(...errors.map(error => `${name}: ${error}`));
    const targets = resolved.flatMap(({ name, addresses }) => addresses.map(ip => ({ name, ip })));
    result.servers = await mapConcurrent(targets, 8, async ({ name, ip }) => {
            const authoritativeQuery = async (...args) => {
                const response = await queryUdp(...args);
                if (!response.error && (response.flags & dnsPacket.TRUNCATED_RESPONSE)) {
                    return { error: 'TRUNCATED_RESPONSE' };
                }
                if (!response.error && !(response.flags & dnsPacket.AUTHORITATIVE_ANSWER)) {
                    return { error: 'NOT_AUTHORITATIVE' };
                }
                if (!response.error && response.rcode === 'NOERROR' &&
                    !(response.answers || []).some(record => record.type === args[3] && normalizeResolverDnsName(record.name) === normalizeResolverDnsName(zoneApex)) &&
                    !(response.authorities || []).some(record => record.type === 'SOA' && normalizeResolverDnsName(record.name) === normalizeResolverDnsName(zoneApex))) {
                    return { error: 'MISSING_NEGATIVE_SOA' };
                }
                return response;
            };
            const proposal = await diagnoseDsProposals(zoneApex, parentDsInfo, ip, {
                ...options, queryDirectlyUDP: authoritativeQuery
            });
            return { name, ip, cds: proposal.cds, cdnskey: proposal.cdnskey };
    });
    result.servers.sort((a, b) => a.name.localeCompare(b.name) || a.ip.localeCompare(b.ip));
    let different = false;
    for (const type of ['cds', 'cdnskey']) {
        const responses = result.servers.map(server => server[type]);
        if (responses.some(response => !response || response.status === 'error')) {
            result.errors.push(`${type.toUpperCase()}: 一部の応答を取得できませんでした。`);
        }
        if (responses.some(response => response?.status === 'invalid')) different = true;
        const fingerprints = new Set(responses.filter(response => response && !['error', 'invalid'].includes(response.status))
            .map(response => {
                const records = (response.proposed || []).filter(record => CONSISTENCY_DIGEST_TYPES.has(record.digestType));
                return JSON.stringify([response.status === 'delete' ? 'delete' : records.length ? 'update' : 'absent',
                    [...new Set(records.map(record => JSON.stringify(record)))].sort()]);
            }));
        if (fingerprints.size > 1) different = true;
    }
    const typeFingerprints = type => result.servers.map(server => server[type])
        .filter(response => response && !['error', 'invalid'].includes(response.status))
        .map(response => response.status === 'delete' ? 'delete' : JSON.stringify([...new Set((response.proposed || [])
            .filter(record => CONSISTENCY_DIGEST_TYPES.has(record.digestType))
            .map(record => JSON.stringify(record)))].sort()));
    const cdsFingerprints = typeFingerprints('cds');
    const cdnskeyFingerprints = typeFingerprints('cdnskey');
    result.crossTypeDifferent = cdsFingerprints.some(cds => cdnskeyFingerprints.some(cdnskey => cds !== cdnskey));
    if (result.crossTypeDifferent) different = true;
    result.ignoredDigestTypes = [...new Set(result.servers.flatMap(server => (server.cds?.proposed || [])
        .map(record => record.digestType).filter(type => !CONSISTENCY_DIGEST_TYPES.has(type))))].sort((a, b) => a - b);
    result.status = different ? 'inconsistent' : result.errors.length || !result.servers.length ? 'incomplete' : 'consistent';
    return result;
}

// --- ヘルパー関数: RRSIG 署名の検証 (メイン関数) ---
// rrset: 同じ Type Covered を持つ全リソースレコードの配列 (RFC 4034 の署名対象RRset)
function verifyRRSIGSignature(rrset, rrsig, dnskeyRecord, domain) {
    // 1. 署名の有効期限チェック
    const expirationCheck = checkSignatureExpiration(rrsig);
    if (!expirationCheck.valid) {
        return { verified: false, reason: expirationCheck.reason };
    }
    if (!isUsableZoneKey(dnskeyRecord.data)) {
        return { verified: false, reason: 'Zone Keyビットがないか失効 (REVOKE) した鍵は署名検証に使用できません' };
    }
    
    // 2. DNSKEYからKey Tagを計算
    const rawKeyBuf = getDnskeyRawKey(dnskeyRecord.data);
    const fullRdata = buildDnskeyFullRdata(dnskeyRecord.data);
    const calculatedKeyTag = calculateKeyTag(dnskeyRecord.data.algorithm, fullRdata);
    
    // 3. Key Tagの確認
    if (calculatedKeyTag !== rrsig.data.keyTag) {
        return { 
            verified: false, 
            reason: `Key Tag不一致: DNSKEY [${calculatedKeyTag}] vs RRSIG [${rrsig.data.keyTag}]`
        };
    }
    
    // 4. アルゴリズムの確認
    if (dnskeyRecord.data.algorithm !== rrsig.data.algorithm) {
        return { 
            verified: false, 
            reason: `アルゴリズム不一致: DNSKEY [${dnskeyRecord.data.algorithm}] vs RRSIG [${rrsig.data.algorithm}]`
        };
    }
    
    // 5. RRSIG RDATA (署名フィールドを除く) をワイヤーフォーマットで構築 (RFC 4034 3.1.8.1)
    const signerNameBuf = encodeDomainNameCanonical(rrsig.data.signersName || domain);
    const rrsigRdataHeader = Buffer.alloc(18);
    rrsigRdataHeader.writeUInt16BE(dnsTypes.toType(rrsig.data.typeCovered), 0);
    rrsigRdataHeader.writeUInt8(rrsig.data.algorithm, 2);
    rrsigRdataHeader.writeUInt8(rrsig.data.labels, 3);
    rrsigRdataHeader.writeUInt32BE(rrsig.data.originalTTL, 4);
    rrsigRdataHeader.writeUInt32BE(rrsig.data.expiration, 8);
    rrsigRdataHeader.writeUInt32BE(rrsig.data.inception, 12);
    rrsigRdataHeader.writeUInt16BE(rrsig.data.keyTag, 16);
    
    // 6. 署名対象 RRset (全レコード) を RR ワイヤーフォーマットに変換し、正規順序 (RFC 4034 6.3) に並べ替え
    const ownerNameBuf = encodeDomainNameCanonical(domain);
    const typeCoveredNum = dnsTypes.toType(rrsig.data.typeCovered);
    const rdataList = (rrset && rrset.length > 0 ? rrset : [dnskeyRecord])
        .map(r => buildDnskeyFullRdata(r.data))
        .sort(Buffer.compare);
    
    const rrWireBufs = rdataList.map(rdata => {
        const rrHeader = Buffer.alloc(10);
        rrHeader.writeUInt16BE(typeCoveredNum, 0);
        rrHeader.writeUInt16BE(1, 2); // CLASS IN
        rrHeader.writeUInt32BE(rrsig.data.originalTTL, 4);
        rrHeader.writeUInt16BE(rdata.length, 8);
        return Buffer.concat([ownerNameBuf, rrHeader, rdata]);
    });
    
    // 7. メッセージ (署名対象) を構築 = RRSIG_RDATA + 正規順序のRRset
    const messageBuffer = Buffer.concat([rrsigRdataHeader, signerNameBuf, ...rrWireBufs]);
    
    // 8. 公開鍵を抽出
    const publicKeyBuffer = rawKeyBuf;
    if (!publicKeyBuffer) {
        return { verified: false, reason: `DNSKEYから公開鍵を抽出できません` };
    }
    
    // 9. 署名データを取得
    const signatureBuffer = rrsig.data.signature;
    if (!signatureBuffer) {
        return { verified: false, reason: `RRSIGから署名データを抽出できません` };
    }
    
    // 10. アルゴリズムに応じて署名を検証
    const algorithm = dnskeyRecord.data.algorithm;
    let signatureResult;
    
    if (algorithm === 5 || algorithm === 7 || algorithm === 8 || algorithm === 10) {
        // RSA系アルゴリズム
        signatureResult = verifyRSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm);
    } else if (algorithm === 13 || algorithm === 14) {
        // ECDSA系アルゴリズム
        signatureResult = verifyECDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm);
    } else if (algorithm === 15 || algorithm === 16) {
        // EdDSA系アルゴリズム
        signatureResult = verifyEdDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm);
    } else if (algorithm === 18) {
        signatureResult = verifyMLDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm);
    } else if (algorithm === 19) {
        signatureResult = verifyMTLMLDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm, rrsig.mtlSignatureCandidates);
    } else {
        return { verified: false, reason: `未対応の暗号アルゴリズム [${algorithm}]` };
    }
    
    return signatureResult;
}

function buildDsRdata(dsRecord) {
    const digest = Buffer.isBuffer(dsRecord.digest) ? dsRecord.digest : Buffer.from(dsRecord.digest || []);
    const rdata = Buffer.alloc(4 + digest.length);
    rdata.writeUInt16BE(dsRecord.keyTag, 0);
    rdata.writeUInt8(dsRecord.algorithm, 2);
    rdata.writeUInt8(dsRecord.digestType, 3);
    digest.copy(rdata, 4);
    return rdata;
}

// DNAME の所有者名の配下にある名前を、DNAME のターゲット配下の名前へ書き換える (RFC 6672 Section 2.2)
function applyDnameSubstitution(name, owner, target) {
    const normalizedName = normalizeDnsName(name);
    const normalizedOwner = normalizeDnsName(owner);
    if (!normalizedOwner || !normalizedName.endsWith(`.${normalizedOwner}`)) return null;
    const prefix = normalizedName.slice(0, -(normalizedOwner.length + 1));
    const normalizedTarget = normalizeDnsName(target);
    return normalizedTarget ? `${prefix}.${normalizedTarget}` : prefix;
}

// 署名済みの DNAME RRset から書き換え結果を求め、応答に含まれる (署名のない) 合成 CNAME と突き合わせる
function analyzeDnameSynthesis(domain, owner, dnameRecords, cnameRecords) {
    const result = { owner: normalizeDnsName(owner), target: '', synthesizedName: '', cnameMatches: null, synthesisVerified: false, diagnostics: [] };
    if (dnameRecords.length !== 1) {
        result.diagnostics.push(`DNAME RRset は 1 レコードでなければなりません (${dnameRecords.length} 件)。`);
        return result;
    }
    result.target = normalizeDnsName(dnameRecords[0].data);
    const synthesizedName = applyDnameSubstitution(domain, owner, result.target);
    if (synthesizedName === null) {
        result.diagnostics.push(`入力名は DNAME の所有者名 [${result.owner}] の配下ではありません。`);
        return result;
    }
    result.synthesizedName = synthesizedName;
    if (synthesizedName.length > MAX_DOMAIN_LENGTH) {
        result.diagnostics.push('DNAME による書き換え後の名前が長すぎます (YXDOMAIN)。');
        return result;
    }
    if (cnameRecords.length > 0) {
        result.cnameMatches = cnameRecords.length === 1 && normalizeDnsName(cnameRecords[0].data) === synthesizedName;
        if (!result.cnameMatches) {
            result.diagnostics.push(`応答の CNAME [${cnameRecords.map(record => normalizeDnsName(record.data)).join(', ')}] が DNAME からの合成結果 [${synthesizedName}] と一致しません。`);
        }
    }
    result.synthesisVerified = result.cnameMatches !== false;
    return result;
}

function createRecordValidation(recordType = 'A') {
    return { recordType, queried: true, recordsFound: false, signatures: [], trustChain: { dsMatchedKskKeyTags: [], dnskeyRrsetSignatures: [] } };
}

function createARecordValidation() {
    return createRecordValidation('A');
}

function isValidationSuccessful(diagram) {
    const checks = diagram && diagram.checks;
    if (!checks || !checks.dsSignature || !checks.dnskeySignature || !checks.dsKeyMatch) {
        return false;
    }

    const aRecordValidation = diagram.child && diagram.child.aRecordValidation;
    if (!aRecordValidation || !aRecordValidation.queried || aRecordValidation.error) {
        return false;
    }
    if (aRecordValidation.dname && aRecordValidation.dname.synthesisVerified !== true) {
        return false;
    }
    if (aRecordValidation.cname && aRecordValidation.cname.valid !== true) {
        return false;
    }
    if (aRecordValidation.recordsFound) {
        return aRecordValidation.signatures.some(signature => signature.trustChainVerified === true);
    }
    return Boolean(aRecordValidation.denialProof && aRecordValidation.denialProof.verified === true);
}

function classifyValidationResult(diagram, timedOut = false) {
    const checks = diagram && diagram.checks || {};
    const parent = diagram && diagram.parent || {};
    const child = diagram && diagram.child || {};
    const aRecordValidation = child.aRecordValidation;
    if (timedOut) return { status: 'indeterminate', statusLabel: '判定不能（タイムアウト）', nextChecks: ['権威サーバーへの疎通を確認し、時間をおいて再試行してください。'] };
    if (parent.dsAbsenceProof && parent.dsAbsenceProof.verified === true) {
        return { status: 'insecure', statusLabel: 'Insecure（未署名の委任）', nextChecks: ['親側のNSEC/NSEC3不在証明を検証しました。DNSSECを使う場合は、子ゾーンのDNSKEY/RRSIGを整えて親にDSを登録してください。', '未署名運用が意図したものか、ドメイン管理者に確認してください。'] };
    }
    if (parent.dsAbsenceProof && parent.dsAbsenceProof.invalid && parent.dsAbsenceProof.signaturesVerified) {
        return { status: 'bogus', statusLabel: 'Bogus（DS不在証明の不整合）', nextChecks: ['親ゾーンのNSEC3 Opt-Outのカバー範囲を確認してください。対象名のハッシュは範囲の終端（Next）には含まれません。', '親ゾーンのNSEC3を再生成・署名し、各権威サーバーへ反映してください。'] };
    }
    if (!parent.ds || parent.ds.length === 0) {
        return { status: 'indeterminate', statusLabel: '判定不能（DS不在を確認できません）', nextChecks: ['親側のNSEC/NSEC3不在証明とそのRRSIGが取得・検証できるか確認してください。', '親の権威サーバーへの疎通を確認して再試行してください。'] };
    }
    const dname = aRecordValidation && aRecordValidation.dname;
    const cname = aRecordValidation && aRecordValidation.cname;
    if (isValidationSuccessful(diagram)) {
        // CNAME レコード自体の検証を選んだ場合は通常の成功として扱う
        if (cname && aRecordValidation.recordType !== 'CNAME') {
            return { status: 'secure', statusLabel: 'Secure（CNAMEを検証）', nextChecks: [`CNAME の参照先 [${cname.target}] の ${aRecordValidation.recordType} レコードは、その名前で改めて検証してください。`] };
        }
        if (dname) {
            return { status: 'secure', statusLabel: 'Secure（DNAMEによる書き換えを検証）', nextChecks: [`書き換え先の名前 [${dname.synthesizedName}] は別のゾーンに属するため、その名前で改めて検証してください。`] };
        }
        return { status: 'secure', statusLabel: 'Secure（検証成功）', nextChecks: ['追加確認は不要です。'] };
    }
    if (dname && dname.cnameMatches === false && aRecordValidation.signatures.some(signature => signature.trustChainVerified === true)) {
        return { status: 'bogus', statusLabel: 'Bogus（DNAMEと合成CNAMEの不一致）', nextChecks: ['権威サーバーが返す CNAME が、署名済みの DNAME から合成した名前と一致しているか確認してください。'] };
    }
    if (cname && cname.valid !== true && aRecordValidation.signatures.some(signature => signature.trustChainVerified === true)) {
        return { status: 'indeterminate', statusLabel: '判定不能（CNAME RRsetが不正）', nextChecks: ['CNAME RRset が 1 レコードであることを確認してください。'] };
    }
    if (dname && dname.synthesisVerified !== true && aRecordValidation.signatures.some(signature => signature.trustChainVerified === true)) {
        return { status: 'indeterminate', statusLabel: '判定不能（DNAMEによる書き換え不可）', nextChecks: ['DNAME RRset が 1 レコードであること、書き換え後の名前が長さの上限に収まることを確認してください。'] };
    }
    if (aRecordValidation && aRecordValidation.error) {
        return { status: 'indeterminate', statusLabel: '判定不能（検証データ不足）', nextChecks: ['権威サーバーへの疎通と応答を確認し、時間をおいて再試行してください。'] };
    }
    if (!child.dnskey || child.dnskey.length === 0) {
        return { status: 'indeterminate', statusLabel: '判定不能（子DNSKEY未取得）', nextChecks: ['子ゾーンの権威サーバーとDNSKEY応答を確認してください。'] };
    }
    if (checks.dsKeyMatch === false || (parent.rrsig && parent.rrsig.length === 0) || (parent.dnskey && parent.dnskey.length > 0 && parent.rrsig && parent.rrsig.some(signature => signature.verified === false)) || (checks.dnskeySignature === false && child.rrsig && child.rrsig.some(signature => signature.verified === false)) || (aRecordValidation && ((aRecordValidation.recordsFound && (aRecordValidation.signatures || []).some(signature => signature.trustChainVerified !== true)) || (!aRecordValidation.recordsFound && aRecordValidation.denialProof && aRecordValidation.denialProof.verified !== true)))) {
        return { status: 'bogus', statusLabel: 'Bogus（DNSSEC検証失敗）', nextChecks: ['親のDSと子のKSK/DNSKEYのKey Tag・アルゴリズム・Digestを照合してください。', 'DNSKEY RRsetおよび対象レコードのRRSIGの有効期間・署名鍵・不在証明を確認してください。', '鍵更新後であれば、親のDS更新と各権威サーバーへの反映状況を確認してください。'] };
    }
    return { status: 'indeterminate', statusLabel: '判定不能（検証情報不足）', nextChecks: ['親子の権威サーバーから必要なRRset・RRSIGを取得できるか確認して再試行してください。'] };
}
        
function verifyDSSignature(dsRecords, rrsig, dnskeyRecord, zoneName) {
    const expirationCheck = checkSignatureExpiration(rrsig);
    if (!expirationCheck.valid) {
        return { verified: false, reason: expirationCheck.reason };
    }
    if (!isUsableZoneKey(dnskeyRecord.data)) {
        return { verified: false, reason: 'Zone Keyビットがないか失効 (REVOKE) した親DNSKEYはDS署名の検証に使用できません' };
    }

    const fullRdata = buildDnskeyFullRdata(dnskeyRecord.data);
    const calculatedKeyTag = calculateKeyTag(dnskeyRecord.data.algorithm, fullRdata);
    if (calculatedKeyTag !== rrsig.data.keyTag) {
        return {
            verified: false,
            reason: `DS RRSIG Key Tag不一致: DNSKEY [${calculatedKeyTag}] vs RRSIG [${rrsig.data.keyTag}]`
        };
    }

    if (dnskeyRecord.data.algorithm !== rrsig.data.algorithm) {
        return {
            verified: false,
            reason: `DS RRSIGアルゴリズム不一致: DNSKEY[${dnskeyRecord.data.algorithm}] vs RRSIG[${rrsig.data.algorithm}]`
        };
    }

    const signerNameBuf = encodeDomainNameCanonical(rrsig.data.signersName || zoneName);
    const rrsigRdataHeader = Buffer.alloc(18);
    rrsigRdataHeader.writeUInt16BE(dnsTypes.toType(rrsig.data.typeCovered), 0);
    rrsigRdataHeader.writeUInt8(rrsig.data.algorithm, 2);
    rrsigRdataHeader.writeUInt8(rrsig.data.labels, 3);
    rrsigRdataHeader.writeUInt32BE(rrsig.data.originalTTL, 4);
    rrsigRdataHeader.writeUInt32BE(rrsig.data.expiration, 8);
    rrsigRdataHeader.writeUInt32BE(rrsig.data.inception, 12);
    rrsigRdataHeader.writeUInt16BE(rrsig.data.keyTag, 16);

    const ownerNameBuf = encodeDomainNameCanonical(zoneName);
    const typeCoveredNum = dnsTypes.toType(rrsig.data.typeCovered);
    const rrWireBufs = (dsRecords || [])
        .map(record => {
            const rdata = buildDsRdata(record.data);
            const rrHeader = Buffer.alloc(10);
            rrHeader.writeUInt16BE(typeCoveredNum, 0);
            rrHeader.writeUInt16BE(1, 2);
            rrHeader.writeUInt32BE(rrsig.data.originalTTL, 4);
            rrHeader.writeUInt16BE(rdata.length, 8);
            return Buffer.concat([ownerNameBuf, rrHeader, rdata]);
        })
        .sort(Buffer.compare);

    const messageBuffer = Buffer.concat([rrsigRdataHeader, signerNameBuf, ...rrWireBufs]);
    const signatureBuffer = rrsig.data.signature;
    if (!signatureBuffer) {
        return { verified: false, reason: `DS RRSIGから署名データを抽出できません` };
    }

    const publicKeyBuffer = getDnskeyRawKey(dnskeyRecord.data);
    if (!publicKeyBuffer) {
        return { verified: false, reason: `親DNSKEYから公開鍵を抽出できません` };
    }

    const algorithm = dnskeyRecord.data.algorithm;
    let signatureResult;

    if (algorithm === 5 || algorithm === 7 || algorithm === 8 || algorithm === 10) {
        signatureResult = verifyRSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm);
    } else if (algorithm === 13 || algorithm === 14) {
        signatureResult = verifyECDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm);
    } else if (algorithm === 15 || algorithm === 16) {
        signatureResult = verifyEdDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm);
    } else if (algorithm === 18) {
        signatureResult = verifyMLDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm);
    } else if (algorithm === 19) {
        signatureResult = verifyMTLMLDSASignature(publicKeyBuffer, signatureBuffer, messageBuffer, algorithm, rrsig.mtlSignatureCandidates);
    } else {
        return { verified: false, reason: `未対応の暗号アルゴリズム [${algorithm}]` };
    }

    return signatureResult;
}

// --- ヘルパー関数: アルゴリズムごとの特性を考慮した正確な Key Tag 計算 ---
function calculateKeyTag(algorithm, fullRdata) {
    // 1. アルゴリズム 1 (RSAMD5) の場合
    if (algorithm === 1) {
        if (fullRdata.length < 4) return 0;
        return fullRdata.readUInt16BE(fullRdata.length - 3);
    }

    // 2. RFC 4034 Appendix B. Key Tag Calculation (RSAMD5以外は全アルゴリズム共通・ビッグエンディアン)
    let ac = 0;
    for (let i = 0; i < fullRdata.length; i += 2) {
        let val = 0;
        if (i + 1 < fullRdata.length) {
            val = fullRdata.readUInt16BE(i);
        } else {
            val = fullRdata.readUInt8(i) << 8;
        }
        ac += val;
    }
    ac = (ac + (ac >> 16)) & 0xFFFF;
    return ac;
}

// --- メインの検証関数 (RSASHA256完全対応版) ---
function verifyDnskeyWithDs(domain, dnskeyData, dsRecord) {
    const dnskeyAlgos = {
        1: 'RSAMD5 (非推奨)', 5: 'RSASHA1 (署名用途で非推奨)', 7: 'RSASHA1-NSEC3-SHA1 (署名用途で非推奨)',
        8: 'RSASHA256', 10: 'RSASHA512', 13: 'ECDSAP256SHA256', 14: 'ECDSAP384SHA384',
        15: 'ED25519', 16: 'ED448', 18: 'ML-DSA-44'
    };
    const dsDigestTypes = { 1: 'SHA-1', 2: 'SHA-256', 4: 'SHA-384' };

    const keyAlgoName = dnskeyAlgos[dnskeyData.algorithm] || `Unknown (${dnskeyData.algorithm})`;
    const dsDigestName = dsDigestTypes[dsRecord.digestType] || `Unknown (${dsRecord.digestType})`;

    let algoName = '';
    switch (dsRecord.digestType) {
        case 1: algoName = 'sha1'; break;
        case 2: algoName = 'sha256'; break;
        case 4: algoName = 'sha384'; break;
        default:
            return { match: false, keyTag: null, reason: `未対応のDigest Type [${dsRecord.digestType}]` };
    }

    // 1. ドメイン名をワイヤーフォーマットに変換
    const nameBuf = encodeDomainNameCanonical(domain);

    // 2. DNSKEY データバッファの取得
    const rawKeyBuf = getDnskeyRawKey(dnskeyData);
    if (!rawKeyBuf) {
        return { match: false, keyTag: null, reason: `DNSKEY のデータが取得できません。` };
    }

    // 3. 正確に復元された RDATA で Key Tag を計算 (RFC 4034)
    const fullRdata = buildDnskeyFullRdata(dnskeyData);
    const ac = calculateKeyTag(dnskeyData.algorithm, fullRdata);

    // 4. ハッシュの計算 (Name + RDATA)
    const calculatedDigest = crypto.createHash(algoName).update(nameBuf).update(fullRdata).digest('hex').toLowerCase();
    const targetDigest = dsRecord.digest.toString('hex').toLowerCase();

    // 5. 突合チェック
    if (ac === dsRecord.keyTag) {
        if (calculatedDigest === targetDigest) {
            let warnings = [];
            if ((dnskeyData.algorithm === 13 || dnskeyData.algorithm === 15) && dsRecord.digestType === 1) {
                warnings.push(`子の鍵は強力な ${keyAlgoName} ですが、親のDSハッシュが古い ${dsDigestName} です。`);
            }
            return { 
                match: true,
                keyTag: ac,
                reason: warnings.length > 0 ? `${warnings.join('\n')}` : '' };
        } else {
            return {
                match: false,
                keyTag: ac,
                reason: `Key Tag[${ac}]は一致しますが、Digestが異なります。\n子の計算ハッシュ値: ${calculatedDigest}\n親の想定ハッシュ値: ${targetDigest}` };
        }
    }

    return { 
        match: false,
        keyTag: ac,
        reason: ''
    };
}

function verifyRecordRrsig(records, rrsig, dnskeyRecord, domain) {
    const expirationCheck = checkSignatureExpiration(rrsig);
    if (!expirationCheck.valid) {
        return { verified: false, reason: expirationCheck.reason };
    }
    if (!isUsableZoneKey(dnskeyRecord.data)) {
        return { verified: false, reason: '' };
    }
    const keyTag = calculateKeyTag(dnskeyRecord.data.algorithm, buildDnskeyFullRdata(dnskeyRecord.data));
    if (keyTag !== rrsig.data.keyTag || dnskeyRecord.data.algorithm !== rrsig.data.algorithm) {
        return { verified: false, reason: '' };
    }

    const rrsigHeader = Buffer.alloc(18);
    const recordType = rrsig.data.typeCovered;
    rrsigHeader.writeUInt16BE(dnsTypes.toType(recordType), 0);
    rrsigHeader.writeUInt8(rrsig.data.algorithm, 2);
    rrsigHeader.writeUInt8(rrsig.data.labels, 3);
    rrsigHeader.writeUInt32BE(rrsig.data.originalTTL, 4);
    rrsigHeader.writeUInt32BE(rrsig.data.expiration, 8);
    rrsigHeader.writeUInt32BE(rrsig.data.inception, 12);
    rrsigHeader.writeUInt16BE(rrsig.data.keyTag, 16);
    const ownerName = encodeDomainNameCanonical(domain);
    // CNAME / DNAME のターゲットは DNSSEC の正規形では小文字にする (RFC 4034 Section 6.2、RFC 6672 Section 5.3.1)
    const canonicalData = record => ['CNAME', 'DNAME'].includes(recordType) ? String(record.data).toLowerCase() : record.data;
    const rdataList = records.map(record => dnsPacket.record(recordType).encode(canonicalData(record)).subarray(2)).sort(Buffer.compare);
    const rrWireRecords = rdataList.map(rdata => {
        const header = Buffer.alloc(10);
        header.writeUInt16BE(dnsTypes.toType(recordType), 0);
        header.writeUInt16BE(1, 2);
        header.writeUInt32BE(rrsig.data.originalTTL, 4);
        header.writeUInt16BE(rdata.length, 8);
        return Buffer.concat([ownerName, header, rdata]);
    });
    const message = Buffer.concat([rrsigHeader, encodeDomainNameCanonical(rrsig.data.signersName || domain), ...rrWireRecords]);
    const signature = rrsig.data.signature;
    const publicKey = getDnskeyRawKey(dnskeyRecord.data);
    if (!signature || !publicKey) {
        return { verified: false, reason: `${recordType}レコード署名の検証データを取得できません` };
    }
    if ([5, 7, 8, 10].includes(dnskeyRecord.data.algorithm)) {
        return verifyRSASignature(publicKey, signature, message, dnskeyRecord.data.algorithm);
    }
    if ([13, 14].includes(dnskeyRecord.data.algorithm)) {
        return verifyECDSASignature(publicKey, signature, message, dnskeyRecord.data.algorithm);
    }
    if ([15, 16].includes(dnskeyRecord.data.algorithm)) {
        return verifyEdDSASignature(publicKey, signature, message, dnskeyRecord.data.algorithm);
    }
    if (dnskeyRecord.data.algorithm === 18) {
        return verifyMLDSASignature(publicKey, signature, message, dnskeyRecord.data.algorithm);
    }
    if (dnskeyRecord.data.algorithm === 19) {
        return verifyMTLMLDSASignature(publicKey, signature, message, dnskeyRecord.data.algorithm, rrsig.mtlSignatureCandidates);
    }
    return { verified: false, reason: `未対応の暗号アルゴリズム [${dnskeyRecord.data.algorithm}]` };
}

function isZoneSigningKey(flags) {
    return (flags & 0x0100) !== 0;
}

function verifyDenialRecordRrsig(record, rrsig, dnskeyRecord) {
    const expirationCheck = checkSignatureExpiration(rrsig);
    if (!expirationCheck.valid) {
        return { verified: false, reason: expirationCheck.reason };
    }
    if (!isUsableZoneKey(dnskeyRecord.data)) {
        return { verified: false, reason: '' };
    }
    const keyTag = calculateKeyTag(dnskeyRecord.data.algorithm, buildDnskeyFullRdata(dnskeyRecord.data));
    if (keyTag !== rrsig.data.keyTag || dnskeyRecord.data.algorithm !== rrsig.data.algorithm) {
        return { verified: false, reason: '' };
    }

    const typeCovered = rrsig.data.typeCovered;
    const rrsigHeader = Buffer.alloc(18);
    rrsigHeader.writeUInt16BE(dnsTypes.toType(typeCovered), 0);
    rrsigHeader.writeUInt8(rrsig.data.algorithm, 2);
    rrsigHeader.writeUInt8(rrsig.data.labels, 3);
    rrsigHeader.writeUInt32BE(rrsig.data.originalTTL, 4);
    rrsigHeader.writeUInt32BE(rrsig.data.expiration, 8);
    rrsigHeader.writeUInt32BE(rrsig.data.inception, 12);
    rrsigHeader.writeUInt16BE(rrsig.data.keyTag, 16);
    const rdata = dnsPacket.record(typeCovered).encode(record.data).subarray(2);
    const recordHeader = Buffer.alloc(10);
    recordHeader.writeUInt16BE(dnsTypes.toType(typeCovered), 0);
    recordHeader.writeUInt16BE(1, 2);
    recordHeader.writeUInt32BE(rrsig.data.originalTTL, 4);
    recordHeader.writeUInt16BE(rdata.length, 8);
    const message = Buffer.concat([rrsigHeader, encodeDomainNameCanonical(rrsig.data.signersName || record.name), encodeDomainNameCanonical(record.name), recordHeader, rdata]);
    const signature = rrsig.data.signature;
    const publicKey = getDnskeyRawKey(dnskeyRecord.data);
    if (!signature || !publicKey) {
        return { verified: false, reason: '不在証明の署名データを取得できません' };
    }
    if ([5, 7, 8, 10].includes(dnskeyRecord.data.algorithm)) {
        return verifyRSASignature(publicKey, signature, message, dnskeyRecord.data.algorithm);
    }
    if ([13, 14].includes(dnskeyRecord.data.algorithm)) {
        return verifyECDSASignature(publicKey, signature, message, dnskeyRecord.data.algorithm);
    }
    if ([15, 16].includes(dnskeyRecord.data.algorithm)) {
        return verifyEdDSASignature(publicKey, signature, message, dnskeyRecord.data.algorithm);
    }
    if (dnskeyRecord.data.algorithm === 18) {
        return verifyMLDSASignature(publicKey, signature, message, dnskeyRecord.data.algorithm);
    }
    if (dnskeyRecord.data.algorithm === 19) {
        return verifyMTLMLDSASignature(publicKey, signature, message, dnskeyRecord.data.algorithm, rrsig.mtlSignatureCandidates);
    }
    return { verified: false, reason: `未対応の暗号アルゴリズム [${dnskeyRecord.data.algorithm}]` };
}

function normalizeDnsName(name) {
    return (name || '').toLowerCase().replace(/\.$/, '');
}

function compareDnsNames(left, right) {
    const leftLabels = normalizeDnsName(left).split('.').reverse();
    const rightLabels = normalizeDnsName(right).split('.').reverse();
    for (let index = 0; index < Math.min(leftLabels.length, rightLabels.length); index++) {
        if (leftLabels[index] < rightLabels[index]) return -1;
        if (leftLabels[index] > rightLabels[index]) return 1;
    }
    return leftLabels.length - rightLabels.length;
}

function valueIsCovered(target, start, end) {
    if (start < end) return target > start && target < end;
    if (start > end) return target > start || target < end;
    return target !== start;
}

function dnsNameIsCovered(target, start, end) {
    const startToEnd = compareDnsNames(start, end);
    const targetToStart = compareDnsNames(target, start);
    const targetToEnd = compareDnsNames(target, end);
    if (startToEnd < 0) return targetToStart > 0 && targetToEnd < 0;
    if (startToEnd > 0) return targetToStart > 0 || targetToEnd < 0;
    return targetToStart !== 0;
}

function nsec3Hash(domain, salt, iterations) {
    if (!Number.isInteger(iterations) || iterations < 0 || iterations > MAX_NSEC3_ITERATIONS) {
        throw new RangeError(`NSEC3の反復回数 [${iterations}] は上限 ${MAX_NSEC3_ITERATIONS} を超えています`);
    }
    let hash = crypto.createHash('sha1').update(encodeDomainNameCanonical(domain)).update(salt).digest();
    for (let index = 0; index < iterations; index++) {
        hash = crypto.createHash('sha1').update(hash).update(salt).digest();
    }
    return hash;
}

class Nsec3ComputationLimitError extends Error {}

// 同じ (名前, salt, 反復回数) のハッシュは一度だけ計算し、1回の解析で計算する回数にも上限を設ける
function createNsec3Hasher(limit = MAX_NSEC3_HASH_COMPUTATIONS) {
    const cache = new Map();
    let remaining = limit;
    return (name, salt, iterations) => {
        const key = `${iterations}|${Buffer.from(salt || []).toString('hex')}|${normalizeDnsName(name)}`;
        if (cache.has(key)) return cache.get(key);
        if (remaining <= 0) {
            throw new Nsec3ComputationLimitError(`NSEC3ハッシュの計算回数が上限 (${limit}回) に達したため、不在証明の解析を打ち切りました`);
        }
        remaining--;
        const value = toBase32Hex(nsec3Hash(name, salt, iterations));
        cache.set(key, value);
        return value;
    };
}

function isSupportedNsec3(record) {
    return record.type === 'NSEC3' && record.data && record.data.algorithm === 1 &&
        Number.isInteger(record.data.iterations) && record.data.iterations <= MAX_NSEC3_ITERATIONS;
}

function prepareDenialRecords(denialRecords, diagnostics) {
    const allRecords = denialRecords || [];
    const records = allRecords.slice(0, MAX_DENIAL_RECORDS);
    if (allRecords.length > records.length) {
        diagnostics.push(`NSEC/NSEC3レコードが多すぎるため、先頭の${MAX_DENIAL_RECORDS}件のみ解析しました`);
    }
    const excessive = records.filter(record => record.type === 'NSEC3' && record.data && !(record.data.iterations <= MAX_NSEC3_ITERATIONS));
    if (excessive.length > 0) {
        diagnostics.push(`RFC 9276 に従い、反復回数が上限 (${MAX_NSEC3_ITERATIONS}) を超える NSEC3 ${excessive.length}件は不在証明に使用しません`);
    }
    return records;
}

function toBase32Hex(buffer) {
    const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUV';
    let bits = 0;
    let value = 0;
    let result = '';
    for (const byte of buffer) {
        value = (value << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            result += alphabet[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    return bits > 0 ? result + alphabet[(value << (5 - bits)) & 31] : result;
}

function analyzeRecordNodataProof(domain, recordType, denialRecords) {
    const diagnostics = [];
    const normalizedDomain = normalizeDnsName(domain);
    const hashName = createNsec3Hasher();
    try {
        for (const record of prepareDenialRecords(denialRecords, diagnostics)) {
            const isMatchingNsec = record.type === 'NSEC' && normalizeDnsName(record.name) === normalizedDomain;
            const isMatchingNsec3 = isSupportedNsec3(record) && record.name.split('.')[0].toUpperCase() === hashName(domain, record.data.salt, record.data.iterations);
            if (!isMatchingNsec && !isMatchingNsec3) continue;

            if (!record.data.rrtypes.includes(recordType)) {
                return { record, diagnostics };
            }
            diagnostics.push(`${record.type}のtype bitmapに${recordType}が含まれるため、${domain}の${recordType}レコード不在を証明できません`);
        }
    } catch (error) {
        if (!(error instanceof Nsec3ComputationLimitError)) throw error;
        diagnostics.push(error.message);
    }
    return { record: null, diagnostics };
}

function analyzeARecordNodataProof(domain, denialRecords) {
    return analyzeRecordNodataProof(domain, 'A', denialRecords);
}

function analyzeDsAbsenceProof(domain, denialRecords, rcode = 'NOERROR') {
    const diagnostics = [];
    const normalizedDomain = normalizeDnsName(domain);
    const records = prepareDenialRecords(denialRecords, diagnostics);
    const hashName = createNsec3Hasher();
    const observedNsec = records.filter(record => record.type === 'NSEC').map(record => ({ name: record.name, nextDomain: record.data.nextDomain }));
    const observedNsec3 = records.filter(record => record.type === 'NSEC3').map(record => ({
        ownerHash: record.name.split('.')[0].toUpperCase(),
        nextHash: toBase32Hex(record.data.nextDomain),
        flags: record.data.flags,
        iterations: record.data.iterations,
        salt: record.data.salt.toString('hex').toUpperCase() || '-'
    }));
    if (rcode !== 'NOERROR') {
        return { records: [], type: '', diagnostics: [`DS問い合わせの応答コードがNOERRORではありません: ${rcode}`], observedNsec, observedNsec3 };
    }

    try {
        const matchingNsec = records.find(record => record.type === 'NSEC' && normalizeDnsName(record.name) === normalizedDomain);
        if (matchingNsec) {
            if (matchingNsec.data.rrtypes.includes('NS') && !matchingNsec.data.rrtypes.includes('DS')) {
                return { records: [matchingNsec], type: 'NSEC', diagnostics, observedNsec, observedNsec3 };
            }
            diagnostics.push('委任点のNSECにNSがないか、DSが含まれているためDS不在を証明できません');
        }

        const matchingNsec3 = records.find(record => {
            if (!isSupportedNsec3(record)) return false;
            const parentZone = normalizeDnsName(record.name).split('.').slice(1).join('.');
            return normalizedDomain.endsWith(`.${parentZone}`) && record.name.split('.')[0].toUpperCase() === hashName(domain, record.data.salt, record.data.iterations);
        });
        if (matchingNsec3) {
            if (matchingNsec3.data.rrtypes.includes('NS') && !matchingNsec3.data.rrtypes.includes('DS')) {
                return { records: [matchingNsec3], type: 'NSEC3', diagnostics, observedNsec, observedNsec3 };
            }
            diagnostics.push('委任点のNSEC3にNSがないか、DSが含まれているためDS不在を証明できません');
        }

        const nsec3OptOut = records.find(record => {
            if (!isSupportedNsec3(record) || (record.data.flags & 1) === 0) return false;
            const ownerLabels = normalizeDnsName(record.name).split('.');
            const parentZone = ownerLabels.slice(1).join('.');
            if (!normalizedDomain.endsWith(`.${parentZone}`)) return false;
            const targetHash = hashName(domain, record.data.salt, record.data.iterations);
            return valueIsCovered(targetHash, ownerLabels[0].toUpperCase(), toBase32Hex(record.data.nextDomain));
        });
        if (nsec3OptOut) {
            return { records: [nsec3OptOut], type: 'NSEC3', diagnostics: ['NSEC3 Opt-Outによる未署名委任の不在証明'], observedNsec, observedNsec3 };
        }

        const boundaryMismatch = records.find(record => {
            if (!isSupportedNsec3(record) || (record.data.flags & 1) === 0) return false;
            const parentZone = normalizeDnsName(record.name).split('.').slice(1).join('.');
            return normalizedDomain.endsWith(`.${parentZone}`) &&
                hashName(domain, record.data.salt, record.data.iterations) === toBase32Hex(record.data.nextDomain);
        });
        if (boundaryMismatch) {
            return {
                records: [boundaryMismatch], type: 'NSEC3', invalid: true,
                diagnostics: [`NSEC3 Opt-Outのカバー範囲が不整合です: ${domain} のハッシュ ${toBase32Hex(boundaryMismatch.data.nextDomain)} は Next と一致しますが、範囲の終端はカバー対象に含まれません。`],
                observedNsec, observedNsec3
            };
        }
    } catch (error) {
        if (!(error instanceof Nsec3ComputationLimitError)) throw error;
        return { records: [], type: '', diagnostics: [...diagnostics, error.message], observedNsec, observedNsec3 };
    }

    if (records.length === 0) diagnostics.push('親サーバーの応答にNSEC/NSEC3不在証明がありません');
    else if (diagnostics.length === 0) diagnostics.push('委任点のDS不在を示すNSEC/NSEC3がありません');
    return { records: [], type: '', diagnostics, observedNsec, observedNsec3 };
}

function findARecordNodataProof(domain, denialRecords) {
    return analyzeARecordNodataProof(domain, denialRecords).record;
}

function findNxDomainProof(domain, denialRecords) {
    const preparationDiagnostics = [];
    const records = prepareDenialRecords(denialRecords, preparationDiagnostics);
    const withDiagnostics = diagnostics => [...preparationDiagnostics, ...diagnostics];
    const nsecRecords = records.filter(record => record.type === 'NSEC');
    const labels = normalizeDnsName(domain).split('.');
    const closestEncloserCandidates = labels.slice(1).map((_, index) => labels.slice(index + 1).join('.'));
    const observedNsec = nsecRecords.map(record => ({ name: record.name, nextDomain: record.data.nextDomain }));
    const hasOtherNsecOwner = new Set(nsecRecords.map(record => normalizeDnsName(record.name))).size > 1;
    const coversName = (record, name) => {
        const isSelfLoop = normalizeDnsName(record.name) === normalizeDnsName(record.data.nextDomain);
        return !(isSelfLoop && hasOtherNsecOwner) && dnsNameIsCovered(name, record.name, record.data.nextDomain);
    };
    for (const [candidateIndex, closestEncloser] of closestEncloserCandidates.entries()) {
        const closestEncloserRecord = nsecRecords.find(record => normalizeDnsName(record.name) === closestEncloser);
        if (!closestEncloserRecord) {
            continue;
        }
        const nextCloser = `${labels[candidateIndex]}.${closestEncloser}`;
        const wildcard = `*.${closestEncloser}`;
        const nextCloserRecord = nsecRecords.find(record => coversName(record, nextCloser));
        const wildcardRecord = nsecRecords.find(record => coversName(record, wildcard));
        if (nextCloserRecord && wildcardRecord) {
            return { records: [closestEncloserRecord, nextCloserRecord, wildcardRecord], diagnostics: withDiagnostics([]), observedNsec };
        }
        const missing = [];
        if (!nextCloserRecord) {
            missing.push(`next closer (${nextCloser}) をカバーする NSEC`);
        }
        if (!wildcardRecord) {
            missing.push(`ワイルドカード (${wildcard}) をカバーする NSEC`);
        }
        return { records: [], diagnostics: withDiagnostics([`closest encloser: ${closestEncloser}`, `不足: ${missing.join('、')}`]), observedNsec };
    }
    if (nsecRecords.length > 0) {
        return { records: [], diagnostics: withDiagnostics([`closest encloser の存在を示す NSEC がありません: ${closestEncloserCandidates.join(', ')}`]), observedNsec };
    }

    const nsec3Records = records.filter(isSupportedNsec3);
    const observedNsec3 = nsec3Records.map(record => ({
        ownerHash: record.name.split('.')[0].toUpperCase(),
        nextHash: toBase32Hex(record.data.nextDomain),
        iterations: record.data.iterations,
        salt: record.data.salt.toString('hex').toUpperCase() || '-'
    }));
    if (nsec3Records.length === 0) {
        return { records: [], diagnostics: withDiagnostics(['権威サーバーの応答に NSEC/NSEC3 レコードがありません']), observedNsec3 };
    }

    const hasOtherNsec3Owner = new Set(nsec3Records.map(record => normalizeDnsName(record.name))).size > 1;
    const hashName = createNsec3Hasher();

    try {
        for (let closestEncloserIndex = 1; closestEncloserIndex < labels.length; closestEncloserIndex++) {
            const closestEncloser = labels.slice(closestEncloserIndex).join('.');
            const nextCloser = labels.slice(closestEncloserIndex - 1).join('.');
            const wildcard = `*.${closestEncloser}`;
            for (const closestEncloserRecord of nsec3Records) {
                const { salt, iterations } = closestEncloserRecord.data;
                const closestEncloserHash = hashName(closestEncloser, salt, iterations);
                if (closestEncloserRecord.name.split('.')[0].toUpperCase() !== closestEncloserHash) {
                    continue;
                }

                const coversName = (record, name) => {
                    const ownerHash = record.name.split('.')[0].toUpperCase();
                    const nextHash = toBase32Hex(record.data.nextDomain);
                    const nameHash = hashName(name, salt, iterations);
                    const isSelfLoop = ownerHash === nextHash;
                    return !(isSelfLoop && hasOtherNsec3Owner) && valueIsCovered(nameHash, ownerHash, nextHash);
                };
                const nextCloserRecord = nsec3Records.find(record => record.data.iterations === iterations && Buffer.compare(record.data.salt, salt) === 0 && coversName(record, nextCloser));
                const wildcardRecord = nsec3Records.find(record => record.data.iterations === iterations && Buffer.compare(record.data.salt, salt) === 0 && coversName(record, wildcard));
                if (nextCloserRecord && wildcardRecord) {
                    return { records: [closestEncloserRecord, nextCloserRecord, wildcardRecord], diagnostics: withDiagnostics([]), observedNsec3 };
                }
                const missing = [];
                if (!nextCloserRecord) missing.push(`next closer (${nextCloser}) をカバーする NSEC3`);
                if (!wildcardRecord) missing.push(`ワイルドカード (${wildcard}) をカバーする NSEC3`);
                return { records: [], diagnostics: withDiagnostics([`closest encloser: ${closestEncloser}`, `不足: ${missing.join('、')}`]), observedNsec3 };
            }
        }
    } catch (error) {
        if (!(error instanceof Nsec3ComputationLimitError)) throw error;
        return { records: [], diagnostics: withDiagnostics([error.message]), observedNsec3 };
    }
    return { records: [], diagnostics: withDiagnostics([`closest encloser の存在を示す NSEC3 がありません: ${closestEncloserCandidates.join(', ')}`]), observedNsec3 };
}

// --- メイン検証 API (入力バリデーション・レート制限強化版) ---
app.post('/api/validate', withConcurrencyLimit(async (req, res) => {
    const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
    let { domain, recordType = 'A' } = body;
    const clientIp = getClientKey(req);
    
    // 入力バリデーション
    const validation = validateDomainName(domain);
    if (!validation.valid) {
        return res.status(400).json({ error: validation.error });
    }
    recordType = typeof recordType === 'string' ? recordType.toUpperCase() : '';
    if (!VALIDATION_RECORD_TYPES.includes(recordType)) {
        return res.status(400).json({ error: `対応していないレコード種別です: ${recordType || '未指定'}` });
    }
    
    // レート制限チェック
    const rateLimit = checkRateLimit(clientIp);
    if (!rateLimit.allowed) {
        res.set('Retry-After', String(rateLimit.waitSeconds));
        return res.status(429).json({ 
            error: `リクエスト制限に達しました。${rateLimit.waitSeconds}秒後に再度お試しください。` 
        });
    }

    // ドメイン名を正規化
    domain = normalizeDomainName(domain);

    const validationDependencies = req.app.locals.dnssecValidationDependencies || {};
    const discoverZoneApex = validationDependencies.getZoneApex || getZoneApex;
    const resolveNameserverAddress = validationDependencies.getARecord || getARecord;
    const fetchResourceRecord = validationDependencies.getResourceRecord || getResourceRecord;
    const compareAuthorityRecords = validationDependencies.compareAuthorityRecordSets || compareAuthorityRecordSets;
    const diagnoseDsProposal = validationDependencies.diagnoseDsProposals || diagnoseDsProposals;
    
    let logs = [];
    const diagram = {
        parent: { name: domain, server: '', ds: [], rrsig: [], dnskey: [], dsAbsenceProof: null },
        child: { name: domain, server: '', dnskey: [], rrsig: [], aRecordValidation: null },
        checks: { dsSignature: false, dnskeySignature: false, dsKeyMatch: false },
        authorityChecks: null,
        dsProposal: null
    };

    // 大きな鍵長(ML-DSA等)でDNSのTCPフォールバックが多発すると処理が長引くため、
    // 必ず期限内に(HTMLエラーページではなく)JSONで応答できるようにガードする
    const addClassification = (payload, timedOut = false) => ({ ...payload, ...classifyValidationResult(diagram, timedOut) });
    const sendJsonRaw = createTimeoutGuardedResponder(res, API_VALIDATE_TIMEOUT_MS, () => {
        if (res.locals.validationAbortController) res.locals.validationAbortController.abort();
        return addClassification(
            { success: false, timedOut: true, logs: [...logs, `検証処理が制限時間 (${API_VALIDATE_TIMEOUT_MS / 1000}秒) を超えたため中断しました。`], diagram },
            true
        );
    });
    const sendJson = (statusCode, payload) => {
        if (validationContext.getStore()?.queryBudget?.exhausted) {
            return sendJsonRaw(200, {
                ...payload,
                success: false,
                error: 'QUERY_LIMIT_EXCEEDED',
                queryLimitExceeded: true,
                logs: [...(payload.logs || []), `DNS メッセージ送信数の上限 (${MAX_QUERIES_PER_VALIDATION}) に達したため、検証結果は不完全です。`],
                status: 'indeterminate',
                statusLabel: '判定不能（問い合わせ上限）',
                nextChecks: ['問い合わせ数が多い委任構成や権威サーバーの応答状況を確認してください。']
            });
        }
        return sendJsonRaw(statusCode, addClassification(payload));
    };

    try {
        // 1. ドメイン名からゾーン頂点を取得
        const zoneApexInfo = await discoverZoneApex(domain);
        if (zoneApexInfo.zoneApex === '') {
            if (zoneApexInfo.hasCnameOrDname) {
                return sendJson(200, { success: false, logs: [...logs, 'このドメイン名は CNAME/DNAME のためゾーン頂点を特定できませんでした。'], diagram });
            } else {
                return sendJson(200, { success: false, logs: [...logs, `${zoneApexInfo.currentNs} から先の探索ができませんでした。(rcode: ${zoneApexInfo.rcode})`], diagram });
            }
        }
        if (zoneApexInfo.discoveryError) {
            logs.push(zoneApexInfo.discoveryError, `委任点 [${zoneApexInfo.zoneApex}] を対象に、親側のDSと不在証明の検証を続行します。`);
        }
        const dnameInfo = zoneApexInfo.dname || null;
        if (dnameInfo) {
            logs.push(`入力名は DNAME [${dnameInfo.owner}] → [${dnameInfo.target}] の配下です。DNAME を持つゾーン [${zoneApexInfo.zoneApex}] の信頼の連鎖と、DNAME による書き換えを検証します。`);
        }
        const aliasCname = !dnameInfo && zoneApexInfo.cname || null;
        if (aliasCname) {
            logs.push(`入力名は CNAME [${aliasCname.owner}] → [${aliasCname.target}] です。CNAME を持つゾーン [${zoneApexInfo.zoneApex}] の信頼の連鎖と、CNAME RRset の署名を検証します。`);
        }
        diagram.parent.name = zoneApexInfo.zoneApex;
        diagram.parent.server = zoneApexInfo.parentNameservers.join(', ') || zoneApexInfo.parentNs || zoneApexInfo.currentNs;
        diagram.child.name = zoneApexInfo.zoneApex;
        diagram.child.server = zoneApexInfo.childNameservers.join(', ') || zoneApexInfo.currentNs;
        const parentAuthorityNames = zoneApexInfo.parentNameservers.length > 0
            ? zoneApexInfo.parentNameservers
            : zoneApexInfo.parentNs ? [zoneApexInfo.parentNs] : [];
        const childAuthorityNames = zoneApexInfo.discoveryError ? [] : zoneApexInfo.childNameservers.length > 0
            ? zoneApexInfo.childNameservers
            : [zoneApexInfo.currentNs];
        const addressLookups = new Map();
        const resolveAddresses = name => {
            if (!addressLookups.has(name)) addressLookups.set(name, resolveWithValidatingResolver(name));
            return addressLookups.get(name);
        };
        const parentComparisonOptions = { dnsResponseCache: dnssecResponseCache, resolveAddresses, nameserversComplete: zoneApexInfo.parentDelegationComplete === true, glue: zoneApexInfo.parentGlue };
        const childComparisonOptions = { dnsResponseCache: dnssecResponseCache, resolveAddresses, nameserversComplete: zoneApexInfo.childDelegationComplete === true, glue: zoneApexInfo.childGlue };
        const [parentNsComparison, parentDsComparison, childNsComparison, childDnskeyComparison] = await Promise.all([
            compareAuthorityRecords(zoneApexInfo.zoneApex, parentAuthorityNames, 'NS', parentComparisonOptions),
            compareAuthorityRecords(zoneApexInfo.zoneApex, parentAuthorityNames, 'DS', { ...parentComparisonOptions, expectAuthoritative: true }),
            compareAuthorityRecords(zoneApexInfo.zoneApex, childAuthorityNames, 'NS', { ...childComparisonOptions, expectAuthoritative: true }),
            compareAuthorityRecords(zoneApexInfo.zoneApex, childAuthorityNames, 'DNSKEY', { ...childComparisonOptions, expectAuthoritative: true })
        ]);
        diagram.authorityChecks = {
            parent: { nameservers: parentNsComparison, ds: parentDsComparison },
            child: { nameservers: childNsComparison, dnskey: childDnskeyComparison }
        };
        // 2. 親サーバーからDSレコードを取得
        // DS は親ゾーン側のデータのため、子ゾーンの権威サーバーには決して問い合わせない
        // (子が自己署名した DS を返すだけで Secure と誤判定させられるため)。
        // 委任を経ずに初期サーバーが権威応答した場合のみ、そのサーバー自身が親側の権威サーバーとなる。
        const parentDsServers = [...new Set([zoneApexInfo.parentNs, ...zoneApexInfo.parentNameservers].filter(Boolean))].slice(0, MAX_PARENT_DS_QUERY_SERVERS);
        if (parentDsServers.length === 0 && zoneApexInfo.currentNs) {
            parentDsServers.push(zoneApexInfo.currentNs);
        }
        let targetNs = '';
        let parentIp = '';
        let parentDsInfo = null;
        for (const candidate of parentDsServers) {
            try {
                const candidateIp = await resolveNameserverAddress(candidate);
                parentDsInfo = await fetchResourceRecord(zoneApexInfo.zoneApex, candidateIp, 'DS');
                targetNs = candidate;
                parentIp = candidateIp;
                break;
            } catch (err) {
                logs.push(`親サーバー [${candidate}] へのクエリ失敗: ${err.message}`);
            }
        }
        diagram.parent.server = zoneApexInfo.parentNameservers.join(', ') || targetNs || zoneApexInfo.parentNs || zoneApexInfo.currentNs;

        let childIp = '';
        if (zoneApexInfo.discoveryError) {
            diagram.dsProposal = { parentDs: [], cds: null, cdnskey: null, notes: ['委任先の権威 SOA を取得できないため、子ゾーンの提案の取得は省略しました。'] };
        } else if (parentDsInfo) {
            try {
                childIp = await resolveNameserverAddress(zoneApexInfo.currentNs);
                diagram.dsProposal = await diagnoseDsProposal(zoneApexInfo.zoneApex, parentDsInfo, childIp);
            } catch (err) {
                diagram.dsProposal = { parentDs: [], cds: null, cdnskey: null, notes: [`子ゾーンの提案を取得できませんでした: ${err.message}`] };
            }
        } else {
            diagram.dsProposal = { parentDs: [], cds: null, cdnskey: null, notes: ['親側DSを取得できないため、提案との差分は判定できません。'] };
        }
        try {
            const diagnoseConsistency = validationDependencies.diagnoseProposalConsistency || diagnoseProposalConsistency;
            diagram.dsProposal.consistency = await diagnoseConsistency(zoneApexInfo.zoneApex, parentDsInfo, {
                nameservers: zoneApexInfo.childNameservers,
                glue: zoneApexInfo.childGlue,
                complete: zoneApexInfo.childDelegationComplete
            }, { resolveAddresses });
        } catch (err) {
            diagram.dsProposal.consistency = { status: 'incomplete', servers: [], errors: [err.message] };
        }
        
        if (!parentDsInfo || parentDsInfo.resourceRecords.length === 0) {
            const proofResult = analyzeDsAbsenceProof(zoneApexInfo.zoneApex, parentDsInfo && parentDsInfo.denialRecords, parentDsInfo && parentDsInfo.rcode);
            const denialProof = {
                rcode: parentDsInfo && parentDsInfo.rcode || '',
                type: proofResult.type,
                invalid: Boolean(proofResult.invalid),
                signaturesVerified: false,
                verified: false,
                diagnostics: [...proofResult.diagnostics],
                observedNsec: proofResult.observedNsec,
                observedNsec3: proofResult.observedNsec3,
                records: proofResult.records.map(record => {
                    const signature = (parentDsInfo.denialRrsigRecords || []).find(candidate => candidate.data.typeCovered === record.type && normalizeDnsName(candidate.name) === normalizeDnsName(record.name));
                    return { name: record.name, type: record.type, expiration: signature && signature.data.expiration };
                })
            };
            if (proofResult.records.length > 0 && parentIp) {
                const recordResults = [];
                for (const record of proofResult.records) {
                    const signatures = (parentDsInfo.denialRrsigRecords || [])
                        .filter(signature => signature.data.typeCovered === record.type && normalizeDnsName(signature.name) === normalizeDnsName(record.name))
                        .slice(0, MAX_RRSIGS_PER_RRSET);
                    let verified = false;
                    for (const signature of signatures) {
                        const signerName = signature.data.signersName;
                        if (typeof signerName !== 'string' || !isProperAncestorZone(signerName, zoneApexInfo.zoneApex)) {
                            denialProof.diagnostics.push(`不在証明の署名者が親ゾーンではありません: ${signerName}`);
                            continue;
                        }
                        try {
                            const parentDnskeyInfo = await fetchResourceRecord(signerName, parentIp, 'DNSKEY');
                            const parentDnskeyRecords = parentDnskeyInfo.resourceRecords || [];
                            diagram.parent.dnskey = parentDnskeyRecords.map(key => ({
                                keyTag: calculateKeyTag(key.data.algorithm, buildDnskeyFullRdata(key.data)),
                                flags: key.data.flags,
                                algorithm: key.data.algorithm
                            }));
                            verified = parentDnskeyRecords.some(key => verifyDenialRecordRrsig(record, signature, key).verified);
                            if (verified) break;
                        } catch (err) {
                            denialProof.diagnostics.push(`親DNSKEYの取得に失敗 [${signerName}]: ${err.message}`);
                        }
                    }
                    recordResults.push(verified);
                    if (!verified) denialProof.diagnostics.push(`対応する有効な${record.type} RRSIGを検証できませんでした: ${record.name}`);
                }
                denialProof.signaturesVerified = recordResults.length > 0 && recordResults.every(Boolean);
                denialProof.verified = !denialProof.invalid && denialProof.signaturesVerified;
            }
            diagram.parent.dsAbsenceProof = denialProof;
            const absenceMessage = denialProof.verified
                ? '親側のNSEC/NSEC3不在証明を検証しました。DNSSEC未署名の委任です。'
                : denialProof.invalid && denialProof.signaturesVerified
                    ? '親側のNSEC3署名は有効ですが、Opt-Outのカバー範囲が不整合なためDS不在証明は成立しません。'
                : '親サーバーにDSレコードが見つかりませんが、不在証明を検証できないため未署名委任とは判定できません。';
            return sendJson(200, { success: false, logs: [...logs, absenceMessage, ...denialProof.diagnostics], diagram });
        }
        
        if (!parentIp) {
            return sendJson(200, { success: false, logs: [...logs, '親サーバーの IP アドレス取得に失敗しました。'], diagram });
        }
        
        const dsRecords = parentDsInfo.resourceRecords;
        diagram.parent.name = zoneApexInfo.zoneApex;
        diagram.parent.server = zoneApexInfo.parentNameservers.join(', ') || targetNs;
        diagram.child.name = zoneApexInfo.zoneApex;
        diagram.child.server = zoneApexInfo.childNameservers.join(', ') || zoneApexInfo.currentNs;
        diagram.parent.ds = dsRecords.map(ds => ({
            keyTag: ds.data.keyTag,
            algorithm: ds.data.algorithm,
            digestType: ds.data.digestType,
            digest: ds.data.digest.toString('hex')
        }));
        const rrsigRecords = parentDsInfo.rrsigRecords;
        diagram.parent.rrsig = rrsigRecords.map(rrsig => ({
            keyTag: rrsig.data.keyTag,
            typeCovered: rrsig.data.typeCovered,
            algorithm: rrsig.data.algorithm,
            expiration: rrsig.data.expiration,
            verified: null
        }));
        if (rrsigRecords.length === 0) {
            logs.push(`親サーバーにDSレコードに対する署名(RRSIGレコード)が見つかりません。`);
        } else {
            let dsSignatureVerified = false;
            let verifiedKeyTag = new Array();
            for (let rrsigIndex = 0; rrsigIndex < rrsigRecords.length; rrsigIndex++) {
                const rrsig = rrsigRecords[rrsigIndex];
                const signerName = rrsig.data.signersName;
                let rrsigVerified = false;
                // DS RRset は親ゾーンが署名するものであり、子ゾーン自身 (やその配下) の署名は信頼の起点にならない
                if (typeof signerName !== 'string' || !isProperAncestorZone(signerName, zoneApexInfo.zoneApex)) {
                    diagram.parent.rrsig[rrsigIndex].verified = false;
                    logs.push(`DS RRSIGの署名者 [${signerName}] が親ゾーンではないため、検証に使用しません。`);
                    continue;
                }
                try {
                    const parentDnskeyInfo = await fetchResourceRecord(signerName, parentIp, 'DNSKEY');
                    const parentDnskeyRecords = parentDnskeyInfo.resourceRecords || [];
                    diagram.parent.dnskey = parentDnskeyRecords.map(key => ({
                        keyTag: calculateKeyTag(key.data.algorithm, buildDnskeyFullRdata(key.data)),
                        flags: key.data.flags,
                        algorithm: key.data.algorithm
                    }));
                    for (const key of parentDnskeyRecords) {
                        const keyTag = calculateKeyTag(key.data.algorithm, buildDnskeyFullRdata(key.data));
                        if (key.data.algorithm === rrsig.data.algorithm && keyTag === rrsig.data.keyTag) {
                            const signatureResult = verifyDSSignature(dsRecords, rrsig, key, zoneApexInfo.zoneApex);
                            rrsigVerified = signatureResult.verified;
                            if (signatureResult.verified) {
                                dsSignatureVerified = true;
                                diagram.checks.dsSignature = true;
                                verifiedKeyTag.push(keyTag);
                            } else {
                                if (signatureResult.reason && signatureResult.reason !== '') {
                                    logs.push(signatureResult.reason);
                                }
                            }
                        }
                    }
                    diagram.parent.rrsig[rrsigIndex].verified = rrsigVerified;
                } catch (err) {
                    diagram.parent.rrsig[rrsigIndex].verified = false;
                    logs.push(`DS RRSIG 検証用の親 DNSKEY 取得失敗 [${signerName}]: ${err.message}`);
                }
            }

            if (dsSignatureVerified !== true) {
                logs.push(`DSレコードに関する署名検証に失敗しました。`);
            }
        }

        if (zoneApexInfo.discoveryError) {
            return sendJson(200, { success: false, logs: [...logs, 'ゾーン頂点の探索が完了していないため、DNSKEY以降の検証は続行できません。'], diagram });
        }

        // 3. 子ゾーンの権威サーバーを自動検出して DNSKEY を取得
        try {
            childIp = childIp || await resolveNameserverAddress(zoneApexInfo.currentNs);
        } catch (err) {
            return sendJson(200, { success: false, logs: [...logs, `子サーバー [${zoneApexInfo.currentNs}] の IP アドレス取得失敗: ${err.message}`], diagram });
        }
        
        diagram.child.name = zoneApexInfo.zoneApex;
        diagram.child.server = zoneApexInfo.childNameservers.join(', ') || zoneApexInfo.currentNs;
        
        let dnskeyInfo = null;
        try {
            dnskeyInfo = await fetchResourceRecord(zoneApexInfo.zoneApex, childIp, 'DNSKEY');
        } catch (err) {
            return sendJson(200, { success: false, logs: [...logs, `子サーバーからDNSKEYレコード取得失敗: ${err.message}`], diagram });
        }
        
        const dnskeyRecords = dnskeyInfo.resourceRecords;
        if (dnskeyRecords.length === 0) {
            return sendJson(200, { success: false, logs: [...logs, '子サーバーにDNSKEYレコードが存在しません。'], diagram });
        }
        diagram.child.dnskey = dnskeyRecords.map(key => ({
            keyTag: calculateKeyTag(key.data.algorithm, buildDnskeyFullRdata(key.data)),
            flags: key.data.flags,
            algorithm: key.data.algorithm
        }));
        
            // 3.5. DNSKEYレコード署名検証(オプション)
        const dnskeyRrsig = dnskeyInfo.rrsigRecords;
        diagram.child.rrsig = dnskeyRrsig.map(rrsig => ({
            keyTag: rrsig.data.keyTag,
            typeCovered: rrsig.data.typeCovered,
            algorithm: rrsig.data.algorithm,
            expiration: rrsig.data.expiration,
            verified: null
        }));
        if (dnskeyRrsig.length > 0) {
            // DNSKEYレコード署名を検証(自己署名KSKで検証)
            const kskRecords = dnskeyRecords.filter(r => r.data.flags === 257); // KSK のみ
            let signatureVerified = false;
            let verifiedKeyTag = new Array();
            for (let rrsigIndex = 0; rrsigIndex < dnskeyRrsig.length; rrsigIndex++) {
                const rrsig = dnskeyRrsig[rrsigIndex];
                let rrsigVerified = false;
                if (!hasSignerName(rrsig, zoneApexInfo.zoneApex)) {
                    diagram.child.rrsig[rrsigIndex].verified = false;
                    logs.push(`DNSKEY RRSIGの署名者 [${rrsig.data.signersName}] がゾーン頂点 [${zoneApexInfo.zoneApex}] と一致しません。`);
                    continue;
                }
                for (const ksk of kskRecords) {
                    // DNSKEYレコードからKey Tagを計算
                    const calculatedKeyTag = calculateKeyTag(ksk.data.algorithm, buildDnskeyFullRdata(ksk.data));
                    if (ksk.data.algorithm === rrsig.data.algorithm && calculatedKeyTag === rrsig.data.keyTag) {
                        const signatureResult = verifyRRSIGSignature(dnskeyRecords, rrsig, ksk, zoneApexInfo.zoneApex);
                        rrsigVerified = signatureResult.verified;
                        if (signatureResult.verified) {
                            signatureVerified = true;
                            diagram.checks.dnskeySignature = true;
                            verifiedKeyTag.push(calculatedKeyTag);
                        } else {
                            if (signatureResult.reason && signatureResult.reason !== '') {
                                logs.push(signatureResult.reason);
                            }
                        }
                    }
                }
                diagram.child.rrsig[rrsigIndex].verified = rrsigVerified;
            }
            
            if (signatureVerified !== true) {
                logs.push(`DNSKEYレコードに関する署名検証に失敗しました。`);
            } else {
                // 自己署名検証に使われたKSKが親ゾーンのDSレコードのKey Tagと一致するか確認
                const dsRecordKeyTags = dsRecords.map(ds => ds.data.keyTag);
                const unmatchedKskKeyTags = [...new Set(verifiedKeyTag)].filter(keyTag => !dsRecordKeyTags.includes(keyTag));
                if (unmatchedKskKeyTags.length > 0) {
                    logs.push(`DNSKEYレコードの署名検証に使用したKSK(Key Tag: ${unmatchedKskKeyTags.join(', ')})は、親ゾーンのDSレコードのKey Tagと一致しません。`);
                }
            }
        } else {
                    logs.push(`DNSKEYレコードに対する署名(RRSIG)が見つかりませんでした。`);
        }

        // 4. 信頼の連鎖を検証 (DS と DNSKEY の突合)
        const dsMatchedKskRecords = [];
        for (const ds of dsRecords) {
            for (const key of dnskeyRecords) {
                const result = verifyDnskeyWithDs(zoneApexInfo.zoneApex, key.data, ds.data);
                if (result.match) {
                    if (!dsMatchedKskRecords.includes(key)) dsMatchedKskRecords.push(key);
                } else if (result.reason && result.reason !== '') {
                    logs.push(result.reason);
                }
            }
        }
        const matchFound = dsMatchedKskRecords.length > 0;
        diagram.checks.dsKeyMatch = matchFound;

        {
            const aRecordValidation = createRecordValidation(recordType);
            diagram.child.aRecordValidation = aRecordValidation;
            try {
                const dsMatchedKskKeyTags = dsMatchedKskRecords.map(key => calculateKeyTag(key.data.algorithm, buildDnskeyFullRdata(key.data)));
                aRecordValidation.trustChain.dsMatchedKskKeyTags = [...new Set(dsMatchedKskKeyTags)];
                for (const rrsig of dnskeyRrsig) {
                    if (!hasSignerName(rrsig, zoneApexInfo.zoneApex)) continue;
                    for (const ksk of dsMatchedKskRecords) {
                        const kskKeyTag = calculateKeyTag(ksk.data.algorithm, buildDnskeyFullRdata(ksk.data));
                        if (ksk.data.algorithm !== rrsig.data.algorithm || kskKeyTag !== rrsig.data.keyTag) continue;
                        if (verifyRRSIGSignature(dnskeyRecords, rrsig, ksk, zoneApexInfo.zoneApex).verified) {
                            aRecordValidation.trustChain.dnskeyRrsetSignatures.push({ kskKeyTag, algorithm: rrsig.data.algorithm });
                        }
                    }
                }
                // DNAME 配下の名前では、署名の付かない合成 CNAME ではなく、署名済みの DNAME RRset を検証対象にする
                const signedName = dnameInfo ? dnameInfo.owner : domain;
                // 入力名が CNAME の場合は、選択したレコード種別は参照先にしか無いため、CNAME RRset を検証対象にする
                const signedRecordType = dnameInfo ? 'DNAME' : aliasCname ? 'CNAME' : recordType;
                const aInfo = await fetchResourceRecord(signedName, childIp, signedRecordType);
                aRecordValidation.recordsFound = aInfo.resourceRecords.length > 0;
                if (dnameInfo) {
                    aRecordValidation.signedRecordType = signedRecordType;
                    if (!aRecordValidation.recordsFound) {
                        throw new Error(`DNAME レコードを取得できませんでした: ${dnameInfo.owner}`);
                    }
                    // 合成 CNAME との突き合わせは補助的な確認のため、取得できなくても DNAME 自体の検証は続ける
                    let cnameRecords = [];
                    try {
                        cnameRecords = (await fetchResourceRecord(domain, childIp, 'CNAME')).resourceRecords;
                    } catch (err) {
                        logs.push(`合成 CNAME を取得できませんでした: ${err.message}`);
                    }
                    aRecordValidation.dname = analyzeDnameSynthesis(domain, dnameInfo.owner, aInfo.resourceRecords, cnameRecords);
                    logs.push(...aRecordValidation.dname.diagnostics);
                    if (aRecordValidation.dname.synthesisVerified) {
                        logs.push(`書き換え先の名前 [${aRecordValidation.dname.synthesizedName}] は別のゾーンに属するため、その名前で改めて検証してください。`);
                    }
                }
                if (aliasCname) {
                    aRecordValidation.signedRecordType = signedRecordType;
                    if (!aRecordValidation.recordsFound) {
                        throw new Error(`CNAME レコードを取得できませんでした: ${domain}`);
                    }
                    const valid = aInfo.resourceRecords.length === 1;
                    aRecordValidation.cname = {
                        owner: normalizeDnsName(domain),
                        target: valid ? normalizeDnsName(aInfo.resourceRecords[0].data) : '',
                        valid
                    };
                    logs.push(valid
                        ? `CNAME の参照先 [${aRecordValidation.cname.target}] は、その名前で改めて検証してください。`
                        : `CNAME RRset は 1 レコードでなければなりません (${aInfo.resourceRecords.length} 件)。`);
                }
                for (const rrsig of aInfo.rrsigRecords) {
                    let verified = false;
                    let zskKeyTag = null;
                    let reason = '';
                    if (!hasSignerName(rrsig, zoneApexInfo.zoneApex)) {
                        aRecordValidation.signatures.push({ keyTag: rrsig.data.keyTag, algorithm: rrsig.data.algorithm, expiration: rrsig.data.expiration, verified: false, reason: `署名者 [${rrsig.data.signersName}] がゾーン頂点 [${zoneApexInfo.zoneApex}] と一致しません`, zskKeyTag: null, trustChainVerified: false });
                        continue;
                    }
                    for (const key of dnskeyRecords) {
                        const result = verifyRecordRrsig(aInfo.resourceRecords, rrsig, key, signedName);
                        if (result.reason) reason = result.reason;
                        if (result.verified) {
                            verified = true;
                            zskKeyTag = calculateKeyTag(key.data.algorithm, buildDnskeyFullRdata(key.data));
                            break;
                        }
                    }
                    const verifiedByZsk = dnskeyRecords.some(key => isZoneSigningKey(key.data.flags) && calculateKeyTag(key.data.algorithm, buildDnskeyFullRdata(key.data)) === zskKeyTag);
                    const dnskeyRrsetVerifiedByKsk = aRecordValidation.trustChain.dnskeyRrsetSignatures.length > 0;
                    aRecordValidation.signatures.push({ keyTag: rrsig.data.keyTag, algorithm: rrsig.data.algorithm, expiration: rrsig.data.expiration, verified, reason, zskKeyTag, trustChainVerified: verified && verifiedByZsk && dnskeyRrsetVerifiedByKsk });
                }
                if (!aRecordValidation.recordsFound) {
                    const nxDomainProof = aInfo.rcode === 'NXDOMAIN' ? findNxDomainProof(domain, aInfo.denialRecords) : null;
                    const nodataProof = nxDomainProof ? null : analyzeRecordNodataProof(domain, recordType, aInfo.denialRecords);
                    const denialRecord = nodataProof ? nodataProof.record : null;
                    const denialRecords = nxDomainProof ? nxDomainProof.records : denialRecord ? [denialRecord] : [];
                    const denialProof = { rcode: aInfo.rcode, type: denialRecords.length > 0 ? denialRecords[0].type : '', verified: false };
                    if (nxDomainProof) {
                        denialProof.diagnostics = nxDomainProof.diagnostics;
                        denialProof.observedNsec = nxDomainProof.observedNsec;
                        denialProof.observedNsec3 = nxDomainProof.observedNsec3;
                    } else if (nodataProof) {
                        denialProof.diagnostics = nodataProof.diagnostics;
                    }
                    aRecordValidation.denialProof = denialProof;
                    if (denialRecords.length > 0) {
                        denialProof.records = denialRecords.map(record => {
                            const signature = aInfo.denialRrsigRecords.find(candidate => candidate.data.typeCovered === record.type && normalizeDnsName(candidate.name) === normalizeDnsName(record.name));
                            return { name: record.name, type: record.type, expiration: signature && signature.data.expiration };
                        });
                        denialProof.verified = denialRecords.every(record => aInfo.denialRrsigRecords
                            .filter(candidate => candidate.data.typeCovered === record.type && normalizeDnsName(candidate.name) === normalizeDnsName(record.name) && hasSignerName(candidate, zoneApexInfo.zoneApex))
                            .slice(0, MAX_RRSIGS_PER_RRSET)
                            .some(signature => dnskeyRecords.some(key => verifyDenialRecordRrsig(record, signature, key).verified)));
                    }
                }
            } catch (err) {
                aRecordValidation.error = err.message;
                logs.push(`${recordType}レコードのDNSSEC検証に失敗しました: ${err.message}`);
            }
        }

        const success = isValidationSuccessful(diagram);
        if (!matchFound) {
            logs.push(`親ゾーンのDSレコードと子ゾーンのDNSKEYレコードの突合に失敗しました。DNSSECが正しく委任されていない可能性があります。`);
        } else if (!success && diagram.child.aRecordValidation && !diagram.child.aRecordValidation.error) {
            logs.push(dnameInfo
                ? 'DNAME レコードの署名、または DNAME による書き換えの検証に失敗しました。'
                : aliasCname ? 'CNAME レコードの署名の検証に失敗しました。'
                : `ドメイン名に対する${recordType}レコードの署名または不在証明の検証に失敗しました。`);
        }

        sendJson(200, { success, logs, diagram });

    } catch (err) {
        if (validationContext.getStore()?.queryBudget?.exhausted) {
            return sendJson(200, { success: false, logs, diagram });
        }
        console.error('検証処理で予期しないエラーが発生しました:', err);
        const errorMsg = '予期しないエラーが発生しました。時間をおいて再度お試しください。';
        logs.push(errorMsg);
        sendJson(500, { error: errorMsg, logs, diagram });
    }
}));

// --- UI (HTML) を返却するエンドポイント ---
app.get('/dnssec-validator-client.js', (req, res) => {
    res.sendFile(__dirname + '/dnssec-validator-client.js');
});

app.get('/', (req, res) => {
    res.sendFile(__dirname + '/index.html');
});

app.use((error, req, res, next) => {
    if (error.type === 'entity.parse.failed') {
        return res.status(400).json({ error: 'JSONリクエストの形式が無効です' });
    }
    if (error.type === 'entity.too.large') {
        return res.status(413).json({ error: 'リクエスト本文が大きすぎます' });
    }
    console.error(error);
    res.status(500).json({ error: 'サーバー内部でエラーが発生しました' });
});

// 環境変数 PORT で待ち受けるポート番号を変更できる。不正な値は既定値に戻さず起動を止める。
function parsePort(value, defaultPort) {
    if (value === undefined || value === '') return defaultPort;
    const port = Number(value);
    if (!/^\d+$/.test(value) || !Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error(`Invalid PORT: ${value}`);
    }
    return port;
}

const DEFAULT_PORT = 3002;

function isMainModule() {
    const entryPoint = process.argv[1];
    if (!entryPoint) return false;
    const modulePath = fileURLToPath(import.meta.url);
    try {
        return realpathSync(entryPoint) === realpathSync(modulePath);
    } catch {
        return path.resolve(entryPoint) === modulePath;
    }
}

if (isMainModule()) {
    const PORT = parsePort(process.env.PORT, DEFAULT_PORT);
    const server = app.listen(PORT, '127.0.0.1', () => {
        console.log(`Webサーバーが起動しました: http://localhost:${PORT}`);
    });
    server.on('error', error => {
        console.error(`Webサーバーの起動に失敗しました: ${error.message}`);
        process.exitCode = 1;
    });
}

export {
    parsePort,
    app,
    validateDomainName,
    normalizeDomainName,
    checkRateLimit,
    getZoneApex,
    getARecord,
    getResourceRecord,
    compareAuthorityRecordSets,
    diagnoseDsProposals,
    diagnoseProposalConsistency,
    resolveWithValidatingResolver,
    verifyDnskeyWithDs,
    verifyRecordRrsig,
    isZoneSigningKey,
    applyDnameSubstitution,
    analyzeDnameSynthesis,
    calculateKeyTag,
    buildDnskeyFullRdata,
    encodeDomainNameCanonical,
    checkSignatureExpiration,
    verifyMLDSASignature,
    verifyMTLMLDSASignature,
    createARecordValidation,
    isValidationSuccessful,
    classifyValidationResult,
    analyzeARecordNodataProof,
    analyzeRecordNodataProof,
    analyzeDsAbsenceProof,
    findARecordNodataProof,
    findNxDomainProof,
    nsec3Hash,
    toBase32Hex,
    createTimeoutGuardedResponder,
    isPublicUnicastAddress,
    queryPublicNameserverUDP,
    getRateLimitKey,
    pruneExpiredEntries,
    validationContext,
    MAX_NSEC3_ITERATIONS
};
