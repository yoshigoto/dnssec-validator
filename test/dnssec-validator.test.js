import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import { EventEmitter, once } from 'node:events';
import http from 'node:http';
import net from 'node:net';
import test from 'node:test';

import { cshake128 } from '@noble/hashes/sha3-addons.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import dnsPacket from 'dns-packet';
import { createQueryBudget, isPublicDnsServerAddress, queryDirectlyUDP, ROOT_SERVER_BOOTSTRAP_IP } from 'dns-self-resolver';

import {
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
    createARecordValidation,
    isValidationSuccessful,
    classifyValidationResult,
    findARecordNodataProof,
    analyzeRecordNodataProof,
    findNxDomainProof,
    nsec3Hash,
    toBase32Hex,
    analyzeARecordNodataProof,
    analyzeDsAbsenceProof,
    createTimeoutGuardedResponder,
    isPublicUnicastAddress,
    queryPublicNameserverUDP,
    getRateLimitKey,
    pruneExpiredEntries,
    validationContext,
    MAX_NSEC3_ITERATIONS
} from '../dnssec-validator.js';

function request(server, { method = 'GET', path = '/', body, headers = {} } = {}) {
    return new Promise((resolve, reject) => {
        const address = server.address();
        const request = http.request({
            hostname: '127.0.0.1',
            port: address.port,
            method,
            path,
            headers
        }, response => {
            let responseBody = '';
            response.setEncoding('utf8');
            response.on('data', chunk => { responseBody += chunk; });
            response.on('end', () => resolve({
                statusCode: response.statusCode,
                headers: response.headers,
                body: responseBody
            }));
        });
        request.on('error', reject);
        if (body !== undefined) request.write(body);
        request.end();
    });
}

function makeDnskeyData() {
    return { flags: 257, algorithm: 8, key: Buffer.from('test-public-key') };
}

function makeDsForDnskey(domain, dnskeyData, digestType = 2) {
    const fullRdata = buildDnskeyFullRdata(dnskeyData);
    const hashAlgorithm = { 1: 'sha1', 2: 'sha256', 4: 'sha384' }[digestType];
    const digest = crypto.createHash(hashAlgorithm)
        .update(Buffer.concat([encodeDomainNameCanonical(domain), fullRdata]))
        .digest();
    return {
        keyTag: calculateKeyTag(dnskeyData.algorithm, fullRdata),
        algorithm: dnskeyData.algorithm,
        digestType,
        digest
    };
}

function makeSigningKey(algorithm, flags = 256) {
    let key;
    let sign;
    if ([5, 7, 8, 10].includes(algorithm)) {
        const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
        const jwk = pair.publicKey.export({ format: 'jwk' });
        const exponent = Buffer.from(jwk.e, 'base64url');
        const modulus = Buffer.from(jwk.n, 'base64url');
        const exponentLength = exponent.length < 256
            ? Buffer.from([exponent.length])
            : Buffer.from([0, exponent.length >> 8, exponent.length & 0xff]);
        key = Buffer.concat([exponentLength, exponent, modulus]);
        const hash = { 5: 'sha1', 7: 'sha1', 8: 'sha256', 10: 'sha512' }[algorithm];
        sign = message => crypto.sign(hash, message, pair.privateKey);
    } else if ([13, 14].includes(algorithm)) {
        const namedCurve = algorithm === 13 ? 'prime256v1' : 'secp384r1';
        const pair = crypto.generateKeyPairSync('ec', { namedCurve });
        const jwk = pair.publicKey.export({ format: 'jwk' });
        key = Buffer.concat([Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
        const hash = algorithm === 13 ? 'sha256' : 'sha384';
        sign = message => crypto.sign(hash, message, { key: pair.privateKey, dsaEncoding: 'ieee-p1363' });
    } else if ([15, 16].includes(algorithm)) {
        const pair = crypto.generateKeyPairSync(algorithm === 15 ? 'ed25519' : 'ed448');
        key = Buffer.from(pair.publicKey.export({ format: 'jwk' }).x, 'base64url');
        sign = message => crypto.sign(null, message, pair.privateKey);
    } else if (algorithm === 18) {
        const pair = ml_dsa44.keygen(new Uint8Array(ml_dsa44.lengths.seed));
        key = Buffer.from(pair.publicKey);
        sign = message => Buffer.from(ml_dsa44.sign(message, pair.secretKey));
    } else if (algorithm === 19) {
        const pair = ml_dsa44.keygen(new Uint8Array(ml_dsa44.lengths.seed));
        key = Buffer.from(pair.publicKey);
        sign = message => Buffer.from(ml_dsa44.sign(message, pair.secretKey));
        return { data: { flags, protocol: 3, algorithm, key }, sign, secretKey: pair.secretKey };
    } else {
        throw new Error(`Unsupported test algorithm: ${algorithm}`);
    }

    return { data: { flags, protocol: 3, algorithm, key }, sign };
}

function encodeTestDnsName(name) {
    const chunks = [];
    for (const label of name.replace(/\.$/, '').toLowerCase().split('.')) {
        chunks.push(Buffer.from([label.length]), Buffer.from(label, 'ascii'));
    }
    chunks.push(Buffer.from([0]));
    return Buffer.concat(chunks);
}

function encodeTestRdata(type, data) {
    if (type === 'A') return Buffer.from(data.split('.').map(Number));
    if (type === 'AAAA') {
        const rdata = Buffer.alloc(16);
        data.split(':').forEach((part, index) => rdata.writeUInt16BE(parseInt(part, 16), index * 2));
        return rdata;
    }
    if (type === 'CNAME' || type === 'NS' || type === 'DNAME') return encodeTestDnsName(data);
    if (type === 'MX') {
        const preference = Buffer.alloc(2);
        preference.writeUInt16BE(data.preference);
        return Buffer.concat([preference, encodeTestDnsName(data.exchange)]);
    }
    if (type === 'TXT') {
        return Buffer.concat(data.map(chunk => Buffer.concat([Buffer.from([chunk.length]), chunk])));
    }
    if (type === 'CAA') {
        return Buffer.concat([
            Buffer.from([data.flags, Buffer.byteLength(data.tag)]),
            Buffer.from(data.tag), Buffer.from(data.value)
        ]);
    }
    if (type === 'SRV') {
        const header = Buffer.alloc(6);
        header.writeUInt16BE(data.priority, 0);
        header.writeUInt16BE(data.weight, 2);
        header.writeUInt16BE(data.port, 4);
        return Buffer.concat([header, encodeTestDnsName(data.target)]);
    }
    if (type === 'NSEC' || type === 'NSEC3') return dnsPacket.record(type).encode(data).subarray(2);
    if (type === 'DNSKEY') return buildDnskeyFullRdata(data);
    if (type === 'DS') {
        const rdata = Buffer.alloc(4 + data.digest.length);
        rdata.writeUInt16BE(data.keyTag, 0);
        rdata.writeUInt8(data.algorithm, 2);
        rdata.writeUInt8(data.digestType, 3);
        Buffer.from(data.digest).copy(rdata, 4);
        return rdata;
    }
    throw new Error(`Unsupported test RR type: ${type}`);
}

function makeMtlSignedLadder(signingKey, sid, rungs) {
    const signedLadder = Buffer.alloc(36 + rungs.length * 32);
    sid.copy(signedLadder, 2);
    signedLadder.writeUInt16BE(rungs.length, 34);
    rungs.forEach((rung, index) => {
        const offset = 36 + index * 32;
        signedLadder.writeBigUInt64BE(BigInt(rung.left), offset);
        signedLadder.writeBigUInt64BE(BigInt(rung.right), offset + 8);
        rung.hash.copy(signedLadder, offset + 16);
    });
    const signature = Buffer.from(ml_dsa44.sign(signedLadder, signingKey.secretKey));
    const signatureLength = Buffer.alloc(4);
    signatureLength.writeUInt32BE(signature.length);
    return Buffer.concat([signedLadder, signatureLength, signature]);
}

function makeMtlRrsigSignature(message, signingKey) {
    const sid = crypto.randomBytes(32);
    const randomizer = crypto.randomBytes(16);
    const condensed = Buffer.alloc(76);
    sid.copy(condensed, 2);
    randomizer.copy(condensed, 34);
    const leafHash = Buffer.from(cshake128(Buffer.concat([
        sid, randomizer, condensed.subarray(50, 58), Buffer.from([0]), message
    ]), { dkLen: 16, personalization: Buffer.from('MTLLEAF') }));
    const signedLadder = makeMtlSignedLadder(signingKey, sid, [{
        left: 0,
        right: 0,
        hash: leafHash
    }]);
    return Buffer.concat([condensed, signedLadder]);
}

function makeSignedRrsig(owner, signerName, type, records, signingKey, overrides = {}) {
    const typeCode = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DNAME: 39, DS: 43, NSEC: 47, DNSKEY: 48, NSEC3: 50, CAA: 257 }[type];
    const fullKeyRdata = buildDnskeyFullRdata(signingKey.data);
    const now = Math.floor(Date.now() / 1000);
    const data = {
        typeCovered: type,
        algorithm: signingKey.data.algorithm,
        labels: owner.split('.').length,
        originalTTL: 300,
        expiration: now + 3600,
        inception: now - 60,
        keyTag: calculateKeyTag(signingKey.data.algorithm, fullKeyRdata),
        signersName: signerName,
        ...overrides
    };
    const signatureHeader = Buffer.alloc(18);
    signatureHeader.writeUInt16BE(typeCode, 0);
    signatureHeader.writeUInt8(data.algorithm, 2);
    signatureHeader.writeUInt8(data.labels, 3);
    signatureHeader.writeUInt32BE(data.originalTTL, 4);
    signatureHeader.writeUInt32BE(data.expiration, 8);
    signatureHeader.writeUInt32BE(data.inception, 12);
    signatureHeader.writeUInt16BE(data.keyTag, 16);

    const ownerName = encodeTestDnsName(owner);
    const rrsetWire = records.map(record => encodeTestRdata(type, record.data)).sort(Buffer.compare).map(rdata => {
        const rrHeader = Buffer.alloc(10);
        rrHeader.writeUInt16BE(typeCode, 0);
        rrHeader.writeUInt16BE(1, 2);
        rrHeader.writeUInt32BE(data.originalTTL, 4);
        rrHeader.writeUInt16BE(rdata.length, 8);
        return Buffer.concat([ownerName, rrHeader, rdata]);
    });
    const signedData = Buffer.concat([signatureHeader, encodeTestDnsName(data.signersName), ...rrsetWire]);
    const signature = data.algorithm === 19
        ? makeMtlRrsigSignature(signedData, signingKey)
        : signingKey.sign(signedData);
    return { name: owner, type: 'RRSIG', data: { ...data, signature } };
}

const recordTypeFixtures = [
    {
        type: 'A',
        data: ['192.0.2.44', '192.0.2.45'],
        tampered: ['192.0.2.46']
    },
    {
        type: 'AAAA',
        data: ['2001:db8:0:0:0:0:0:44', '2001:db8:0:0:0:0:0:45'],
        tampered: ['2001:db8:0:0:0:0:0:46']
    },
    {
        type: 'CNAME',
        data: ['alias.example.test'],
        tampered: ['other.example.test']
    },
    {
        type: 'MX',
        data: [{ preference: 10, exchange: 'mail.example.test' }, { preference: 20, exchange: 'backup.example.test' }],
        tampered: [{ preference: 11, exchange: 'mail.example.test' }, { preference: 10, exchange: 'other.example.test' }]
    },
    {
        type: 'NS',
        data: ['ns1.example.test', 'ns2.example.test'],
        tampered: ['ns3.example.test']
    },
    {
        type: 'TXT',
        data: [[Buffer.from('v=spf1 '), Buffer.from('-all')], [Buffer.alloc(0), Buffer.from([0, 127, 255])]],
        tampered: [
            [Buffer.from('v=spf1 '), Buffer.from('~all')],
            [Buffer.from('v=spf1 -all')],
            [Buffer.from('-all'), Buffer.from('v=spf1 ')]
        ]
    },
    {
        type: 'CAA',
        data: [{ flags: 0, tag: 'issue', value: 'ca.example.test' }, { flags: 128, tag: 'iodef', value: 'mailto:admin@example.test' }],
        tampered: [
            { flags: 128, tag: 'issue', value: 'ca.example.test' },
            { flags: 0, tag: 'issuewild', value: 'ca.example.test' },
            { flags: 0, tag: 'issue', value: 'other.example.test' }
        ]
    },
    {
        type: 'SRV',
        data: [{ priority: 10, weight: 20, port: 443, target: 'service.example.test' }, { priority: 30, weight: 40, port: 8443, target: 'backup.example.test' }],
        tampered: [
            { priority: 11, weight: 20, port: 443, target: 'service.example.test' },
            { priority: 10, weight: 21, port: 443, target: 'service.example.test' },
            { priority: 10, weight: 20, port: 444, target: 'service.example.test' },
            { priority: 10, weight: 20, port: 443, target: 'other.example.test' }
        ]
    }
];

for (const fixture of recordTypeFixtures) {
    test(`${fixture.type}のRRSIGを全対応アルゴリズムで検証し、RDATAと署名の改ざんを拒否する`, () => {
        const domain = 'host.child.example.test';
        const records = fixture.data.map(data => ({ name: domain, type: fixture.type, ttl: 60, data }));
        for (const algorithm of [5, 7, 8, 10, 13, 14, 15, 16, 18]) {
            const signingKey = makeSigningKey(algorithm);
            const dnskey = { name: 'child.example.test', type: 'DNSKEY', data: signingKey.data };
            // Sign independently of dns-packet so encoder changes cannot change both sides of the test.
            const signature = makeSignedRrsig(domain, dnskey.name, fixture.type, records, signingKey);
            const verify = (rrset, rrsig = signature) => verifyRecordRrsig(rrset, rrsig, dnskey, domain).verified;
            assert.equal(verify(records), true, `algorithm ${algorithm}`);
            assert.equal(verify([...records].reverse().map(record => ({ ...record, ttl: 1 }))), true,
                `algorithm ${algorithm}: RRset order and current TTL do not affect the signature`);
            for (const data of fixture.tampered) {
                assert.equal(verify([{ ...records[0], data }, ...records.slice(1)]), false,
                    `algorithm ${algorithm}: altered ${fixture.type} RDATA`);
            }
            if (records.length > 1) {
                assert.equal(verify(records.slice(1)), false, `algorithm ${algorithm}: missing RR`);
            }
            const corrupted = {
                ...signature, data: { ...signature.data, signature: Buffer.from(signature.data.signature) }
            };
            corrupted.data.signature[0] ^= 1;
            assert.equal(verify(records, corrupted), false, `algorithm ${algorithm}: altered signature`);
        }
    });
}

test('ドメイン名を検証する', () => {
    assert.deepEqual(validateDomainName('Example.COM.'), { valid: true });
    assert.equal(validateDomainName('example.com;').valid, false);
    assert.equal(validateDomainName('not a domain').valid, false);
    assert.equal(validateDomainName('').valid, false);
    assert.equal(validateDomainName('a'.repeat(254)).valid, false);
});

test('ドメイン名を正規化する', () => {
    assert.equal(normalizeDomainName('WWW.Example.COM.'), 'www.example.com');
});

test('ドメイン名を正規化されたDNSワイヤ形式へ変換する', () => {
    assert.deepEqual(encodeDomainNameCanonical('WWW.Example.COM.'), Buffer.from([3, ...Buffer.from('www'), 7, ...Buffer.from('example'), 3, ...Buffer.from('com'), 0]));
});

test('クライアントごとに60回を許可し、61回目を制限して60秒後にリセットする', t => {
    let now = Date.now();
    t.mock.method(Date, 'now', () => now);
    const clientIp = `test-${Date.now()}-${Math.random()}`;
    for (let requestNumber = 0; requestNumber < 60; requestNumber++) {
        assert.deepEqual(checkRateLimit(clientIp), { allowed: true, remaining: 59 - requestNumber });
    }
    assert.deepEqual(checkRateLimit(clientIp), { allowed: false, remaining: 0, waitSeconds: 60 });
    assert.equal(checkRateLimit(`${clientIp}-other`).allowed, true);
    now += 17000;
    assert.deepEqual(checkRateLimit(clientIp), { allowed: false, remaining: 0, waitSeconds: 43 });
    now += 43000;
    assert.deepEqual(checkRateLimit(clientIp), { allowed: true, remaining: 59 });
});

test('DS と DNSKEY のダイジェストが一致する', () => {
    const domain = 'example.test';
    const dnskeyData = makeDnskeyData();
    const dsRecord = makeDsForDnskey(domain, dnskeyData);
    const result = verifyDnskeyWithDs(domain, dnskeyData, dsRecord);

    assert.equal(result.match, true);
    assert.equal(result.keyTag, dsRecord.keyTag);
});

test('固定DNSKEYベクトルからRFC形式のDSダイジェストを検証する', () => {
    const dnskeyData = { flags: 257, algorithm: 8, key: Buffer.from([1, 2, 3, 4]) };
    const result = verifyDnskeyWithDs('example.test', dnskeyData, {
        keyTag: 2063,
        algorithm: 8,
        digestType: 2,
        digest: Buffer.from('5647d64734bc6a8a06333a98e849a610960130e985c3814c5b65eb30e9136f4f', 'hex')
    });

    assert.equal(result.match, true);
    assert.equal(result.keyTag, 2063);
});

test('DS のダイジェスト不一致を検出する', () => {
    const domain = 'example.test';
    const dnskeyData = makeDnskeyData();
    const dsRecord = makeDsForDnskey(domain, dnskeyData);
    dsRecord.digest[0] ^= 0xff;
    const result = verifyDnskeyWithDs(domain, dnskeyData, dsRecord);

    assert.equal(result.match, false);
    assert.match(result.reason, /Digestが異なります/);
});

test('ML-DSA-44 の署名を検証する', () => {
    const { publicKey, secretKey } = ml_dsa44.keygen(new Uint8Array(ml_dsa44.lengths.seed));
    const message = Buffer.from('dnssec ml-dsa-44');
    const signature = Buffer.from(ml_dsa44.sign(message, secretKey));

    assert.deepEqual(
        verifyMLDSASignature(Buffer.from(publicKey), signature, message, 18),
        { verified: true, reason: '' }
    );

    signature[0] ^= 1;
    assert.equal(verifyMLDSASignature(Buffer.from(publicKey), signature, message, 18).verified, false);
});

test('未対応の DS Digest Type を拒否する', () => {
    const dnskeyData = makeDnskeyData();
    const result = verifyDnskeyWithDs('example.test', dnskeyData, {
        keyTag: 1,
        algorithm: 8,
        digestType: 99,
        digest: Buffer.alloc(32)
    });

    assert.equal(result.match, false);
    assert.match(result.reason, /未対応のDigest Type/);
});

test('RRSIG の未開始・期限切れを検出する', () => {
    const now = Math.floor(Date.now() / 1000);
    const notStarted = checkSignatureExpiration({ data: { inception: now + 60, expiration: now + 120 } });
    const expired = checkSignatureExpiration({ data: { inception: now - 120, expiration: now - 60 } });

    assert.equal(notStarted.valid, false);
    assert.match(notStarted.reason, /まだ有効になっていません/);
    assert.equal(expired.valid, false);
    assert.match(expired.reason, /期限が切れています/);
});

test('対応する各DNSSEC署名アルゴリズムでRRSIGを検証し、改ざんを拒否する', () => {
    const domain = 'example.test';
    const records = [{ name: domain, type: 'A', data: '192.0.2.44' }];
    for (const algorithm of [5, 7, 8, 10, 13, 14, 15, 16, 18]) {
        const signingKey = makeSigningKey(algorithm);
        const dnskeyRecord = { name: domain, type: 'DNSKEY', data: signingKey.data };
        const signature = makeSignedRrsig(domain, domain, 'A', records, signingKey);
        assert.equal(verifyRecordRrsig(records, signature, dnskeyRecord, domain).verified, true, `algorithm ${algorithm}`);

        signature.data.signature[0] ^= 1;
        assert.equal(verifyRecordRrsig(records, signature, dnskeyRecord, domain).verified, false, `algorithm ${algorithm}`);
    }
});

test('ゾーン頂点でもAレコードDNSSEC検証を開始する', () => {
    const validation = createARecordValidation();

    assert.equal(validation.queried, true);
    assert.equal(validation.recordsFound, false);
    assert.deepEqual(validation.signatures, []);
});

test('全信頼連鎖とAレコード署名が有効な場合だけ検証成功とする', () => {
    const diagram = {
        checks: { dsSignature: true, dnskeySignature: true, dsKeyMatch: true },
        child: { aRecordValidation: { queried: true, recordsFound: true, signatures: [{ trustChainVerified: true }] } }
    };

    assert.equal(isValidationSuccessful(diagram), true);
    diagram.checks.dsSignature = false;
    assert.equal(isValidationSuccessful(diagram), false);
    diagram.checks.dsSignature = true;
    diagram.child.aRecordValidation.signatures[0].trustChainVerified = false;
    assert.equal(isValidationSuccessful(diagram), false);
});

test('Aレコードがない場合は有効な不在証明を検証成功の必須条件とする', () => {
    const diagram = {
        checks: { dsSignature: true, dnskeySignature: true, dsKeyMatch: true },
        child: { aRecordValidation: { queried: true, recordsFound: false, signatures: [], denialProof: { verified: true } } }
    };

    assert.equal(isValidationSuccessful(diagram), true);
    diagram.child.aRecordValidation.denialProof.verified = false;
    assert.equal(isValidationSuccessful(diagram), false);
    diagram.child.aRecordValidation.error = 'timeout';
    assert.equal(isValidationSuccessful(diagram), false);
});

test('親側NSECでNSあり・DSなしの委任点を検出する', () => {
    const proof = analyzeDsAbsenceProof('delegated.example.test', [{
        name: 'delegated.example.test',
        type: 'NSEC',
        data: { nextDomain: 'next.example.test', rrtypes: ['NS', 'NSEC', 'RRSIG'] }
    }]);

    assert.equal(proof.type, 'NSEC');
    assert.equal(proof.records.length, 1);
    assert.deepEqual(proof.diagnostics, []);
});

test('親側NSEC3の完全一致とOpt-OutでDS不在候補を検出する', () => {
    const domain = 'delegated.example.test';
    const salt = Buffer.from('a1b2', 'hex');
    const iterations = 2;
    const ownerHash = toBase32Hex(nsec3Hash(domain, salt, iterations));
    const exactProof = {
        name: `${ownerHash}.example.test`,
        type: 'NSEC3',
        data: { algorithm: 1, flags: 0, salt, iterations, nextDomain: Buffer.alloc(20), rrtypes: ['NS', 'SOA'] }
    };
    assert.equal(analyzeDsAbsenceProof(domain, [exactProof]).type, 'NSEC3');

    const optOutProof = {
        ...exactProof,
        name: `${'0'.repeat(32)}.example.test`,
        data: { ...exactProof.data, flags: 1, nextDomain: Buffer.alloc(20, 0xff), rrtypes: ['NS', 'SOA'] }
    };
    const optOutResult = analyzeDsAbsenceProof(domain, [optOutProof]);
    assert.equal(optOutResult.type, 'NSEC3');
    assert.match(optOutResult.diagnostics[0], /Opt-Out/);
});

test('DS応答だけでは未署名委任と判定せず、DSありの証明不成立も拒否する', () => {
    const noProof = analyzeDsAbsenceProof('delegated.example.test', []);
    const dsPresent = analyzeDsAbsenceProof('delegated.example.test', [{
        name: 'delegated.example.test',
        type: 'NSEC',
        data: { nextDomain: 'next.example.test', rrtypes: ['NS', 'DS', 'RRSIG'] }
    }]);

    assert.equal(noProof.records.length, 0);
    assert.equal(dsPresent.records.length, 0);
});

test('NSEC3終端一致はOpt-Outと親ゾーンとNOERRORが揃う場合だけ不整合候補とする', () => {
    const domain = 'delegated.example.test';
    const record = {
        name: `${'0'.repeat(32)}.example.test`,
        type: 'NSEC3',
        data: { algorithm: 1, flags: 1, salt: Buffer.alloc(0), iterations: 1, nextDomain: nsec3Hash(domain, Buffer.alloc(0), 1), rrtypes: ['SOA'] }
    };
    const mismatch = analyzeDsAbsenceProof(domain, [record]);
    assert.equal(mismatch.invalid, true);
    assert.match(mismatch.diagnostics[0], /Next.*終端/);
    assert.equal(analyzeDsAbsenceProof(domain, [{ ...record, data: { ...record.data, flags: 0 } }]).invalid, undefined);
    assert.equal(analyzeDsAbsenceProof(domain, [{ ...record, name: `${'0'.repeat(32)}.other.test` }]).invalid, undefined);
    assert.equal(analyzeDsAbsenceProof(domain, [record], 'SERVFAIL').invalid, undefined);
});

test('検証結果をSecure、Insecure、Bogus、判定不能に分類する', () => {
    const secureDiagram = {
        parent: { ds: [{ keyTag: 1 }] },
        checks: { dsSignature: true, dnskeySignature: true, dsKeyMatch: true },
        child: { aRecordValidation: { queried: true, recordsFound: true, signatures: [{ trustChainVerified: true }] } }
    };
    assert.equal(classifyValidationResult(secureDiagram).status, 'secure');
    const insecureResult = classifyValidationResult({ parent: { ds: [], dsAbsenceProof: { verified: true } } });
    assert.equal(insecureResult.status, 'insecure');
    assert.ok(insecureResult.nextChecks.length > 0);
    assert.ok(insecureResult.nextChecks.every(check => !check.startsWith('・')));

    const bogusResult = classifyValidationResult({ parent: { ds: [{ keyTag: 1 }] }, checks: { dsKeyMatch: false }, child: { dnskey: [{ keyTag: 2 }] } });
    assert.equal(bogusResult.status, 'bogus');
    assert.ok(bogusResult.nextChecks.length > 0);
    assert.ok(bogusResult.nextChecks.every(check => !check.startsWith('・')));

    const timeoutResult = classifyValidationResult(secureDiagram, true);
    assert.equal(timeoutResult.status, 'indeterminate');
    assert.ok(timeoutResult.nextChecks.every(check => !check.startsWith('・')));
});

test('NSEC3によるAレコード不存在証明を検出する', () => {
    const domain = 'www.example.test';
    const salt = Buffer.from('a1b2', 'hex');
    const iterations = 2;
    const ownerHash = toBase32Hex(nsec3Hash(domain, salt, iterations));
    const proof = {
        name: `${ownerHash}.example.test`,
        type: 'NSEC3',
        data: { algorithm: 1, salt, iterations, rrtypes: ['SOA'] }
    };

    assert.equal(findARecordNodataProof(domain, [proof]), proof);
    assert.equal(findARecordNodataProof(domain, [{
        ...proof,
        data: { ...proof.data, rrtypes: ['A', 'SOA'] }
    }]), null);
});

test('NSEC3のtype bitmapがAを示すNODATA証明の不成立理由を返す', () => {
    const domain = 'target.type.mismatch.nsec3.rsasha256.dnssec-check.jp';
    const salt = Buffer.alloc(0);
    const iterations = 1;
    const ownerHash = toBase32Hex(nsec3Hash(domain, salt, iterations));
    const result = analyzeARecordNodataProof(domain, [{
        name: `${ownerHash}.type.mismatch.nsec3.rsasha256.dnssec-check.jp`,
        type: 'NSEC3',
        data: { algorithm: 1, salt, iterations, rrtypes: ['A', 'SOA'] }
    }]);

    assert.equal(result.record, null);
    assert.match(result.diagnostics.join('\n'), /NSEC3のtype bitmapにAが含まれるため/);
});

test('NSECのtype bitmapで選択したレコード種別のNODATA証明を判定する', () => {
    const domain = 'www.example.test';
    const denialRecord = { name: domain, type: 'NSEC', data: { rrtypes: ['A', 'SOA'] } };

    assert.equal(analyzeRecordNodataProof(domain, 'AAAA', [denialRecord]).record, denialRecord);
    assert.match(analyzeRecordNodataProof(domain, 'A', [denialRecord]).diagnostics.join('\n'), /Aが含まれる/);
});

test('NSEC による NXDOMAIN 証明を構成する', () => {
    const proof = findNxDomainProof('missing.child.example.test', [
        { name: 'child.example.test', type: 'NSEC', data: { nextDomain: 'next.example.test', rrtypes: ['NS'] } },
        { name: 'a.example.test', type: 'NSEC', data: { nextDomain: 'z.example.test', rrtypes: [] } }
    ]);

    assert.deepEqual(proof.diagnostics, []);
    assert.equal(proof.records.length, 3);
    assert.deepEqual(proof.observedNsec, [
        { name: 'child.example.test', nextDomain: 'next.example.test' },
        { name: 'a.example.test', nextDomain: 'z.example.test' }
    ]);
});

test('別の NSEC が存在する自己ループ NSEC を NXDOMAIN 証明に使わない', () => {
    const proof = findNxDomainProof('b.cover.example.test', [
        { name: 'aaaa.cover.example.test', type: 'NSEC', data: { nextDomain: 'localhost.cover.example.test', rrtypes: ['NSEC'] } },
        { name: 'cover.example.test', type: 'NSEC', data: { nextDomain: 'cover.example.test', rrtypes: ['SOA', 'NSEC'] } }
    ]);

    assert.deepEqual(proof.records, []);
    assert.match(proof.diagnostics.join('\n'), /ワイルドカード/);
});

test('NSEC3 による NXDOMAIN 証明を構成する', () => {
    const domain = 'missing.child.example.test';
    const salt = Buffer.from('0102', 'hex');
    const iterations = 1;
    const closestEncloser = 'child.example.test';
    const closestHash = toBase32Hex(nsec3Hash(closestEncloser, salt, iterations));
    const broadOwner = '0'.repeat(32);
    const broadNext = Buffer.alloc(20, 0xff);
    const records = [
        {
            name: `${closestHash}.example.test`,
            type: 'NSEC3',
            data: { algorithm: 1, salt, iterations, nextDomain: Buffer.alloc(20), rrtypes: [] }
        },
        {
            name: `${broadOwner}.example.test`,
            type: 'NSEC3',
            data: { algorithm: 1, salt, iterations, nextDomain: broadNext, rrtypes: [] }
        }
    ];
    const proof = findNxDomainProof(domain, records);

    assert.deepEqual(proof.diagnostics, []);
    assert.equal(proof.records.length, 3);
    assert.equal(proof.observedNsec3.length, 2);
});

test('別の NSEC3 が存在する自己ループ NSEC3 を NXDOMAIN 証明に使わない', () => {
    const domain = 'd.cover.mismatch.nsec3.rsasha256.dnssec-check.jp';
    const zone = 'cover.mismatch.nsec3.rsasha256.dnssec-check.jp';
    const records = [
        {
            name: `RJ3NBAJD8F317DC9PTEB4NU1KUHKANKR.${zone}`,
            type: 'NSEC3',
            data: { algorithm: 1, salt: Buffer.alloc(0), iterations: 1, nextDomain: Buffer.from('0227728663325e074b1d265da065c14121a90e68', 'hex'), rrtypes: ['NS', 'SOA'] }
        },
        {
            name: `616T0P4F7D40NUOI4AKBQQJJSP37KJGI.${zone}`,
            type: 'NSEC3',
            data: { algorithm: 1, salt: Buffer.alloc(0), iterations: 1, nextDomain: Buffer.from('4f2e5aa3eff30fb4f96f1267bdc3ec85a5a2539f', 'hex'), rrtypes: ['A'] }
        },
        {
            name: `F7JI3MDI05SUMC1DNS8VH1CQKK2FFUVF.${zone}`,
            type: 'NSEC3',
            data: { algorithm: 1, salt: Buffer.alloc(0), iterations: 1, nextDomain: Buffer.from('79e721d9b20179eb302dbf11f8859aa504f7fbef', 'hex'), rrtypes: ['A', 'AAAA'] }
        }
    ];

    const proof = findNxDomainProof(domain, records);

    assert.deepEqual(proof.records, []);
    assert.match(proof.diagnostics.join('\n'), /ワイルドカード/);
});

test('Aレコード解決を dns-self-resolver に委譲する', async () => {
    const result = await getARecord('host.glue-fallback.test', {
        resolveHostnameIPv4Self: async hostname => {
            assert.equal(hostname, 'host.glue-fallback.test');
            return '192.0.2.20';
        }
    });

    assert.equal(result, '192.0.2.20');
});

test('既知のネームサーバー情報を自己解決へ渡す', async () => {
    let dependencies;
    const result = await getARecord('known.example.test', {
        knownAddresses: new Map([['known.example.test', '192.0.2.21']]),
        dnsResponseCache: new Map(),
        resolveHostnameIPv4Self: async (hostname, receivedDependencies) => {
            assert.equal(hostname, 'known.example.test');
            dependencies = receivedDependencies;
            return '192.0.2.21';
        }
    });

    assert.equal(result, '192.0.2.21');
    assert.ok(dependencies.knownAddresses instanceof Map);
    assert.ok(dependencies.dnsResponseCache instanceof Map);
});

test('DNSKEY の ZSK ビットを判定する', () => {
    assert.equal(isZoneSigningKey(256), true);
    assert.equal(isZoneSigningKey(257), true);
    assert.equal(isZoneSigningKey(0), false);
});

test('権威 SOA 応答からゾーン頂点を確定する', async () => {
    const result = await getZoneApex('www.example.test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async () => ({
            rcode: 'NOERROR',
            flags: dnsPacket.AUTHORITATIVE_ANSWER,
            answers: [{
                name: 'example.test',
                type: 'SOA',
                data: {
                    mname: 'ns.example.test',
                    rname: 'hostmaster.example.test',
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86400,
                    minimum: 300
                }
            }]
        })
    });

    assert.equal(result.zoneApex, 'example.test');
    assert.equal(result.parentNs, '');
    assert.equal(result.currentNs, '192.0.2.1');
});

test('初期ネームサーバー未指定時はルートブートストラップIPから探索する', async () => {
    let queriedServerIp;
    const result = await getZoneApex('example.test', {
        queryDirectlyUDP: async (domain, serverIp) => {
            queriedServerIp = serverIp;
            return {
                rcode: 'NOERROR',
                flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{ name: 'example.test', type: 'SOA', data: {} }]
            };
        }
    });

    assert.equal(queriedServerIp, ROOT_SERVER_BOOTSTRAP_IP);
    assert.equal(result.zoneApex, 'example.test');
});

test('ネームサーバー名はIPv4を優先し、AレコードがなければIPv6で解決する', async () => {
    const resolveHostnameIPv6Self = async () => '2001:db8::53';
    assert.equal(await getARecord('ns.dual.test', {
        resolveHostnameIPv4Self: async () => '192.0.2.53', resolveHostnameIPv6Self
    }), '192.0.2.53');
    assert.equal(await getARecord('ns.v6only.test', {
        resolveHostnameIPv4Self: async () => null, resolveHostnameIPv6Self
    }), '2001:db8::53');
    await assert.rejects(getARecord('ns.none.test', { resolveHostnameIPv4Self: async () => null }), /A\/AAAAレコード取得失敗/);
});

test('ルート referral の TLD glue を使って次の権威サーバーへ進む', async () => {
    const queriedServerIps = [];
    const result = await getZoneApex('com', {
        queryDirectlyUDP: async (domain, serverIp) => {
            queriedServerIps.push(serverIp);
            if (queriedServerIps.length === 1) {
                return {
                    rcode: 'NOERROR',
                    flags: 0,
                    authorities: [{ name: 'com', type: 'NS', data: 'a.gtld-servers.net' }],
                    additionals: [{ name: 'a.gtld-servers.net', type: 'A', data: '192.0.2.53' }]
                };
            }
            return {
                rcode: 'NOERROR',
                flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{ name: 'com', type: 'SOA', data: {} }]
            };
        }
    });

    assert.deepEqual(queriedServerIps, [ROOT_SERVER_BOOTSTRAP_IP, '192.0.2.53']);
    assert.equal(result.zoneApex, 'com');
});

test('ルート referral の例外アドレスも診断用に保持する', async () => {
    const result = await getZoneApex('com', {
        queryDirectlyUDP: async (_domain, serverIp) => serverIp === ROOT_SERVER_BOOTSTRAP_IP
            ? {
                rcode: 'NOERROR',
                flags: 0,
                authorities: [{ name: 'com', type: 'NS', data: 'ns.external.test' }],
                additionals: [{ name: 'ns.external.test', type: 'A', data: '192.0.2.53' }]
            }
            : {
                rcode: 'NOERROR',
                flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{ name: 'com', type: 'SOA', data: {} }]
            }
    });

    assert.deepEqual(result.childGlue, { 'ns.external.test': ['192.0.2.53'] });
});

test('TC付きreferralのNS一覧は不完全として扱う', async () => {
    let queries = 0;
    const result = await getZoneApex('www.child.example.test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async () => {
            queries++;
            if (queries === 1) return {
                rcode: 'NOERROR',
                authorities: [{ name: 'example.test', type: 'NS', data: 'ns.example.test' }],
                additionals: [{ name: 'ns.example.test', type: 'A', data: '192.0.2.2' }]
            };
            if (queries === 2) return {
                rcode: 'NOERROR',
                flags: dnsPacket.TRUNCATED_RESPONSE,
                authorities: [{ name: 'child.example.test', type: 'NS', data: 'ns.child.example.test' }],
                additionals: [{ name: 'ns.child.example.test', type: 'A', data: '192.0.2.3' }]
            };
            return {
                rcode: 'NOERROR',
                flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{ name: 'child.example.test', type: 'SOA', data: {} }]
            };
        }
    });

    assert.equal(result.zoneApex, 'child.example.test');
    assert.equal(result.childDelegationComplete, false);
});

test('SERVFAIL応答に含まれるNS一覧を完全な委任として扱わない', async () => {
    let queries = 0;
    const result = await getZoneApex('www.child.example.test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async () => {
            queries++;
            if (queries === 1) return {
                rcode: 'SERVFAIL',
                authorities: [{ name: 'child.example.test', type: 'NS', data: 'ns.child.example.test' }],
                additionals: [{ name: 'ns.child.example.test', type: 'A', data: '192.0.2.2' }]
            };
            return {
                rcode: 'NOERROR',
                flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{ name: 'child.example.test', type: 'SOA', data: {} }]
            };
        }
    });

    assert.equal(result.zoneApex, 'child.example.test');
    assert.equal(result.childDelegationComplete, false);
});

for (const scenario of [
    { label: 'in-domain AはNS順で優先', initial: ROOT_SERVER_BOOTSTRAP_IP,
        ns: ['ns2.com', 'ns1.com'], addresses: [
            { name: 'ns1.com', type: 'A', data: '192.0.2.1' },
            { name: 'ns2.com', type: 'A', data: '192.0.2.2' }
        ], expected: '192.0.2.2' },
    { label: 'ルート例外よりin-domain Aを優先', initial: ROOT_SERVER_BOOTSTRAP_IP,
        ns: ['external.net', 'ns1.com'], addresses: [
            { name: 'external.net', type: 'A', data: '192.0.2.3' },
            { name: 'ns1.com', type: 'A', data: '192.0.2.1' }
        ], expected: '192.0.2.1' },
    { label: 'ルート例外のAはADDITIONAL順', initial: ROOT_SERVER_BOOTSTRAP_IP,
        ns: ['ns1.external.net', 'ns2.external.net'], addresses: [
            { name: 'ns2.external.net', type: 'A', data: '192.0.2.2' },
            { name: 'ns1.external.net', type: 'A', data: '192.0.2.1' }
        ], expected: '192.0.2.2' },
    { label: 'ルート以外ではout-of-domain Aを使わない', initial: '192.0.2.10',
        ns: ['ns1.external.net', 'ns2.external.net'], addresses: [
            { name: 'ns2.external.net', type: 'A', data: '192.0.2.2' }
        ], expected: '192.0.2.53', resolved: 'ns1.external.net' },
    { label: 'AAAAだけならin-domain AAAAをNS順で使う', initial: ROOT_SERVER_BOOTSTRAP_IP,
        ns: ['NS1.COM.', 'ns2.com'], addresses: [
            { name: 'ns2.com', type: 'AAAA', data: '2001:db8::2' },
            { name: 'ns1.com', type: 'AAAA', data: '2001:db8::1' }
        ], expected: '2001:db8::1' },
    { label: 'AがあればAAAAより優先', initial: ROOT_SERVER_BOOTSTRAP_IP,
        ns: ['ns1.com', 'ns2.com'], addresses: [
            { name: 'ns1.com', type: 'AAAA', data: '2001:db8::1' },
            { name: 'ns2.com', type: 'A', data: '192.0.2.2' }
        ], expected: '192.0.2.2' }
]) {
    test(`共通referral候補でもDNSSEC探索は1候補を選択: ${scenario.label}`, async () => {
        const queried = [];
        const resolved = [];
        const result = await getZoneApex('com', {
            initialNameserver: scenario.initial,
            resolveHostnameIPv4Self: async name => {
                resolved.push(name);
                return '192.0.2.53';
            },
            queryDirectlyUDP: async (name, serverIp) => {
                queried.push(serverIp);
                return queried.length === 1 ? {
                    rcode: 'NOERROR', flags: 0,
                    authorities: scenario.ns.map(data => ({ name: 'COM.', type: 'NS', data })),
                    additionals: scenario.addresses
                } : {
                    rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER,
                    answers: [{ name: 'com', type: 'SOA', data: {} }]
                };
            }
        });
        assert.deepEqual(queried, [scenario.initial, scenario.expected]);
        assert.deepEqual(resolved, scenario.resolved ? [scenario.resolved] : []);
        assert.equal(result.zoneApex, 'com');
        assert.deepEqual(result.childNameservers, scenario.ns);
    });
}

test('共有リゾルバーへDOビット付き問い合わせを渡してDNSSECリソースレコードを抽出する', async () => {
    const result = await getResourceRecord('example.test', '192.0.2.3', 'A', {
        queryDirectlyUDP: async (domain, serverIp, cache, qType, queryOptions) => {
            assert.equal(domain, 'example.test');
            assert.equal(serverIp, '192.0.2.3');
            assert.ok(cache instanceof Map);
            assert.equal(qType, 'A');
            assert.deepEqual(queryOptions, { useEdns: true, dnssecOk: true });
            return {
                rcode: 'NOERROR',
                answers: [{ name: 'example.test', type: 'A', data: '192.0.2.10' }],
                authorities: []
            };
        }
    });

    assert.deepEqual(result.resourceRecords.map(record => record.data), ['192.0.2.10']);
});

test('CDS/CDNSKEYの提案と親DSの差分を検出する', async () => {
    const domain = 'example.test';
    const key = makeDnskeyData();
    const ds = makeDsForDnskey(domain, key);
    const cds = Buffer.concat([Buffer.from([ds.keyTag >> 8, ds.keyTag & 255, ds.algorithm, ds.digestType]), ds.digest]);
    const cdnskey = buildDnskeyFullRdata(key);
    const queryDirectlyUDP = async (name, ip, cache, type) => ({
        rcode: 'NOERROR',
        answers: [{ name, type, data: type === 'CDS' ? cds : cdnskey }]
    });
    const parentDsInfo = { rcode: 'NOERROR', resourceRecords: [{ name: domain, type: 'DS', data: ds }] };
    const matching = await diagnoseDsProposals(domain, parentDsInfo, '192.0.2.1', { queryDirectlyUDP });
    assert.equal(matching.cds.status, 'match');
    assert.equal(matching.cdnskey.status, 'match');
    parentDsInfo.resourceRecords[0].data = { ...ds, digest: Buffer.alloc(32, 9) };
    const changed = await diagnoseDsProposals(domain, parentDsInfo, '192.0.2.1', { queryDirectlyUDP });
    assert.equal(changed.cds.status, 'different');
    assert.equal(changed.cdnskey.status, 'different');
    assert.equal(changed.cds.toAdd.length, 1);
    assert.equal(changed.cds.toRemove.length, 1);
});

test('CDNSKEY由来の候補はSHA-1を避け、公開されたSHA-1 CDSは警告付きで比較する', async () => {
    const domain = 'example.test';
    const key = makeDnskeyData();
    const sha1Ds = makeDsForDnskey(domain, key, 1);
    const sha384Ds = makeDsForDnskey(domain, key, 4);
    const cdnskey = buildDnskeyFullRdata(key);
    const queryDirectlyUDP = async (name, ip, cache, type) => ({
        rcode: 'NOERROR',
        answers: [{ name, type, data: type === 'CDS'
            ? Buffer.concat([Buffer.from([sha1Ds.keyTag >> 8, sha1Ds.keyTag & 255, sha1Ds.algorithm, sha1Ds.digestType]), sha1Ds.digest])
            : cdnskey }]
    });

    const sha1OnlyParent = { rcode: 'NOERROR', resourceRecords: [{ name: domain, type: 'DS', data: sha1Ds }] };
    const sha1OnlyResult = await diagnoseDsProposals(domain, sha1OnlyParent, '192.0.2.1', { queryDirectlyUDP });
    assert.equal(sha1OnlyResult.cds.status, 'match');
    assert.equal(sha1OnlyResult.cds.proposed[0].digestType, 1);
    assert.equal(sha1OnlyResult.cdnskey.status, 'different');
    assert.deepEqual(sha1OnlyResult.cdnskey.digestTypes, [2]);
    assert.deepEqual(sha1OnlyResult.cdnskey.toAdd.map(record => record.digestType), [2]);
    assert.deepEqual(sha1OnlyResult.cdnskey.toRemove.map(record => record.digestType), [1]);
    assert.ok(sha1OnlyResult.notes.some(note => note.includes('RFC 9904') && note.includes('SHA-1')));

    const mixedParent = {
        rcode: 'NOERROR',
        resourceRecords: [
            { name: domain, type: 'DS', data: sha1Ds },
            { name: domain, type: 'DS', data: sha384Ds }
        ]
    };
    const mixedResult = await diagnoseDsProposals(domain, mixedParent, '192.0.2.1', { queryDirectlyUDP });
    assert.deepEqual(mixedResult.cdnskey.digestTypes, [2, 4]);
    assert.deepEqual(mixedResult.cdnskey.proposed.map(record => record.digestType), [2, 4]);
});

test('提案なし・削除シグナル・問い合わせ失敗を区別する', async () => {
    const domain = 'example.test';
    const ds = makeDsForDnskey(domain, makeDnskeyData());
    const parent = { rcode: 'NOERROR', resourceRecords: [{ name: domain, data: ds }] };
    const absent = await diagnoseDsProposals(domain, parent, '192.0.2.1', {
        queryDirectlyUDP: async () => ({ rcode: 'NOERROR', answers: [] })
    });
    assert.equal(absent.cds.status, 'absent');
    assert.equal(absent.cdnskey.status, 'absent');
    assert.equal(absent.cds.toRemove.length, 1);
    const deletion = await diagnoseDsProposals(domain, parent, '192.0.2.1', {
        queryDirectlyUDP: async (name, ip, cache, type) => ({ rcode: 'NOERROR', answers: [{ name, type, data: type === 'CDS' ? Buffer.alloc(5) : Buffer.from([0, 0, 3, 0, 0]) }] })
    });
    assert.equal(deletion.cds.status, 'delete');
    assert.equal(deletion.cdnskey.status, 'delete');
    const mixed = await diagnoseDsProposals(domain, parent, '192.0.2.1', {
        queryDirectlyUDP: async (name, ip, cache, type) => ({
            rcode: 'NOERROR',
            answers: [
                { name, type, data: type === 'CDS' ? Buffer.alloc(5) : Buffer.from([0, 0, 3, 0, 0]) },
                { name, type, data: type === 'CDS'
                    ? Buffer.concat([Buffer.from([ds.keyTag >> 8, ds.keyTag & 255, ds.algorithm, ds.digestType]), ds.digest])
                    : buildDnskeyFullRdata(makeDnskeyData()) }
            ]
        })
    });
    assert.equal(mixed.cds.status, 'invalid');
    assert.equal(mixed.cdnskey.status, 'invalid');
    const failed = await diagnoseDsProposals(domain, parent, '192.0.2.1', {
        queryDirectlyUDP: async (name, ip, cache, type) => type === 'CDS' ? { error: 'TIMEOUT' } : { rcode: 'SERVFAIL' }
    });
    assert.equal(failed.cds.status, 'error');
    assert.equal(failed.cdnskey.status, 'error');
    let unknownParentQueries = 0;
    const unknownParent = await diagnoseDsProposals(domain, null, '192.0.2.1', {
        queryDirectlyUDP: async (name, ip, cache, type) => {
            unknownParentQueries++;
            return { rcode: 'NOERROR', answers: [{ name, type, data: type === 'CDS'
                ? Buffer.concat([Buffer.from([ds.keyTag >> 8, ds.keyTag & 255, ds.algorithm, ds.digestType]), ds.digest])
                : buildDnskeyFullRdata(makeDnskeyData()) }] };
        }
    });
    assert.equal(unknownParent.parentDsKnown, false);
    assert.equal(unknownParent.cds.status, 'unverified');
    assert.equal(unknownParent.cdnskey.status, 'unverified');
    assert.equal(unknownParentQueries, 2);
});

test('削除要求と不在・更新・他レコードの混在を不一致と判定する', async () => {
    const name = 'example.test';
    const key = makeDnskeyData();
    const ds = makeDsForDnskey(name, key);
    const parent = { rcode: 'NOERROR', resourceRecords: [{ name, data: ds }] };
    const delegation = { complete: true, nameservers: ['ns.example.test'] };
    const cds = Buffer.concat([Buffer.from([ds.keyTag >> 8, ds.keyTag & 255, ds.algorithm, ds.digestType]), ds.digest]);
    const deletes = { CDS: Buffer.alloc(5), CDNSKEY: Buffer.from([0, 0, 3, 0, 0]) };
    const updates = { CDS: cds, CDNSKEY: buildDnskeyFullRdata(key) };
    const run = async makeRecords => diagnoseProposalConsistency(name, parent, delegation, {
        resolveAddresses: async () => ['192.0.2.1', '192.0.2.2'],
        queryDirectlyUDP: async (domain, ip, cache, type) => ({
            rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER,
            answers: makeRecords(ip, type).map(data => ({ name: domain, type, data })),
            authorities: [{ name: domain, type: 'SOA', data: {} }]
        })
    });
    assert.equal((await run((ip, type) => [deletes[type]])).status, 'consistent');
    assert.equal((await run((ip, type) => [deletes[type], deletes[type]])).status, 'consistent');
    assert.equal((await run((ip, type) => ip.endsWith('.1') ? [deletes[type]] : [])).status, 'inconsistent');
    assert.equal((await run((ip, type) => ip.endsWith('.1') ? [deletes[type]] : [updates[type]])).status, 'inconsistent');
    assert.equal((await run((ip, type) => type === 'CDS' ? [deletes[type]] : [])).status, 'inconsistent');
    assert.equal((await run((ip, type) => [deletes[type], updates[type]])).status, 'inconsistent');
});

test('CDSとCDNSKEYの順序が異なっても提案の不一致としない', async () => {
    const domain = 'example.test';
    const keys = [makeDnskeyData(), { ...makeDnskeyData(), key: Buffer.from('next-public-key') }];
    const dsRecords = keys.map(key => makeDsForDnskey(domain, key));
    const parent = { rcode: 'NOERROR', resourceRecords: dsRecords.map(data => ({ name: domain, data })) };
    const result = await diagnoseDsProposals(domain, parent, '192.0.2.1', {
        queryDirectlyUDP: async (name, ip, cache, type) => ({
            rcode: 'NOERROR',
            answers: type === 'CDS'
                ? dsRecords.map(data => ({ name, type, data: Buffer.concat([Buffer.from([data.keyTag >> 8, data.keyTag & 255, data.algorithm, data.digestType]), data.digest]) })).reverse()
                : keys.map(data => ({ name, type, data: buildDnskeyFullRdata(data) }))
        })
    });
    assert.equal(result.cds.status, 'match');
    assert.equal(result.cdnskey.status, 'match');
    assert.deepEqual(result.notes, []);
});

test('CDS/CDNSKEYを委任NSの全アドレスとglueで比較し、失敗を未確認にする', async () => {
    const name = 'example.test';
    const key = makeDnskeyData();
    const ds = makeDsForDnskey(name, key);
    const parent = { rcode: 'NOERROR', resourceRecords: [{ name, data: ds }] };
    const cds = Buffer.concat([Buffer.from([ds.keyTag >> 8, ds.keyTag & 255, ds.algorithm, ds.digestType]), ds.digest]);
    const delegation = { complete: true, nameservers: ['ns1.example.test', 'ns2.example.test'],
        glue: { 'ns1.example.test': ['192.0.2.3'] } };
    const queried = [];
    const options = {
        resolveAddresses: async ns => ns.startsWith('ns1') ? ['192.0.2.1', '2001:db8::1'] : ['192.0.2.2'],
        queryDirectlyUDP: async (domain, ip, cache, type) => {
            queried.push(`${ip}/${type}`);
            return { rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{ name: domain, type, data: type === 'CDS' ? cds : buildDnskeyFullRdata(key) }] };
        }
    };
    const matching = await diagnoseProposalConsistency(name, parent, delegation, options);
    assert.equal(matching.status, 'consistent');
    assert.equal(matching.crossTypeDifferent, false);
    assert.equal(matching.servers.length, 4);
    assert.equal(queried.length, 8);
    assert.ok(queried.includes('192.0.2.3/CDS'));
    const failed = await diagnoseProposalConsistency(name, parent, delegation, {
        ...options,
        queryDirectlyUDP: async (...args) => args[1] === '192.0.2.2' ? { error: 'TIMEOUT' } : options.queryDirectlyUDP(...args)
    });
    assert.equal(failed.status, 'incomplete');
    const different = await diagnoseProposalConsistency(name, parent, delegation, {
        ...options,
        queryDirectlyUDP: async (...args) => args[1] === '192.0.2.2'
            ? { rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER, answers: [], authorities: [{ name, type: 'SOA', data: {} }] }
            : options.queryDirectlyUDP(...args)
    });
    assert.equal(different.status, 'inconsistent');
    const invalidNodata = await diagnoseProposalConsistency(name, parent, delegation, {
        ...options,
        queryDirectlyUDP: async () => ({ rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER, answers: [] })
    });
    assert.equal(invalidNodata.status, 'incomplete');
    const otherKey = { ...key, key: Buffer.from('different-public-key') };
    const crossType = await diagnoseProposalConsistency(name, parent, delegation, {
        ...options,
        queryDirectlyUDP: async (domain, ip, cache, type) => ({
            rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER,
            answers: [{ name: domain, type, data: type === 'CDS' ? cds : buildDnskeyFullRdata(otherKey) }]
        })
    });
    assert.equal(crossType.status, 'inconsistent');
    assert.equal(crossType.crossTypeDifferent, true);
    const splitResponses = await diagnoseProposalConsistency(name, parent, {
        complete: true, nameservers: ['ns1.example.test', 'ns2.example.test']
    }, {
        resolveAddresses: async ns => [ns.startsWith('ns1') ? '192.0.2.1' : '192.0.2.2'],
        queryDirectlyUDP: async (domain, ip, cache, type) => {
            if ((ip.endsWith('.1') && type === 'CDNSKEY') || (ip.endsWith('.2') && type === 'CDS')) return { error: 'TIMEOUT' };
            return { rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{ name: domain, type, data: type === 'CDS' ? cds : buildDnskeyFullRdata(otherKey) }] };
        }
    });
    assert.equal(splitResponses.status, 'inconsistent');
    assert.equal(splitResponses.crossTypeDifferent, true);
    assert.ok(splitResponses.errors.length);
    const unresolved = await diagnoseProposalConsistency(name, parent, delegation, {
        ...options, resolveAddresses: async () => { throw new Error('address lookup failed'); }
    });
    assert.equal(unresolved.status, 'incomplete');
    const truncated = await diagnoseProposalConsistency(name, parent, delegation, {
        ...options,
        queryDirectlyUDP: async (domain, ip, cache, type) => ({
            rcode: 'NOERROR',
            flags: dnsPacket.AUTHORITATIVE_ANSWER | dnsPacket.TRUNCATED_RESPONSE,
            answers: [{ name: domain, type, data: type === 'CDS' ? cds : buildDnskeyFullRdata(key) }]
        })
    });
    assert.equal(truncated.status, 'incomplete');
    assert.ok(truncated.servers.every(server => server.cds.status === 'error' && server.cdnskey.status === 'error'));
});

test('IP表記のNS名も検証リゾルバーで解決し、失敗時は未確認にする', async () => {
    let resolvedName;
    let queries = 0;
    const result = await diagnoseProposalConsistency('example.test', null, {
        complete: true, nameservers: ['8.8.4.4']
    }, {
        resolveAddresses: async name => {
            resolvedName = name;
            throw new Error('NS name resolution failed');
        },
        queryDirectlyUDP: async () => {
            queries++;
            return { rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER, answers: [] };
        }
    });

    assert.equal(resolvedName.replace(/\.$/, ''), '8.8.4.4');
    assert.equal(queries, 0);
    assert.equal(result.status, 'incomplete');
    assert.ok(result.errors.some(error => error.includes('NS name resolution failed')));
});

test('必須でない CDS ダイジェストの差分は整合性判定に使わない', async () => {
    const name = 'example.test';
    const key = makeDnskeyData();
    const ds = makeDsForDnskey(name, key);
    const optional = makeDsForDnskey(name, key, 4);
    const wire = data => Buffer.concat([Buffer.from([data.keyTag >> 8, data.keyTag & 255, data.algorithm, data.digestType]), data.digest]);
    const parent = { rcode: 'NOERROR', resourceRecords: [{ name, data: ds }, { name, data: optional }] };
    const result = await diagnoseProposalConsistency(name, parent, {
        complete: true, nameservers: ['ns.example.test']
    }, {
        resolveAddresses: async () => ['192.0.2.1', '192.0.2.2'],
        queryDirectlyUDP: async (domain, ip, cache, type) => ({
            rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER,
            answers: (type === 'CDNSKEY' ? [buildDnskeyFullRdata(key)] :
                ip.endsWith('.1') ? [wire(ds), wire(optional)] : [wire(ds)])
                .map(data => ({ name: domain, type, data }))
        })
    });
    assert.equal(result.status, 'consistent');
    assert.equal(result.crossTypeDifferent, false);
    assert.deepEqual(result.ignoredDigestTypes, [4]);
});

test('権威サーバー間のNS RRsetを順序に依存せず比較する', async () => {
    const result = await compareAuthorityRecordSets('child.example.test', ['ns1.test', 'ns2.test'], 'NS', {
        resolveAddresses: async hostname => hostname === 'ns1.test' ? ['192.0.2.1', '2001:db8::1'] : ['192.0.2.2'],
        queryDirectlyUDP: async (domain, serverIp, cache, type, queryOptions) => {
            assert.equal(domain, 'child.example.test');
            assert.equal(type, 'NS');
            assert.deepEqual(queryOptions, { useEdns: true, dnssecOk: true });
            const records = [
                { name: 'child.example.test', type: 'NS', data: 'ns1.child.test.' },
                { name: 'child.example.test', type: 'NS', data: 'ns2.child.test.' }
            ];
            return {
                rcode: 'NOERROR',
                answers: serverIp === '192.0.2.1' ? records : records.reverse(),
                authorities: []
            };
        }
    });

    assert.equal(result.complete, true);
    assert.equal(result.consistent, true);
    assert.equal(result.hasDifferences, false);
    assert.deepEqual(result.servers.map(server => server.recordCount), [2, 2, 2]);
});

test('権威サーバー間のDS差分と問い合わせ失敗を報告する', async () => {
    const result = await compareAuthorityRecordSets('child.example.test', ['ns1.test', 'ns2.test', 'ns3.test'], 'DS', {
        resolveAddresses: async hostname => ({
            'ns1.test': ['192.0.2.1'],
            'ns2.test': ['192.0.2.2'],
            'ns3.test': ['192.0.2.3']
        })[hostname],
        queryDirectlyUDP: async (domain, serverIp) => {
            if (serverIp === '192.0.2.3') return { error: 'TIMEOUT' };
            return {
                rcode: 'NOERROR',
                answers: [{
                    name: 'child.example.test',
                    type: 'DS',
                    data: { keyTag: 1234, algorithm: 13, digestType: 2, digest: Buffer.alloc(32, serverIp.endsWith('.1') ? 1 : 2) }
                }],
                authorities: []
            };
        }
    });

    assert.equal(result.complete, false);
    assert.equal(result.consistent, false);
    assert.equal(result.hasDifferences, true);
    assert.deepEqual(result.servers.map(server => server.status), ['ok', 'ok', 'error']);
});

test('権威比較はアドレス取得失敗やNS上限を全台一致にしない', async () => {
    const queryDirectlyUDP = async () => ({ rcode: 'NOERROR', answers: [] });
    const failed = await compareAuthorityRecordSets('example.test', ['ns1.test'], 'DS', {
        resolveAddresses: async () => { throw new Error('address lookup failed'); },
        resolveHostnameIPv4Self: async () => '192.0.2.1',
        queryDirectlyUDP
    });
    assert.equal(failed.complete, false);
    assert.equal(failed.consistent, false);
    assert.ok(failed.servers.some(server => server.status === 'ok'));
    assert.ok(failed.servers.some(server => server.error === 'address lookup failed'));
    const partial = await compareAuthorityRecordSets('example.test', ['ns1.test'], 'DS', {
        resolveAddresses: async () => {
            const error = new Error('AAAA lookup failed');
            error.addresses = ['192.0.2.2'];
            throw error;
        },
        resolveHostnameIPv4Self: async () => '192.0.2.1',
        queryDirectlyUDP
    });
    assert.equal(partial.complete, false);
    assert.ok(partial.servers.some(server => server.ip === '192.0.2.2' && server.status === 'ok'));
    const truncated = await compareAuthorityRecordSets('example.test', ['ns1.test'], 'DS', {
        nameserversComplete: false, resolveAddresses: async () => ['192.0.2.1'], queryDirectlyUDP
    });
    assert.equal(truncated.complete, false);
    assert.equal(truncated.consistent, false);
});

test('NS名がObjectの継承プロパティと衝突してもglue比較を継続する', async () => {
    let queried;
    const result = await compareAuthorityRecordSets('example.test', ['constructor'], 'DS', {
        glue: {},
        resolveAddresses: async name => {
            assert.equal(name, 'constructor');
            return ['192.0.2.1'];
        },
        queryDirectlyUDP: async (_zone, ip) => {
            queried = ip;
            return { rcode: 'NOERROR', answers: [{ name: 'example.test', type: 'DS', data: {
                keyTag: 1234, algorithm: 8, digestType: 2, digest: Buffer.alloc(32, 1)
            } }] };
        }
    });
    assert.equal(queried, '192.0.2.1');
    assert.equal(result.complete, true);
    assert.equal(result.consistent, true);
});

test('親権威比較では保持した親glueと検証リゾルバーの全アドレスへ問い合わせる', async () => {
    const queried = [];
    const result = await compareAuthorityRecordSets('child.example.test', ['ns.parent.test'], 'DS', {
        glue: { 'ns.parent.test': ['192.0.2.1'] },
        resolveAddresses: async () => ['192.0.2.2'],
        queryDirectlyUDP: async (name, ip) => {
            queried.push(ip);
            return { rcode: 'NOERROR', answers: [{ name, type: 'DS', data: {
                keyTag: 1234, algorithm: 8, digestType: 2, digest: Buffer.alloc(32, 1)
            } }] };
        }
    });
    assert.deepEqual(queried.sort(), ['192.0.2.1', '192.0.2.2']);
    assert.equal(result.complete, true);
    assert.equal(result.consistent, true);
});

test('同一NSの別アドレス間の差分とDNSエラーを検出する', async () => {
    const result = await compareAuthorityRecordSets('example.test', ['ns.example.test'], 'DS', {
        resolveAddresses: async () => ['192.0.2.1', '192.0.2.2', '2001:db8::1'],
        queryDirectlyUDP: async (name, ip) => ip === '2001:db8::1' ? { rcode: 'SERVFAIL' } : ({
            rcode: 'NOERROR',
            answers: [{ name, type: 'DS', data: {
                keyTag: 1234, algorithm: 8, digestType: 2, digest: Buffer.alloc(32, ip.endsWith('.1') ? 1 : 2)
            } }]
        })
    });
    assert.equal(result.hasDifferences, true);
    assert.equal(result.complete, false);
    assert.equal(result.consistent, false);
    assert.ok(result.servers.some(server => server.ip === '2001:db8::1' && server.status === 'error'));
});

test('権威応答が必要な比較では非権威応答を未確認にする', async () => {
    const result = await compareAuthorityRecordSets('example.test', ['ns.example.test'], 'DNSKEY', {
        expectAuthoritative: true,
        resolveAddresses: async () => ['192.0.2.1'],
        queryDirectlyUDP: async () => ({ rcode: 'NOERROR', flags: 0, answers: [] })
    });
    assert.equal(result.complete, false);
    assert.equal(result.servers[0].status, 'error');
});

test('TC付きの権威比較応答を拒否する', async () => {
    const result = await compareAuthorityRecordSets('example.test', ['ns.example.test'], 'DNSKEY', {
        expectAuthoritative: true,
        resolveAddresses: async () => ['192.0.2.1'],
        queryDirectlyUDP: async () => ({
            rcode: 'NOERROR',
            flags: dnsPacket.AUTHORITATIVE_ANSWER | dnsPacket.TRUNCATED_RESPONSE,
            answers: [{ name: 'example.test', type: 'DNSKEY', data: Buffer.from([1, 2, 3]) }]
        })
    });
    assert.equal(result.complete, false);
    assert.equal(result.servers[0].status, 'error');
    assert.match(result.servers[0].error, /切り詰め/);
});

test('空の権威NS RRsetと適切なSOAがないDS/DNSKEY不在応答を拒否する', async () => {
    const check = (type, response) => compareAuthorityRecordSets('child.example.test', ['ns.example.test'], type, {
        expectAuthoritative: true,
        resolveAddresses: async () => ['192.0.2.1'],
        queryDirectlyUDP: async () => ({ rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER, ...response })
    });
    const emptyNs = await check('NS', { answers: [] });
    assert.equal(emptyNs.complete, false);
    assert.equal(emptyNs.servers[0].status, 'error');
    const noSoaDs = await check('DS', { answers: [] });
    assert.equal(noSoaDs.complete, false);
    assert.match(noSoaDs.servers[0].error, /SOA/);
    const wrongSoaDnskey = await check('DNSKEY', {
        answers: [], authorities: [{ name: 'example.test', type: 'SOA', data: {} }]
    });
    assert.equal(wrongSoaDnskey.complete, false);
    const validNoDs = await check('DS', {
        answers: [], authorities: [{ name: 'example.test', type: 'SOA', data: {} }]
    });
    assert.equal(validNoDs.complete, true);
    assert.equal(validNoDs.consistent, true);
    const validNoDnskey = await check('DNSKEY', {
        answers: [], authorities: [{ name: 'child.example.test', type: 'SOA', data: {} }]
    });
    assert.equal(validNoDnskey.complete, true);
    assert.equal(validNoDnskey.consistent, true);
});

test('out-of-bailiwick の参照アドレスは使わず NS 名を自己解決する', async () => {
    const requests = [];
    const resolvedNameservers = [];
    const result = await getZoneApex('www.child.example.test', {
        initialNameserver: '192.0.2.1',
        resolveHostnameIPv4Self: async hostname => {
            resolvedNameservers.push(hostname);
            return '192.0.2.23';
        },
        queryDirectlyUDP: async (domain, serverIp) => {
            requests.push(serverIp);
            if (requests.length === 1) {
                return {
                    rcode: 'NOERROR',
                    authorities: [{ name: 'child.example.test', type: 'NS', data: 'ns.external.test' }],
                    additionals: [{ name: 'ns.external.test', type: 'A', data: '192.0.2.22' }]
                };
            }
            return {
                rcode: 'NOERROR',
                flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{ name: 'child.example.test', type: 'SOA', data: {} }]
            };
        }
    });

    assert.deepEqual(requests, ['192.0.2.1', '192.0.2.23']);
    assert.deepEqual(resolvedNameservers, ['ns.external.test']);
    assert.equal(result.zoneApex, 'child.example.test');
});

test('委任先が同じ IP アドレスの場合も親子同居として探索結果を保持する', async () => {
    const requests = [];
    const sharedNameserver = '192.0.2.53';
    const result = await getZoneApex('host.co-located.test', {
        initialNameserver: sharedNameserver,
        queryDirectlyUDP: async (domain, serverIp) => {
            requests.push(serverIp);
            if (requests.length === 1) {
                return {
                    rcode: 'NOERROR',
                    authorities: [{ name: 'co-located.test', type: 'NS', data: 'ns.co-located.test', ttl: 300 }],
                    additionals: [{ name: 'ns.co-located.test', type: 'A', data: sharedNameserver, ttl: 300 }]
                };
            }
            return {
                rcode: 'NOERROR',
                flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{
                    name: 'co-located.test',
                    type: 'SOA',
                    data: {
                        mname: 'ns.co-located.test',
                        rname: 'hostmaster.co-located.test',
                        serial: 1,
                        refresh: 3600,
                        retry: 600,
                        expire: 86400,
                        minimum: 300
                    }
                }]
            };
        }
    });

    assert.deepEqual(requests, [sharedNameserver, sharedNameserver]);
    assert.equal(result.zoneApex, 'co-located.test');
    assert.equal(result.parentNs, sharedNameserver);
    assert.equal(result.currentNs, sharedNameserver);
});

test('親子ゾーンの NS RRset を委任応答から個別に保持する', async () => {
    const responses = [
        { rcode: 'NOERROR', authorities: [{ name: 'parent.test', type: 'NS', data: 'ns1.parent.test', ttl: 300 }],
            additionals: [{ name: 'ns1.parent.test', type: 'A', data: '192.0.2.2' }] },
        { rcode: 'NOERROR', authorities: [{ name: 'child.parent.test', type: 'NS', data: 'ns1.child.parent.test', ttl: 300 }, { name: 'child.parent.test', type: 'NS', data: 'ns2.child.parent.test', ttl: 300 }],
            additionals: [{ name: 'ns1.child.parent.test', type: 'A', data: '192.0.2.3' }] },
        {
            rcode: 'NOERROR',
            flags: dnsPacket.AUTHORITATIVE_ANSWER,
            answers: [{
                name: 'child.parent.test', type: 'SOA',
                data: { mname: 'ns1.child.parent.test', rname: 'hostmaster.child.parent.test', serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 }
            }]
        }
    ];
    const result = await getZoneApex('host.child.parent.test', {
        initialNameserver: '192.0.2.1',
        resolveHostnameIPv4Self: async hostname => ({
            'ns1.parent.test': '192.0.2.2',
            'ns1.child.parent.test': '192.0.2.3'
        })[hostname] || null,
        queryDirectlyUDP: async () => responses.shift()
    });

    assert.deepEqual(result.parentNameservers, ['ns1.parent.test']);
    assert.deepEqual(result.parentGlue, { 'ns1.parent.test': ['192.0.2.2'] });
    assert.deepEqual(result.childNameservers, ['ns1.child.parent.test', 'ns2.child.parent.test']);
    assert.deepEqual(result.childGlue, { 'ns1.child.parent.test': ['192.0.2.3'] });
});

test('親ゾーン内のsibling glueを診断用に保持する', async () => {
    let queries = 0;
    const result = await getZoneApex('www.child.example.test', {
        initialNameserver: '192.0.2.1',
        resolveHostnameIPv4Self: async hostname => ({
            'ns.example.test': '192.0.2.2',
            'ns.child.example.test': '192.0.2.3'
        })[hostname] || null,
        queryDirectlyUDP: async () => {
            queries++;
            if (queries === 1) return {
                rcode: 'NOERROR',
                authorities: [{ name: 'example.test', type: 'NS', data: 'ns.example.test' }],
                additionals: [{ name: 'ns.example.test', type: 'A', data: '192.0.2.2' }]
            };
            if (queries === 2) return {
                rcode: 'NOERROR',
                authorities: [
                    { name: 'child.example.test', type: 'NS', data: 'ns.child.example.test' },
                    { name: 'child.example.test', type: 'NS', data: 'ns.sibling.example.test' }
                ],
                additionals: [{ name: 'ns.child.example.test', type: 'A', data: '192.0.2.3' },
                    { name: 'ns.sibling.example.test', type: 'A', data: '192.0.2.4' }]
            };
            return {
                rcode: 'NOERROR',
                flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{ name: 'child.example.test', type: 'SOA', data: {} }]
            };
        }
    });

    assert.deepEqual(result.childGlue, { 'ns.child.example.test': ['192.0.2.3'], 'ns.sibling.example.test': ['192.0.2.4'] });
});

test('委任先のSOAが得られなくても委任点と親サーバーを保持する', async () => {
    for (const failure of ['referral', 'TIMEOUT', 'REFUSED', 'address-error', 'no-address']) {
        let queries = 0;
        const domain = 'host.unsigned.example.test';
        const result = await getZoneApex(domain, {
            initialNameserver: '192.0.2.1',
            resolveHostnameIPv4Self: async hostname => {
                if (hostname === 'ns.example.test') return '192.0.2.2';
                if (failure === 'address-error') throw new Error('resolution failed');
                return failure === 'no-address' ? null : '192.0.2.3';
            },
            queryDirectlyUDP: async () => {
                queries++;
                if (queries === 1) return {
                    rcode: 'NOERROR',
                    authorities: [{ name: 'example.test', type: 'NS', data: 'ns.example.test' }]
                };
                if (queries === 2 || failure === 'referral') return {
                    rcode: 'NOERROR',
                    authorities: [{ name: 'unsigned.example.test', type: 'NS', data: 'ns.unsigned.example.test' }]
                };
                return failure === 'TIMEOUT' ? { error: 'TIMEOUT' } : { rcode: 'REFUSED' };
            }
        });
        assert.equal(result.zoneApex, 'unsigned.example.test', failure);
        assert.equal(result.parentNs, 'ns.example.test', failure);
        assert.deepEqual(result.parentNameservers, ['ns.example.test'], failure);
        assert.deepEqual(result.childNameservers, ['ns.unsigned.example.test'], failure);
        assert.ok(result.discoveryError, failure);
        if (failure === 'referral') assert.equal(queries, 3);
    }
});

test('子SOA探索失敗でも残った委任NSに対して提案整合性診断を行う', async () => {
    let observed;
    await withValidationDependencies({
        getZoneApex: async () => ({
            zoneApex: 'unsigned.example.test',
            parentNs: 'ns.example.test',
            parentNameservers: ['ns.example.test'],
            parentDelegationComplete: true,
            parentGlue: {},
            currentNs: 'ns1.unsigned.example.test',
            childNameservers: ['ns1.unsigned.example.test', 'ns2.unsigned.example.test'],
            childGlue: { 'ns1.unsigned.example.test': ['192.0.2.10'], 'ns2.unsigned.example.test': ['192.0.2.11'] },
            childDelegationComplete: true,
            discoveryError: 'child SOA unavailable'
        }),
        getARecord: async () => '192.0.2.1',
        getResourceRecord: async (_zone, _ip, type) => {
            assert.equal(type, 'DS');
            return { rcode: 'NOERROR', resourceRecords: [], denialRecords: [], denialRrsigRecords: [] };
        },
        diagnoseProposalConsistency: async (_zone, _parent, delegation) => {
            observed = delegation;
            return { status: 'consistent', servers: [], errors: [] };
        }
    }, async server => {
        const response = await postValidate(server, 'unsigned.example.test', '198.51.100.70');
        const body = JSON.parse(response.body);
        assert.equal(response.statusCode, 200);
        assert.equal(body.diagram.dsProposal.consistency.status, 'consistent');
        assert.deepEqual(observed, {
            nameservers: ['ns1.unsigned.example.test', 'ns2.unsigned.example.test'],
            glue: { 'ns1.unsigned.example.test': ['192.0.2.10'], 'ns2.unsigned.example.test': ['192.0.2.11'] },
            complete: true
        });
    });
});

test('親DS取得失敗でも子の提案とサーバー間の整合性を診断する', async () => {
    let observedParent;
    let proposalArgs;
    const key = makeDnskeyData();
    const ds = makeDsForDnskey('child.example.test', key);
    await withValidationDependencies({
        getZoneApex: async () => ({
            zoneApex: 'child.example.test',
            parentNs: 'ns.example.test',
            parentNameservers: ['ns.example.test'],
            parentDelegationComplete: true,
            parentGlue: {},
            currentNs: 'ns.child.example.test',
            childNameservers: ['ns1.child.example.test', 'ns2.child.example.test'],
            childGlue: {},
            childDelegationComplete: true
        }),
        getARecord: async () => '192.0.2.1',
        getResourceRecord: async () => { throw new Error('SERVFAIL'); },
        diagnoseDsProposals: async (zone, parent, ip) => {
            proposalArgs = { zone, parent, ip };
            return diagnoseDsProposals(zone, parent, ip, {
                queryDirectlyUDP: async (name, _ip, _cache, type) => ({
                    rcode: 'NOERROR',
                    answers: [{ name, type, data: type === 'CDS'
                        ? Buffer.concat([Buffer.from([ds.keyTag >> 8, ds.keyTag & 255, ds.algorithm, ds.digestType]), ds.digest])
                        : buildDnskeyFullRdata(key) }]
                })
            });
        },
        diagnoseProposalConsistency: async (_zone, parent) => {
            observedParent = parent;
            return { status: 'inconsistent', servers: [], errors: [] };
        }
    }, async server => {
        const response = await postValidate(server, 'child.example.test', '198.51.100.71');
        const body = JSON.parse(response.body);
        assert.equal(response.statusCode, 200);
        assert.equal(observedParent, null);
        assert.deepEqual(proposalArgs, { zone: 'child.example.test', parent: null, ip: '192.0.2.1' });
        assert.equal(body.diagram.dsProposal.parentDsKnown, false);
        assert.equal(body.diagram.dsProposal.cds.status, 'unverified');
        assert.equal(body.diagram.dsProposal.cdnskey.status, 'unverified');
        assert.ok(body.diagram.dsProposal.notes.some(note => note.includes('親側DSを確認できない')));
        assert.equal(body.diagram.dsProposal.consistency.status, 'inconsistent');
    });
});

test('委任応答もSOAもない場合はゾーン頂点を推測しない', async () => {
    const result = await getZoneApex('example.test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async () => ({ error: 'TIMEOUT' })
    });
    assert.equal(result.zoneApex, '');
});

test('親サーバーが子ゾーンにも権威を持つ場合に親子のNSを個別に特定する', async () => {
    const requests = [];
    const result = await getZoneApex('www.child.parent.test', {
        initialNameserver: '192.0.2.1',
        resolveHostnameIPv4Self: async hostname => hostname === 'ns.parent.test' ? '192.0.2.2' : null,
        queryDirectlyUDP: async (domain, serverIp, cache, type) => {
            requests.push({ domain, serverIp, type });
            if (serverIp === '192.0.2.1') {
                return {
                    rcode: 'NOERROR',
                    authorities: [{ name: 'parent.test', type: 'NS', data: 'ns.parent.test', ttl: 300 }],
                    additionals: [{ name: 'ns.parent.test', type: 'A', data: '192.0.2.2', ttl: 300 }]
                };
            }
            if (type === 'SOA') {
                return {
                    rcode: 'NOERROR',
                    flags: dnsPacket.AUTHORITATIVE_ANSWER,
                    answers: [{ name: 'child.parent.test', type: 'SOA', data: {} }]
                };
            }
            return {
                rcode: 'NOERROR',
                flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [
                    { name: 'child.parent.test', type: 'NS', data: 'ns1.child.parent.test' },
                    { name: 'child.parent.test', type: 'NS', data: 'ns2.child.parent.test' }
                ],
                additionals: [
                    { name: 'ns1.child.parent.test', type: 'A', data: '192.0.2.10' },
                    { name: 'ns2.child.parent.test', type: 'AAAA', data: '2001:db8::2' }
                ]
            };
        }
    });

    assert.deepEqual(requests, [
        { domain: 'www.child.parent.test', serverIp: '192.0.2.1', type: 'SOA' },
        { domain: 'www.child.parent.test', serverIp: '192.0.2.2', type: 'SOA' },
        { domain: 'child.parent.test', serverIp: '192.0.2.2', type: 'NS' }
    ]);
    assert.equal(result.zoneApex, 'child.parent.test');
    assert.equal(result.parentNs, 'ns.parent.test');
    assert.deepEqual(result.parentNameservers, ['ns.parent.test']);
    assert.deepEqual(result.childNameservers, ['ns1.child.parent.test', 'ns2.child.parent.test']);
    assert.deepEqual(result.childGlue, {
        'ns1.child.parent.test': ['192.0.2.10'],
        'ns2.child.parent.test': ['2001:db8::2']
    });
    assert.equal(result.childDelegationComplete, false);
});

test('GET / は UI を返し、セキュリティヘッダーを付ける', async () => {
    const server = app.listen(0);
    try {
        const response = await request(server);
        assert.equal(response.statusCode, 200);
        assert.match(response.headers['content-type'], /text\/html/);
        assert.equal(response.headers['x-content-type-options'], 'nosniff');
        assert.equal(response.headers['x-frame-options'], 'DENY');
        assert.match(response.body, /DNSSEC委任状態検証ツール/);
        assert.match(response.body, /body\s*\{[^}]*text-autospace:\s*normal/s);
        assert.match(response.body, /\.identifier\s*\{[^}]*text-autospace:\s*no-autospace/s);
    } finally {
        await new Promise(resolve => server.close(resolve));
    }
});

test('署名付きの親子RRsetをAPI経由で検証し、対象署名の改ざんを拒否する', async () => {
    const domain = 'child.example.test';
    const parentZone = 'example.test';
    const parentIp = '192.0.2.1';
    const childIp = '192.0.2.2';
    const parentKey = makeSigningKey(19, 257);
    const childKsk = makeSigningKey(19, 257);
    const childZsk = makeSigningKey(19, 256);
    const parentDnskey = { name: parentZone, type: 'DNSKEY', data: parentKey.data };
    const childDnskeys = [
        { name: domain, type: 'DNSKEY', data: childKsk.data },
        { name: domain, type: 'DNSKEY', data: childZsk.data }
    ];
    const dsRecord = { name: domain, type: 'DS', data: makeDsForDnskey(domain, childKsk.data) };
    const dsSignature = makeSignedRrsig(domain, parentZone, 'DS', [dsRecord], parentKey);
    const dnskeySignature = makeSignedRrsig(domain, domain, 'DNSKEY', childDnskeys, childKsk);
    const addressRecord = { name: domain, type: 'A', data: '192.0.2.44' };
    const addressSignature = makeSignedRrsig(domain, domain, 'A', [addressRecord], childZsk);
    const queryOptions = response => ({
        rcode: 'NOERROR',
        resourceRecords: response,
        denialRecords: [],
        denialRrsigRecords: []
    });
    let corruptAddressSignature = false;
    let observedDelegation;
    const authorityComparison = recordType => ({
        recordType,
        complete: true,
        consistent: true,
        hasDifferences: false,
        servers: []
    });
    const previousDependencies = app.locals.dnssecValidationDependencies;
    app.locals.dnssecValidationDependencies = {
        getZoneApex: async () => ({
            zoneApex: domain,
            parentNs: 'ns.example.test',
            currentNs: 'ns.child.example.test',
            parentNameservers: ['ns.example.test'],
            childNameservers: ['ns.child.example.test'],
            childGlue: { 'ns.child.example.test': ['192.0.2.2'] },
            childDelegationComplete: true,
            rcode: 'NOERROR',
            hasCnameOrDname: false
        }),
        getARecord: async nameserver => nameserver === 'ns.example.test' ? parentIp : childIp,
        getResourceRecord: async (queryName, serverIp, recordType) => {
            if (recordType === 'DS') return { ...queryOptions([dsRecord]), rrsigRecords: [dsSignature] };
            if (recordType === 'DNSKEY' && serverIp === parentIp) return { ...queryOptions([parentDnskey]), rrsigRecords: [] };
            if (recordType === 'DNSKEY') return { ...queryOptions(childDnskeys), rrsigRecords: [dnskeySignature] };
            if (recordType === 'A') {
                const signature = corruptAddressSignature
                    ? { ...addressSignature, data: { ...addressSignature.data, signature: Buffer.from(addressSignature.data.signature) } }
                    : addressSignature;
                if (corruptAddressSignature) signature.data.signature[0] ^= 1;
                return { ...queryOptions([addressRecord]), rrsigRecords: [signature] };
            }
            throw new Error(`Unexpected query ${recordType} for ${queryName}`);
        },
        compareAuthorityRecordSets: async (zone, nameservers, recordType) => authorityComparison(recordType),
        diagnoseDsProposals: async () => ({ parentDs: [], cds: null, cdnskey: null, notes: [] }),
        diagnoseProposalConsistency: async (zone, parent, delegation) => {
            observedDelegation = { zone, delegation };
            return { status: 'incomplete', servers: [], errors: ['test'] };
        }
    };

    const server = app.listen(0);
    try {
        const firstResponse = await request(server, {
            method: 'POST',
            path: '/api/validate',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain })
        });
        const secureResult = JSON.parse(firstResponse.body);
        assert.equal(firstResponse.statusCode, 200);
        assert.equal(secureResult.status, 'secure');
        assert.equal(secureResult.success, true);
        assert.deepEqual(secureResult.diagram.checks, { dsSignature: true, dnskeySignature: true, dsKeyMatch: true });
        assert.equal(secureResult.diagram.child.aRecordValidation.signatures[0].trustChainVerified, true);
        assert.deepEqual(observedDelegation, { zone: domain, delegation: {
            nameservers: ['ns.child.example.test'], glue: { 'ns.child.example.test': ['192.0.2.2'] }, complete: true
        } });
        assert.equal(secureResult.diagram.dsProposal.consistency.status, 'incomplete');

        corruptAddressSignature = true;
        const secondResponse = await request(server, {
            method: 'POST',
            path: '/api/validate',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain })
        });
        const bogusResult = JSON.parse(secondResponse.body);
        assert.equal(secondResponse.statusCode, 200);
        assert.equal(bogusResult.status, 'bogus');
        assert.equal(bogusResult.success, false);
        assert.equal(bogusResult.diagram.checks.dsSignature, true);
        assert.equal(bogusResult.diagram.checks.dnskeySignature, true);
        assert.equal(bogusResult.diagram.checks.dsKeyMatch, true);
        assert.equal(bogusResult.diagram.child.aRecordValidation.signatures[0].trustChainVerified, false);
    } finally {
        if (previousDependencies === undefined) delete app.locals.dnssecValidationDependencies;
        else app.locals.dnssecValidationDependencies = previousDependencies;
        await new Promise(resolve => server.close(resolve));
    }
});

test('referral循環でもAPIは委任点のDS不在証明を検証し、Opt-Out終端不整合を検知する', async () => {
    const domain = 'unsigned.child.example.test';
    const parentZone = 'child.example.test';
    const parentKey = makeSigningKey(19, 257);
    const parentDnskey = { name: parentZone, type: 'DNSKEY', data: parentKey.data };
    const salt = Buffer.alloc(0);
    const targetHash = nsec3Hash(domain, salt, 1);
    const previousDependencies = app.locals.dnssecValidationDependencies;
    let dsResponse;
    let dnskeyError = false;
    let dnskeyQueries = 0;
    app.locals.dnssecValidationDependencies = {
        getZoneApex: name => getZoneApex(name, {
            initialNameserver: '192.0.2.1',
            resolveHostnameIPv4Self: async () => '192.0.2.2',
            queryDirectlyUDP: async (queryName, ip) => ({
                rcode: 'NOERROR',
                flags: 0,
                authorities: [{
                    name: ip === '192.0.2.1' ? 'example.test' : domain,
                    type: 'NS', data: 'ns.example.test'
                }]
            })
        }),
        getARecord: async name => {
            assert.equal(name, 'ns.example.test');
            return '192.0.2.2';
        },
        getResourceRecord: async (name, ip, type) => {
            assert.equal(ip, '192.0.2.2');
            if (type === 'DS') {
                assert.equal(name, domain);
                return dsResponse;
            }
            dnskeyQueries++;
            assert.equal(type, 'DNSKEY');
            assert.equal(name, parentZone);
            if (dnskeyError) throw new Error('DNSKEY timeout');
            return { resourceRecords: [parentDnskey] };
        },
        compareAuthorityRecordSets: async (name, servers, type) => ({
            recordType: type, complete: servers.length > 0,
            consistent: servers.length > 0, hasDifferences: false, servers: []
        }),
        diagnoseDsProposals: async () => { throw new Error('子への問い合わせは不要'); }
    };
    const server = app.listen(0);
    try {
        for (const scenario of ['mismatch', 'valid', 'unsigned-proof', 'bad-signature', 'dnskey-error', 'no-proof', 'servfail', 'ds-present']) {
            const record = {
                name: `${'0'.repeat(32)}.${parentZone}`, type: 'NSEC3',
                data: {
                    algorithm: 1, flags: 1, iterations: 1, salt,
                    nextDomain: scenario === 'valid' ? Buffer.alloc(20, 255) : targetHash,
                    rrtypes: ['NS', 'SOA', 'RRSIG', 'DNSKEY', 'NSEC3PARAM']
                }
            };
            const signature = makeSignedRrsig(record.name, parentZone, 'NSEC3', [record], parentKey);
            if (scenario === 'bad-signature') signature.data.signature[0] ^= 255;
            dnskeyError = scenario === 'dnskey-error';
            dsResponse = {
                rcode: scenario === 'servfail' ? 'SERVFAIL' : 'NOERROR',
                resourceRecords: scenario === 'ds-present' ? [{
                    name: domain,
                    type: 'DS',
                    data: { keyTag: 1234, algorithm: 8, digestType: 2, digest: Buffer.alloc(32, 1) }
                }] : [],
                denialRecords: scenario === 'no-proof' ? [] : [record],
                denialRrsigRecords: scenario === 'unsigned-proof' ? [] : [signature],
                rrsigRecords: []
            };
            dnskeyQueries = 0;
            const response = await request(server, {
                method: 'POST', path: '/api/validate',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain: `host.${domain}` })
            });
            assert.equal(response.statusCode, 200);
            const result = JSON.parse(response.body);
            const expected = scenario === 'valid' ? 'insecure' : scenario === 'mismatch' ? 'bogus' : 'indeterminate';
            assert.equal(result.status, expected, scenario);
            assert.equal(result.success, false, scenario);
            assert.equal(result.diagram.child.name, domain, scenario);
            if (scenario !== 'ds-present') assert.equal(result.diagram.parent.dsAbsenceProof.verified, scenario === 'valid', scenario);
            assert.match(result.logs.join('\n'), /referral.*繰り返/);
            if (scenario === 'ds-present') {
                assert.equal(dnskeyQueries, 0);
                assert.match(result.logs.join('\n'), /ゾーン頂点の探索が完了していない/);
            }
            if (scenario === 'mismatch') {
                const proof = result.diagram.parent.dsAbsenceProof;
                assert.equal(proof.signaturesVerified, true);
                assert.equal(proof.invalid, true);
                assert.match(proof.diagnostics.join('\n'), /Next.*終端/);
                assert.equal(proof.observedNsec3[0].nextHash, toBase32Hex(targetHash));
            }
        }
    } finally {
        if (previousDependencies === undefined) delete app.locals.dnssecValidationDependencies;
        else app.locals.dnssecValidationDependencies = previousDependencies;
        await new Promise(resolve => server.close(resolve));
    }
});

test('POST /api/validate は不正なドメインを DNS 問い合わせ前に拒否する', async () => {
    const server = app.listen(0);
    try {
        const response = await request(server, {
            method: 'POST',
            path: '/api/validate',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: 'bad domain' })
        });
        assert.equal(response.statusCode, 400);
        assert.match(JSON.parse(response.body).error, /無効な文字|形式が無効/);
    } finally {
        await new Promise(resolve => server.close(resolve));
    }
});

test('POST /api/validate は未対応のレコード種別をDNS問い合わせ前に拒否する', async () => {
    const server = app.listen(0);
    try {
        const response = await request(server, {
            method: 'POST',
            path: '/api/validate',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: 'example.test', recordType: 'INVALID' })
        });
        assert.equal(response.statusCode, 400);
        assert.match(JSON.parse(response.body).error, /対応していないレコード種別/);
    } finally {
        await new Promise(resolve => server.close(resolve));
    }
});

test('不正な JSON は 400 を返す', async () => {
    const server = app.listen(0);
    try {
        const response = await request(server, {
            method: 'POST',
            path: '/api/validate',
            headers: { 'Content-Type': 'application/json' },
            body: '{"domain":'
        });
        assert.equal(response.statusCode, 400);
        assert.equal(JSON.parse(response.body).error, 'JSONリクエストの形式が無効です');
    } finally {
        await new Promise(resolve => server.close(resolve));
    }
});

test('POST /api/validate は60回を許可し、429にRetry-Afterを付ける', async t => {
    let now = Date.now() + 60000;
    t.mock.method(Date, 'now', () => now);
    let validations = 0;
    const previousDependencies = app.locals.dnssecValidationDependencies;
    app.locals.dnssecValidationDependencies = {
        getZoneApex: async () => {
            validations++;
            return { zoneApex: '', hasCnameOrDname: true };
        }
    };
    const server = app.listen(0, '127.0.0.1');
    const options = {
        method: 'POST',
        path: '/api/validate',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: 'example.test' })
    };
    try {
        await once(server, 'listening');
        for (let count = 0; count < 60; count++) {
            assert.equal((await request(server, options)).statusCode, 200);
        }
        now += 17000;
        const response = await request(server, options);
        assert.equal(response.statusCode, 429);
        assert.equal(response.headers['retry-after'], '43');
        assert.match(JSON.parse(response.body).error, /43秒後/);
        assert.equal(validations, 60);
        now += 43000;
        assert.equal((await request(server, options)).statusCode, 200);
        assert.equal(validations, 61);
    } finally {
        if (previousDependencies === undefined) delete app.locals.dnssecValidationDependencies;
        else app.locals.dnssecValidationDependencies = previousDependencies;
        await new Promise(resolve => server.close(resolve));
    }
});

function makeFakeResponse() {
    const res = { statusCode: null, body: null };
    res.status = code => { res.statusCode = code; return res; };
    res.json = body => { res.body = body; return res; };
    return res;
}

test('createTimeoutGuardedResponder: 制限時間内に手動で応答すればタイムアウト応答は送られない (ML-DSA 等の大きな鍵で処理が長引いても HTML エラーページ化を防ぐ)', async () => {
    const res = makeFakeResponse();
    const sendJson = createTimeoutGuardedResponder(res, 20, () => ({ success: false, timedOut: true }));
    sendJson(200, { success: true });
    await new Promise(resolve => setTimeout(resolve, 40));
    assert.deepEqual(res.body, { success: true });
    assert.equal(res.statusCode, 200);
});

test('createTimeoutGuardedResponder: 制限時間を超えると自動でタイムアウト応答が送られる', async () => {
    const res = makeFakeResponse();
    createTimeoutGuardedResponder(res, 10, () => ({ success: false, timedOut: true }));
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.deepEqual(res.body, { success: false, timedOut: true });
    assert.equal(res.statusCode, 200);
});

test('createTimeoutGuardedResponder: タイムアウト後に本処理が完了しても二重応答しない', async () => {
    const res = makeFakeResponse();
    const sendJson = createTimeoutGuardedResponder(res, 10, () => ({ success: false, timedOut: true }));
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.deepEqual(res.body, { success: false, timedOut: true });
    sendJson(500, { success: false, lateResult: true });
    assert.deepEqual(res.body, { success: false, timedOut: true });
    assert.equal(res.statusCode, 200);
});
function makeDelegationFixture(domain = 'child.example.test', parentZone = 'example.test') {
    const parentKey = makeSigningKey(15, 257);
    const childKsk = makeSigningKey(15, 257);
    const childZsk = makeSigningKey(15, 256);
    const parentDnskey = { name: parentZone, type: 'DNSKEY', data: parentKey.data };
    const childDnskeys = [
        { name: domain, type: 'DNSKEY', data: childKsk.data },
        { name: domain, type: 'DNSKEY', data: childZsk.data }
    ];
    const dsRecord = { name: domain, type: 'DS', data: makeDsForDnskey(domain, childKsk.data) };
    const addressRecord = { name: domain, type: 'A', data: '192.0.2.44' };
    return {
        domain, parentZone, parentKey, childKsk, childZsk, parentDnskey, childDnskeys, dsRecord, addressRecord,
        dnskeySignature: makeSignedRrsig(domain, domain, 'DNSKEY', childDnskeys, childKsk),
        addressSignature: makeSignedRrsig(domain, domain, 'A', [addressRecord], childZsk)
    };
}

function rrsetResponse(resourceRecords, rrsigRecords = [], extra = {}) {
    return { rcode: 'NOERROR', resourceRecords, rrsigRecords, denialRecords: [], denialRrsigRecords: [], ...extra };
}

async function withValidationDependencies(dependencies, callback) {
    const previousDependencies = app.locals.dnssecValidationDependencies;
    app.locals.dnssecValidationDependencies = {
        compareAuthorityRecordSets: async (zone, nameservers, recordType) => ({ recordType, complete: true, consistent: true, hasDifferences: false, servers: [] }),
        diagnoseDsProposals: async () => ({ parentDs: [], cds: null, cdnskey: null, notes: [] }),
        ...dependencies
    };
    const server = app.listen(0, '127.0.0.1');
    try {
        await once(server, 'listening');
        return await callback(server);
    } finally {
        if (previousDependencies === undefined) delete app.locals.dnssecValidationDependencies;
        else app.locals.dnssecValidationDependencies = previousDependencies;
        await new Promise(resolve => server.close(resolve));
    }
}

function postValidate(server, domain, clientIp) {
    return request(server, {
        method: 'POST',
        path: '/api/validate',
        headers: { 'Content-Type': 'application/json', ...(clientIp ? { 'X-Forwarded-For': clientIp } : {}) },
        body: JSON.stringify({ domain })
    });
}

for (const fixture of recordTypeFixtures) {
    test(`${fixture.type}をAPIで指定してSecureを返し、RDATA・署名の改ざん時はBogusを返す`, async () => {
        const chain = makeDelegationFixture();
        const domain = `host.${chain.domain}`;
        const parentIp = '192.0.2.1';
        const childIp = '192.0.2.2';
        const records = fixture.data.map(data => ({ name: domain, type: fixture.type, ttl: 300, data }));
        const signature = makeSignedRrsig(domain, chain.domain, fixture.type, records, chain.childZsk);
        const dsSignature = makeSignedRrsig(chain.domain, chain.parentZone, 'DS', [chain.dsRecord], chain.parentKey);
        let scenario = 'valid';
        const queries = [];
        await withValidationDependencies({
            getZoneApex: async name => {
                assert.equal(name, domain);
                return {
                    zoneApex: chain.domain, parentNs: 'ns.example.test', currentNs: 'ns.child.example.test',
                    parentNameservers: ['ns.example.test'], childNameservers: ['ns.child.example.test'],
                    rcode: 'NOERROR', hasCnameOrDname: false
                };
            },
            getARecord: async name => {
                assert.ok(['ns.example.test', 'ns.child.example.test'].includes(name));
                return name === 'ns.example.test' ? parentIp : childIp;
            },
            getResourceRecord: (name, ip, type) => getResourceRecord(name, ip, type, {
                queryDirectlyUDP: async (queryName, serverIp, cache, queryType, options) => {
                    queries.push({ name: queryName, ip: serverIp, type: queryType });
                    assert.deepEqual(options, { useEdns: true, dnssecOk: true });
                    let answers;
                    if (serverIp === parentIp && queryType === 'DS') {
                        assert.equal(queryName, chain.domain);
                        answers = [chain.dsRecord, dsSignature];
                    } else if (queryType === 'DNSKEY') {
                        assert.equal(queryName, serverIp === parentIp ? chain.parentZone : chain.domain);
                        answers = serverIp === parentIp ? [chain.parentDnskey] : [...chain.childDnskeys, chain.dnskeySignature];
                    } else {
                        assert.equal(serverIp, childIp);
                        assert.equal(queryName, domain);
                        assert.equal(queryType, fixture.type);
                        const returnedRecords = scenario === 'rdata-tampered'
                            ? [{ ...records[0], data: fixture.tampered[0] }, ...records.slice(1)]
                            : [...records].reverse();
                        const returnedSignature = {
                            ...signature, data: { ...signature.data, signature: Buffer.from(signature.data.signature) }
                        };
                        if (scenario === 'signature-tampered') returnedSignature.data.signature[0] ^= 1;
                        answers = [...returnedRecords, returnedSignature];
                    }
                    return dnsPacket.decode(dnsPacket.encode({
                        type: 'response', id: 1, flags: dnsPacket.AUTHORITATIVE_ANSWER, answers
                    }));
                }
            })
        }, async server => {
            for (scenario of ['valid', 'rdata-tampered', 'signature-tampered']) {
                queries.length = 0;
                const response = await request(server, {
                    method: 'POST', path: '/api/validate',
                    headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.80' },
                    body: JSON.stringify({ domain, recordType: fixture.type.toLowerCase() })
                });
                assert.equal(response.statusCode, 200, scenario);
                assert.match(response.headers['content-type'], /application\/json/);
                const result = JSON.parse(response.body);
                const valid = scenario === 'valid';
                assert.equal(result.success, valid, scenario);
                assert.equal(result.status, valid ? 'secure' : 'bogus', scenario);
                assert.equal(typeof result.statusLabel, 'string');
                assert.ok(Array.isArray(result.nextChecks));
                assert.ok(Array.isArray(result.logs));
                assert.deepEqual(result.diagram.checks, { dsSignature: true, dnskeySignature: true, dsKeyMatch: true });
                const validation = result.diagram.child.aRecordValidation;
                assert.equal(validation.recordType, fixture.type);
                assert.equal(validation.queried, true);
                assert.equal(validation.recordsFound, true);
                assert.ok(!validation.error, validation.error);
                assert.equal(validation.signatures.length, 1);
                assert.equal(validation.signatures[0].verified, valid, scenario);
                assert.equal(validation.signatures[0].trustChainVerified, valid, scenario);
                assert.equal(validation.trustChain.dnskeyRrsetSignatures.length, 1);
                assert.deepEqual(queries, [
                    { name: chain.domain, ip: parentIp, type: 'DS' },
                    { name: chain.parentZone, ip: parentIp, type: 'DNSKEY' },
                    { name: chain.domain, ip: childIp, type: 'DNSKEY' },
                    { name: domain, ip: childIp, type: fixture.type }
                ]);
            }
        });
    });
}

function makeTargetDenialRecords(proofType, rcode, domain, zone, recordType) {
    const rrtypes = ['RRSIG', proofType, ...(recordType === 'A' ? ['AAAA'] : ['A'])];
    if (proofType === 'NSEC') {
        return rcode === 'NOERROR'
            ? [{ name: domain, type: proofType, ttl: 300, data: { nextDomain: `z.${zone}`, rrtypes } }]
            : [
                { name: zone, type: proofType, ttl: 300, data: { nextDomain: `a.${zone}`, rrtypes: ['SOA', 'NS', 'RRSIG', 'NSEC'] } },
                { name: `a.${zone}`, type: proofType, ttl: 300, data: { nextDomain: `z.${zone}`, rrtypes: ['A', 'RRSIG', 'NSEC'] } }
            ];
    }
    const salt = Buffer.from('a1b2', 'hex');
    const iterations = 1;
    const names = rcode === 'NOERROR' ? [domain] : [zone, `a.${zone}`, `z.${zone}`];
    const hashes = names.map(name => nsec3Hash(name, salt, iterations)).sort(Buffer.compare);
    return hashes.map((hash, index) => ({
        name: `${toBase32Hex(hash)}.${zone}`, type: proofType, ttl: 300,
        data: {
            algorithm: 1, flags: 0, salt, iterations,
            nextDomain: hashes[(index + 1) % hashes.length],
            rrtypes: rcode === 'NOERROR' ? rrtypes : ['SOA', 'NS', 'RRSIG']
        }
    }));
}

for (const proofType of ['NSEC', 'NSEC3']) {
    const cases = [
        ...recordTypeFixtures.map(({ type }) => ({ recordType: type, rcode: 'NOERROR' })),
        { recordType: 'A', rcode: 'NXDOMAIN' }
    ];
    for (const [caseIndex, { recordType, rcode }] of cases.entries()) {
        test(`${proofType}の${recordType} ${rcode === 'NOERROR' ? 'NODATA' : 'NXDOMAIN'}不在証明をAPIで検証し、不正・不足を拒否する`, async t => {
            const nowMs = Date.now();
            t.mock.method(Date, 'now', () => nowMs);
            const now = Math.floor(nowMs / 1000);
            const chain = makeDelegationFixture();
            const domain = `missing.${chain.domain}`;
            const parentIp = '192.0.2.1';
            const childIp = '192.0.2.2';
            const records = makeTargetDenialRecords(proofType, rcode, domain, chain.domain, recordType);
            const sign = (record, overrides = {}) => makeSignedRrsig(
                record.name, chain.domain, record.type, [record], chain.childZsk, overrides
            );
            const signatures = records.map(record => sign(record));
            const unrelatedKey = makeSigningKey(15);
            const dsSignature = makeSignedRrsig(chain.domain, chain.parentZone, 'DS', [chain.dsRecord], chain.parentKey);
            const requiredRecords = rcode === 'NOERROR' ? records : [...new Set(findNxDomainProof(domain, records).records)];
            assert.ok(requiredRecords.length > 0);
            const scenarios = [
                { name: 'valid', records, signatures, valid: true },
                { name: 'no-proof', records: [], signatures: [] }
            ];
            for (const record of requiredRecords) {
                const index = records.indexOf(record);
                const corrupted = { ...signatures[index], data: {
                    ...signatures[index].data, signature: Buffer.from(signatures[index].data.signature)
                } };
                corrupted.data.signature[0] ^= 1;
                for (const [fault, replacement] of [
                    ['bad-signature', corrupted],
                    ['expired', sign(record, { inception: now - 3600, expiration: now - 1 })],
                    ['not-yet-valid', sign(record, { inception: now + 60, expiration: now + 3600 })],
                    ['wrong-signer', sign(record, { signersName: 'other.example.test' })],
                    ['unknown-key', makeSignedRrsig(record.name, chain.domain, record.type, [record], unrelatedKey)]
                ]) {
                    scenarios.push({
                        name: `${fault}-${index}`, records,
                        signatures: signatures.map((signature, signatureIndex) => signatureIndex === index ? replacement : signature)
                    });
                }
                scenarios.push(
                    { name: `missing-signature-${index}`, records, signatures: signatures.filter((_, signatureIndex) => signatureIndex !== index) },
                    { name: `missing-record-${index}`, records: records.filter(candidate => candidate !== record), signatures },
                    {
                        name: `rdata-tampered-${index}`, signatures,
                        records: records.map(candidate => candidate === record
                            ? { ...record, data: { ...record.data, rrtypes: [...record.data.rrtypes, rcode === 'NOERROR' ? 'SOA' : 'TXT'] } }
                            : candidate)
                    }
                );
            }
            if (rcode === 'NOERROR') {
                const bitmapRecord = { ...records[0], data: { ...records[0].data, rrtypes: [...records[0].data.rrtypes, recordType] } };
                scenarios.push({ name: 'type-present', records: [bitmapRecord], signatures: [sign(bitmapRecord)] });
            }
            let targetResponse;
            let targetQueries = 0;
            await withValidationDependencies({
                getZoneApex: async name => {
                    assert.equal(name, domain);
                    return {
                        zoneApex: chain.domain, parentNs: 'ns.example.test', currentNs: 'ns.child.example.test',
                        parentNameservers: ['ns.example.test'], childNameservers: ['ns.child.example.test'],
                        rcode, hasCnameOrDname: false
                    };
                },
                getARecord: async name => {
                    assert.ok(['ns.example.test', 'ns.child.example.test'].includes(name));
                    return name === 'ns.example.test' ? parentIp : childIp;
                },
                getResourceRecord: (name, ip, type) => getResourceRecord(name, ip, type, {
                    queryDirectlyUDP: async (queryName, serverIp, cache, queryType, options) => {
                        assert.deepEqual(options, { useEdns: true, dnssecOk: true });
                        let response;
                        if (serverIp === parentIp && queryType === 'DS') {
                            assert.equal(queryName, chain.domain);
                            response = { answers: [chain.dsRecord, dsSignature] };
                        } else if (queryType === 'DNSKEY') {
                            assert.equal(queryName, serverIp === parentIp ? chain.parentZone : chain.domain);
                            response = { answers: serverIp === parentIp ? [chain.parentDnskey] : [...chain.childDnskeys, chain.dnskeySignature] };
                        } else {
                            assert.equal(queryName, domain);
                            assert.equal(serverIp, childIp);
                            assert.equal(queryType, recordType);
                            targetQueries++;
                            response = targetResponse;
                        }
                        return dnsPacket.decode(dnsPacket.encode({
                            type: 'response', id: 1, flags: dnsPacket.AUTHORITATIVE_ANSWER,
                            ...response
                        }));
                    }
                })
            }, async server => {
                for (const scenario of scenarios) {
                    targetResponse = {
                        flags: dnsPacket.AUTHORITATIVE_ANSWER | (rcode === 'NXDOMAIN' ? 3 : 0),
                        answers: [], authorities: [...scenario.records, ...scenario.signatures]
                    };
                    const response = await request(server, {
                        method: 'POST', path: '/api/validate',
                        headers: {
                            'Content-Type': 'application/json',
                            'X-Forwarded-For': `198.51.100.${100 + caseIndex + (proofType === 'NSEC3' ? 10 : 0)}`
                        },
                        body: JSON.stringify({ domain, recordType })
                    });
                    assert.equal(response.statusCode, 200, scenario.name);
                    const result = JSON.parse(response.body);
                    const valid = scenario.valid === true;
                    assert.equal(result.status, valid ? 'secure' : 'bogus', scenario.name);
                    assert.equal(result.success, valid, scenario.name);
                    assert.deepEqual(result.diagram.checks, { dsSignature: true, dnskeySignature: true, dsKeyMatch: true });
                    const validation = result.diagram.child.aRecordValidation;
                    assert.equal(validation.recordType, recordType);
                    assert.equal(validation.queried, true);
                    assert.equal(validation.recordsFound, false);
                    assert.ok(!validation.error, validation.error);
                    assert.deepEqual(validation.signatures, []);
                    assert.equal(validation.trustChain.dnskeyRrsetSignatures.length, 1);
                    const proof = validation.denialProof;
                    assert.equal(proof.rcode, rcode, scenario.name);
                    assert.equal(proof.verified, valid, scenario.name);
                    if (valid || /bad-signature|expired|not-yet-valid|wrong-signer|unknown-key|missing-signature|rdata-tampered/.test(scenario.name)) {
                        assert.equal(proof.type, proofType);
                        assert.deepEqual(proof.records.map(record => record.name),
                            (rcode === 'NOERROR' ? records : findNxDomainProof(domain, records).records).map(record => record.name));
                    }
                    if (valid) {
                        assert.ok(proof.records.every(record => record.expiration === now + 3600));
                        assert.deepEqual(proof.diagnostics, []);
                    }
                    if (scenario.name === 'type-present') {
                        assert.match(proof.diagnostics.join('\n'), new RegExp(`type bitmapに${recordType}`));
                    }
                    if (!valid) assert.match(result.logs.join('\n'), /署名または不在証明の検証に失敗/);
                }
                assert.equal(targetQueries, scenarios.length);
            });
        });
    }
}

test('親にDSがない場合に子ゾーンの自己署名DSを信頼せず、子サーバーへDSを問い合わせない', async () => {
    const fixture = makeDelegationFixture();
    const parentIp = '192.0.2.1';
    const childIp = '192.0.2.2';
    const selfSignedDsSignature = makeSignedRrsig(fixture.domain, fixture.domain, 'DS', [fixture.dsRecord], fixture.childKsk);
    const dsQueriedServers = [];
    await withValidationDependencies({
        getZoneApex: async () => ({
            zoneApex: fixture.domain,
            parentNs: 'ns.example.test',
            currentNs: 'ns.child.example.test',
            parentNameservers: ['ns.example.test'],
            childNameservers: ['ns.child.example.test'],
            rcode: 'NOERROR',
            hasCnameOrDname: false
        }),
        getARecord: async nameserver => nameserver === 'ns.example.test' ? parentIp : childIp,
        getResourceRecord: async (queryName, serverIp, recordType) => {
            if (recordType === 'DS') {
                dsQueriedServers.push(serverIp);
                return serverIp === parentIp ? rrsetResponse([]) : rrsetResponse([fixture.dsRecord], [selfSignedDsSignature]);
            }
            if (recordType === 'DNSKEY') return rrsetResponse(fixture.childDnskeys, [fixture.dnskeySignature]);
            if (recordType === 'A') return rrsetResponse([fixture.addressRecord], [fixture.addressSignature]);
            throw new Error(`Unexpected query ${recordType}`);
        }
    }, async server => {
        const result = JSON.parse((await postValidate(server, fixture.domain, '198.51.100.10')).body);
        assert.notEqual(result.status, 'secure');
        assert.equal(result.success, false);
        assert.deepEqual(dsQueriedServers, [parentIp]);
    });
});

test('DS RRSIGの署名者が親ゾーンでなければ署名検証に使わない', async () => {
    const fixture = makeDelegationFixture();
    const parentIp = '192.0.2.1';
    const childIp = '192.0.2.2';
    const selfSignedDsSignature = makeSignedRrsig(fixture.domain, fixture.domain, 'DS', [fixture.dsRecord], fixture.childKsk);
    await withValidationDependencies({
        getZoneApex: async () => ({
            zoneApex: fixture.domain,
            parentNs: 'ns.example.test',
            currentNs: 'ns.child.example.test',
            parentNameservers: ['ns.example.test'],
            childNameservers: ['ns.child.example.test'],
            rcode: 'NOERROR',
            hasCnameOrDname: false
        }),
        getARecord: async nameserver => nameserver === 'ns.example.test' ? parentIp : childIp,
        getResourceRecord: async (queryName, serverIp, recordType) => {
            if (recordType === 'DS') return rrsetResponse([fixture.dsRecord], [selfSignedDsSignature]);
            if (recordType === 'DNSKEY') return rrsetResponse(fixture.childDnskeys, [fixture.dnskeySignature]);
            if (recordType === 'A') return rrsetResponse([fixture.addressRecord], [fixture.addressSignature]);
            throw new Error(`Unexpected query ${recordType}`);
        }
    }, async server => {
        const result = JSON.parse((await postValidate(server, fixture.domain, '198.51.100.11')).body);
        assert.equal(result.diagram.checks.dsSignature, false);
        assert.notEqual(result.status, 'secure');
        assert.match(result.logs.join('\n'), /署名者.*親ゾーンではない/);
    });
});

test('子ゾーンのRRSIG署名者がゾーン頂点と異なる場合は検証成功としない', async () => {
    const fixture = makeDelegationFixture();
    const parentIp = '192.0.2.1';
    const childIp = '192.0.2.2';
    const dsSignature = makeSignedRrsig(fixture.domain, fixture.parentZone, 'DS', [fixture.dsRecord], fixture.parentKey);
    const foreignSignerAddressSignature = makeSignedRrsig(fixture.domain, 'other.test', 'A', [fixture.addressRecord], fixture.childZsk);
    await withValidationDependencies({
        getZoneApex: async () => ({
            zoneApex: fixture.domain,
            parentNs: 'ns.example.test',
            currentNs: 'ns.child.example.test',
            parentNameservers: ['ns.example.test'],
            childNameservers: ['ns.child.example.test'],
            rcode: 'NOERROR',
            hasCnameOrDname: false
        }),
        getARecord: async nameserver => nameserver === 'ns.example.test' ? parentIp : childIp,
        getResourceRecord: async (queryName, serverIp, recordType) => {
            if (recordType === 'DS') return rrsetResponse([fixture.dsRecord], [dsSignature]);
            if (recordType === 'DNSKEY' && serverIp === parentIp) return rrsetResponse([fixture.parentDnskey]);
            if (recordType === 'DNSKEY') return rrsetResponse(fixture.childDnskeys, [fixture.dnskeySignature]);
            if (recordType === 'A') return rrsetResponse([fixture.addressRecord], [foreignSignerAddressSignature]);
            throw new Error(`Unexpected query ${recordType}`);
        }
    }, async server => {
        const result = JSON.parse((await postValidate(server, fixture.domain, '198.51.100.12')).body);
        assert.equal(result.diagram.checks.dsSignature, true);
        assert.equal(result.status, 'bogus');
        assert.match(result.diagram.child.aRecordValidation.signatures[0].reason, /署名者/);
    });
});

test('Zone Keyビットがない鍵や失効した鍵ではRRSIGを検証しない', () => {
    for (const [flags, expected] of [[256, true], [256 | 0x0080, false], [0, false]]) {
        const key = makeSigningKey(15, flags);
        const record = { name: 'example.test', type: 'A', data: '192.0.2.1' };
        const rrsig = makeSignedRrsig('example.test', 'example.test', 'A', [record], key);
        assert.equal(verifyRecordRrsig([record], rrsig, { data: key.data }, 'example.test').verified, expected, `flags ${flags}`);
    }
});

test('上限を超える長さのRSA鍵は検証前に拒否する', () => {
    const modulus = Buffer.alloc(600, 0xff);
    const keyData = { flags: 256, protocol: 3, algorithm: 8, key: Buffer.concat([Buffer.from([3, 1, 0, 1]), modulus]) };
    const keyTag = calculateKeyTag(8, buildDnskeyFullRdata(keyData));
    const now = Math.floor(Date.now() / 1000);
    const rrsig = { name: 'example.test', type: 'RRSIG', data: { typeCovered: 'A', algorithm: 8, labels: 2, originalTTL: 300, expiration: now + 60, inception: now - 60, keyTag, signersName: 'example.test', signature: Buffer.alloc(600) } };
    const result = verifyRecordRrsig([{ name: 'example.test', type: 'A', data: '192.0.2.1' }], rrsig, { data: keyData }, 'example.test');
    assert.equal(result.verified, false);
    assert.match(result.reason, /鍵長/);
});

test('NSEC3の反復回数が上限を超える場合はハッシュ計算せず不在証明に使わない', () => {
    assert.throws(() => nsec3Hash('example.test', Buffer.alloc(0), MAX_NSEC3_ITERATIONS + 1), RangeError);
    const domain = 'child.example.test';
    const record = {
        name: `${toBase32Hex(Buffer.alloc(20))}.example.test`, type: 'NSEC3',
        data: { algorithm: 1, flags: 1, iterations: 65535, salt: Buffer.alloc(0), nextDomain: Buffer.alloc(20, 255), rrtypes: ['NS'] }
    };
    const started = Date.now();
    const result = analyzeDsAbsenceProof(domain, [record]);
    assert.ok(Date.now() - started < 1000);
    assert.equal(result.records.length, 0);
    assert.match(result.diagnostics.join('\n'), /RFC 9276/);
    assert.equal(analyzeRecordNodataProof(domain, 'A', [record]).record, null);
});

test('多数のラベルとNSEC3パラメーターによるNXDOMAIN解析は計算回数の上限で打ち切る', () => {
    const domain = `${'a.'.repeat(120)}example.test`;
    const records = Array.from({ length: 64 }, (_, index) => ({
        name: `${toBase32Hex(crypto.randomBytes(20))}.example.test`, type: 'NSEC3',
        data: { algorithm: 1, flags: 0, iterations: MAX_NSEC3_ITERATIONS, salt: Buffer.from([index]), nextDomain: crypto.randomBytes(20), rrtypes: [] }
    }));
    const started = Date.now();
    const result = findNxDomainProof(domain, records);
    assert.ok(Date.now() - started < 3000, `took ${Date.now() - started}ms`);
    assert.equal(result.records.length, 0);
    assert.match(result.diagnostics.join('\n'), /上限/);
});

test('内部・特殊用途アドレスのネームサーバーには問い合わせない', async () => {
    assert.equal(isPublicUnicastAddress, isPublicDnsServerAddress);
    for (const address of ['10.0.0.53', '127.0.0.1', '169.254.169.254', '172.16.0.1', '192.168.1.1', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1', '0.0.0.0', 'not-an-ip',
        '2001::1', '2001:2::1', '2001:10::1', '2001:20::1', '3fff::1', '4000::1', '2001:500:2::c%eth0']) {
        assert.equal(isPublicUnicastAddress(address), false, address);
    }
    for (const address of ['198.41.0.4', '8.8.8.8', '2001:500:2::c']) {
        assert.equal(isPublicUnicastAddress(address), true, address);
    }
    const blocked = await queryPublicNameserverUDP('example.test', '10.0.0.53', new Map(), 'SOA', {});
    assert.equal(blocked.error, 'BLOCKED_ADDRESS');
    await assert.rejects(getResourceRecord('example.test', '127.0.0.1', 'DS'), /BLOCKED_ADDRESS/);
});

test('公開ネームサーバーへのUDP問い合わせは boolean の useEdns 指定を維持する', async t => {
    const ednsByName = {};
    t.mock.method(dgram, 'createSocket', () => {
        const socket = new EventEmitter();
        socket.bind = (_options, callback) => queueMicrotask(callback);
        socket.close = () => {};
        socket.send = (buffer, offset, length, port, address, callback) => {
            callback(null);
            const query = dnsPacket.decode(buffer);
            ednsByName[query.questions[0].name.toLowerCase()] = query.additionals.some(record => record.type === 'OPT');
            queueMicrotask(() => socket.emit('message', dnsPacket.encode({
                type: 'response', id: query.id, questions: query.questions
            }), { address, port }));
        };
        return socket;
    });

    await queryPublicNameserverUDP('edns-off.test', '8.8.8.8', new Map(), 'SOA', false);
    await queryPublicNameserverUDP('edns-on.test', '8.8.8.8', new Map(), 'SOA', true);
    await queryPublicNameserverUDP('edns-default.test', '8.8.8.8', new Map(), 'SOA');

    assert.deepEqual(ednsByName, { 'edns-off.test': false, 'edns-on.test': true, 'edns-default.test': true });
});

test('公開ネームサーバーへのUDP問い合わせは共有ポリシーを適用してTCPへフォールバックする', async t => {
    let udpRequests = 0;
    let tcpConnections = 0;
    t.mock.method(dgram, 'createSocket', () => {
        const socket = new EventEmitter();
        socket.bind = (_options, callback) => queueMicrotask(callback);
        socket.close = () => {};
        socket.send = (buffer, offset, length, port, address, callback) => {
            udpRequests++;
            callback(null);
            const query = dnsPacket.decode(buffer);
            queueMicrotask(() => socket.emit('message', dnsPacket.encode({
                type: 'response',
                id: query.id,
                questions: query.questions,
                flags: dnsPacket.TRUNCATED_RESPONSE
            }), { address, port }));
        };
        return socket;
    });
    t.mock.method(net, 'createConnection', (_options, onConnect) => {
        tcpConnections++;
        const socket = new EventEmitter();
        socket.destroy = () => {};
        socket.write = buffer => {
            const query = dnsPacket.streamDecode(buffer);
            queueMicrotask(() => socket.emit('data', dnsPacket.streamEncode({
                type: 'response',
                id: query.id,
                questions: query.questions,
                answers: [{
                    name: 'example.test',
                    type: 'SOA',
                    ttl: 30,
                    data: {
                        mname: 'ns.example.test',
                        rname: 'hostmaster.example.test',
                        serial: 1,
                        refresh: 3600,
                        retry: 600,
                        expire: 86400,
                        minimum: 300
                    }
                }]
            })));
        };
        queueMicrotask(onConnect);
        return socket;
    });

    const cache = new Map();
    const queryBudget = createQueryBudget(2);
    const controller = new AbortController();
    const options = { isAllowedServerIP: () => false, use0x20: false, timeoutMs: 1000 };
    const result = await validationContext.run({ signal: controller.signal, queryBudget }, () =>
        queryPublicNameserverUDP('example.test', '8.8.8.8', cache, 'SOA', options));

    assert.equal(udpRequests, 1);
    assert.equal(tcpConnections, 1);
    assert.equal(result.transport, 'tcp');
    assert.equal(result.isFallback, true);
    assert.equal(result.answers[0].type, 'SOA');
    assert.equal(queryBudget.remaining, 0);
    assert.equal(queryBudget.exhausted, false);
    const cached = await queryDirectlyUDP('example.test', '8.8.8.8', cache, 'SOA', {
        isAllowedServerIP: isPublicDnsServerAddress,
        use0x20: false,
        timeoutMs: 1000
    });
    assert.equal(cached.isCached, true);
    assert.equal(udpRequests, 1);
    assert.equal(tcpConnections, 1);
    await validationContext.run({ signal: controller.signal, queryBudget }, async () => {
        assert.equal((await queryPublicNameserverUDP('example.test', '8.8.8.8', cache, 'SOA', options)).isCached, true);
        const blocked = await queryPublicNameserverUDP('other-budget.test', '8.8.8.8', cache, 'SOA',
            { ...options, queryBudget: createQueryBudget(1000) });
        assert.equal(blocked.error, 'QUERY_LIMIT_EXCEEDED');
    });
    assert.equal(queryBudget.exhausted, true);
    assert.equal(udpRequests, 1);
    assert.equal(tcpConnections, 1);
});

test('TCPフォールバックはUDP後に変更されたネームサーバーポリシーを再検査する', async t => {
    let allowed = true;
    let tcpConnections = 0;
    t.mock.method(dgram, 'createSocket', () => {
        const socket = new EventEmitter();
        socket.bind = (_options, callback) => queueMicrotask(callback);
        socket.close = () => {};
        socket.send = (buffer, offset, length, port, address, callback) => {
            callback(null);
            const query = dnsPacket.decode(buffer);
            allowed = false;
            queueMicrotask(() => socket.emit('message', dnsPacket.encode({
                type: 'response',
                id: query.id,
                questions: query.questions,
                flags: dnsPacket.TRUNCATED_RESPONSE
            }), { address, port }));
        };
        return socket;
    });
    t.mock.method(net, 'createConnection', () => {
        tcpConnections++;
        return assert.fail('blocked TCP fallback must not connect');
    });

    const result = await queryDirectlyUDP('example.test', '8.8.8.8', new Map(), 'SOA', {
        isAllowedServerIP: () => allowed,
        use0x20: false,
        timeoutMs: 1000
    });

    assert.equal(result.error, 'BLOCKED_ADDRESS');
    assert.equal(result.transport, 'tcp');
    assert.equal(result.retryFrom, 'udp-truncated');
    assert.equal(tcpConnections, 0);
});

test('Aレコードとゾーン頂点のNS解決は共有ポリシーと検証中のAbortSignalを渡す', async () => {
    const controller = new AbortController();
    const queryBudget = createQueryBudget(1000);
    const receivedDependencies = new Map();
    const resolveHostnameIPv4Self = async (hostname, dependencies) => {
        receivedDependencies.set(hostname, dependencies);
        return hostname === 'ns.a-record.test' ? '8.8.8.8' : null;
    };

    await validationContext.run({ signal: controller.signal, queryBudget }, async () => {
        assert.equal(await getARecord('ns.a-record.test', { resolveHostnameIPv4Self }), '8.8.8.8');
        await assert.rejects(getZoneApex('www.zone-apex.test', {
            initialNameserver: 'ns.zone-apex.test',
            resolveHostnameIPv4Self
        }), /ネームサーバー \[ns\.zone-apex\.test\] の IP アドレスを自己解決できません/);
    });

    for (const hostname of ['ns.a-record.test', 'ns.zone-apex.test']) {
        const dependencies = receivedDependencies.get(hostname);
        assert.equal(dependencies.isAllowedServerIP, isPublicUnicastAddress);
        assert.equal(dependencies.signal, controller.signal);
        assert.equal(dependencies.queryBudget, queryBudget);
    }
});

test('APIは検証ごとに1000送信を許可し、超過時は判定不能として別リクエストの予算と分離する', async t => {
    let sends = 0;
    const budgets = [];
    t.mock.method(dgram, 'createSocket', () => {
        const socket = new EventEmitter();
        socket.bind = (_options, callback) => queueMicrotask(callback);
        socket.close = () => {};
        socket.send = (buffer, offset, length, port, address, callback) => {
            sends++;
            callback(null);
            const query = dnsPacket.decode(buffer);
            queueMicrotask(() => socket.emit('message', dnsPacket.encode({
                type: 'response', id: query.id, questions: query.questions
            }), { address, port }));
        };
        return socket;
    });
    await withValidationDependencies({
        getZoneApex: async domain => {
            const { queryBudget } = validationContext.getStore();
            budgets.push(queryBudget);
            assert.equal(queryBudget.remaining, 1000);
            const cache = new Map();
            for (let index = 0; index <= 1000; index++) {
                const result = await queryPublicNameserverUDP(`${index}.api-budget.test`,
                    '8.8.8.8', cache, 'SOA', { use0x20: false });
                assert.equal(result.error, index === 1000 ? 'QUERY_LIMIT_EXCEEDED' : undefined);
            }
            if (domain.startsWith('two.')) throw new Error('QUERY_LIMIT_EXCEEDED');
            return { zoneApex: '', currentNs: 'ns.api-budget.test', rcode: '' };
        }
    }, async server => {
        const responses = await Promise.all([
            postValidate(server, 'one.api-budget.test', '198.51.100.31'),
            postValidate(server, 'two.api-budget.test', '198.51.100.32')
        ]);
        for (const response of responses) {
            assert.equal(response.statusCode, 200);
            const result = JSON.parse(response.body);
            assert.equal(result.success, false);
            assert.equal(result.error, 'QUERY_LIMIT_EXCEEDED');
            assert.equal(result.queryLimitExceeded, true);
            assert.equal(result.status, 'indeterminate');
            assert.match(result.logs.join('\n'), /送信数の上限 \(1000\)/);
        }
    });
    assert.equal(sends, 2000);
    assert.equal(budgets.length, 2);
    assert.notEqual(budgets[0], budgets[1]);
    assert.ok(budgets.every(budget => budget.remaining === 0 && budget.exhausted));
});

test('問い合わせ名の上位ではないSOA所有者名をゾーン頂点として採用しない', async () => {
    const result = await getZoneApex('www.example.test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async (domain, serverIp) => serverIp === '192.0.2.1'
            ? {
                rcode: 'NOERROR', flags: 0,
                authorities: [{ name: 'example.test', type: 'NS', data: 'ns.example.test' }],
                additionals: [{ name: 'ns.example.test', type: 'A', data: '192.0.2.2' }]
            }
            : { rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER, answers: [{ name: 'corp.internal', type: 'SOA', data: {} }] }
    });
    assert.equal(result.zoneApex, 'example.test');
    assert.match(result.discoveryError, /SOA の所有者名 \[corp.internal\]/);
});

test('問い合わせ名と無関係な referral を辿らない', async () => {
    await assert.rejects(getZoneApex('www.example.test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async () => ({ rcode: 'NOERROR', flags: 0, authorities: [{ name: 'other.test', type: 'NS', data: 'ns.other.test' }] })
    }), /無関係な委任/);

    const queried = [];
    const result = await getZoneApex('www.example.test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async (domain, serverIp) => {
            queried.push(serverIp);
            return serverIp === '192.0.2.1'
                ? {
                    rcode: 'NOERROR', flags: 0,
                    authorities: [{ name: 'example.test', type: 'NS', data: 'ns.example.test' }],
                    additionals: [{ name: 'ns.example.test', type: 'A', data: '192.0.2.2' }]
                }
                : { rcode: 'NOERROR', flags: 0, authorities: [{ name: 'test', type: 'NS', data: 'ns.evil.test' }] };
        }
    });
    assert.deepEqual(queried, ['192.0.2.1', '192.0.2.2']);
    assert.equal(result.zoneApex, 'example.test');
    assert.match(result.discoveryError, /無関係な委任 \[test\]/);
});

test('RRset取得時に所有者名と署名種別を照合し、RRset・RRSIG・不在証明の上限を守る', async () => {
    const manyKeys = Array.from({ length: 33 }, () => ({ name: 'example.test', type: 'DNSKEY', data: makeDnskeyData() }));
    await assert.rejects(getResourceRecord('example.test', '192.0.2.3', 'DNSKEY', {
        queryDirectlyUDP: async () => ({ rcode: 'NOERROR', answers: manyKeys, authorities: [] })
    }), /DNSKEY RRsetが多すぎます/);

    const signatures = Array.from({ length: 20 }, (_, index) => ({
        name: index === 0 ? 'other.test' : 'example.test',
        type: 'RRSIG',
        data: { typeCovered: index === 1 ? 'AAAA' : 'A', id: index }
    }));
    const denialRecords = Array.from({ length: 40 }, (_, index) => ({
        name: `nsec-${index}.example.test`, type: 'NSEC',
        data: { nextDomain: `next-${index}.example.test`, rrtypes: [] }
    }));
    const denialSignatures = Array.from({ length: 70 }, (_, index) => ({
        name: `nsec-${index}.example.test`, type: 'RRSIG', data: { typeCovered: 'NSEC', id: index }
    }));
    const result = await getResourceRecord('example.test', '192.0.2.3', 'A', {
        queryDirectlyUDP: async () => ({
            rcode: 'NOERROR',
            answers: [
                { name: 'example.test', type: 'A', data: '192.0.2.10' },
                { name: 'other.test', type: 'A', data: '192.0.2.11' },
                ...signatures,
                { name: 'example.test', type: 'RRSIG', data: { typeCovered: 'AAAA' } }
            ],
            authorities: [
                ...denialRecords,
                { name: 'example.test', type: 'SOA', data: {} },
                ...denialSignatures
            ]
        })
    });
    assert.deepEqual(result.resourceRecords.map(record => record.data), ['192.0.2.10']);
    assert.equal(result.rrsigRecords.length, 8);
    assert.deepEqual(result.rrsigRecords.map(record => record.data.id), [2, 3, 4, 5, 6, 7, 8, 9]);
    assert.equal(result.denialRecords.length, 32);
    assert.equal(result.denialRrsigRecords.length, 64);

    const noRrset = await getResourceRecord('example.test', '192.0.2.3', 'A', {
        queryDirectlyUDP: async () => ({
            rcode: 'NOERROR',
            answers: [{ name: 'example.test', type: 'RRSIG', data: { typeCovered: 'A' } }],
            authorities: []
        })
    });
    assert.deepEqual(noRrset.resourceRecords, []);
    assert.deepEqual(noRrset.rrsigRecords, []);
});

test('レート制限キーはIPv6を/64単位、IPv4射影アドレスをIPv4として集計する', () => {
    assert.equal(getRateLimitKey('2001:db8:1:2:3:4:5:6'), getRateLimitKey('2001:db8:1:2::ffff'));
    assert.notEqual(getRateLimitKey('2001:db8:1:2::1'), getRateLimitKey('2001:db8:1:3::1'));
    assert.equal(getRateLimitKey('2001:db8::1'), '2001:db8:0:0::/64');
    assert.equal(getRateLimitKey('::ffff:203.0.113.5'), '203.0.113.5');
    assert.equal(getRateLimitKey('203.0.113.5'), '203.0.113.5');
});

test('ループバックのリバースプロキシが付与したX-Forwarded-Forでクライアントごとにレート制限する', async () => {
    let validations = 0;
    await withValidationDependencies({
        getZoneApex: async () => {
            validations++;
            return { zoneApex: '', hasCnameOrDname: true };
        }
    }, async server => {
        for (let count = 0; count < 60; count++) {
            assert.equal((await postValidate(server, 'example.test', '198.51.100.20')).statusCode, 200);
        }
        assert.equal((await postValidate(server, 'example.test', '198.51.100.20')).statusCode, 429);
        assert.equal((await postValidate(server, 'example.test', '198.51.100.21')).statusCode, 200);
        assert.equal(validations, 61);
    });
});

test('予期しないエラーの詳細を応答に含めない', async t => {
    t.mock.method(console, 'error', () => {});
    await withValidationDependencies({
        getZoneApex: async () => { throw new Error('secret internal detail'); }
    }, async server => {
        const response = await postValidate(server, 'example.test', '198.51.100.30');
        assert.equal(response.statusCode, 500);
        assert.doesNotMatch(response.body, /secret internal detail/);
    });
});

test('JSON以外の本文やオブジェクト以外のJSONは400を返す', async () => {
    const server = app.listen(0, '127.0.0.1');
    try {
        await once(server, 'listening');
        for (const [contentType, body] of [['text/plain', 'example.test'], ['application/json', '["example.test"]']]) {
            const response = await request(server, {
                method: 'POST', path: '/api/validate',
                headers: { 'Content-Type': contentType, 'X-Forwarded-For': '198.51.100.40' },
                body
            });
            assert.equal(response.statusCode, 400, contentType);
        }
    } finally {
        await new Promise(resolve => server.close(resolve));
    }
});

test('同時実行数の上限を超える検証要求は503を返す', async () => {
    let started = 0;
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    await withValidationDependencies({
        getZoneApex: async () => {
            started++;
            await gate;
            return { zoneApex: '', hasCnameOrDname: true };
        }
    }, async server => {
        const pending = Array.from({ length: 16 }, (_, index) => postValidate(server, 'example.test', `198.51.100.${100 + index}`));
        while (started < 16) await new Promise(resolve => setTimeout(resolve, 5));
        const rejected = await postValidate(server, 'example.test', '198.51.100.200');
        assert.equal(rejected.statusCode, 503);
        assert.ok(rejected.headers['retry-after']);
        release();
        for (const response of await Promise.all(pending)) assert.equal(response.statusCode, 200);
        assert.equal((await postValidate(server, 'example.test', '198.51.100.201')).statusCode, 200);
    });
});

test('期限切れのレート制限・DNS応答キャッシュを掃除する', () => {
    const now = Date.now() + 10 * 60000;
    checkRateLimit('stale-client');
    pruneExpiredEntries(now);
    assert.equal(checkRateLimit('stale-client').remaining, 59);
});

test('DS/CDS/CDNSKEY RRsetの件数を制限する', async () => {
    for (const [type, count] of [['DS', 17], ['CDS', 17], ['CDNSKEY', 33]]) {
        const record = { name: 'example.test', type, data: Buffer.alloc(5) };
        await assert.rejects(getResourceRecord('example.test', '192.0.2.3', type, {
            queryDirectlyUDP: async () => ({ rcode: 'NOERROR', answers: Array.from({ length: count }, () => record), authorities: [] })
        }), new RegExp(`${type} RRsetが多すぎます`));
    }
});

test('1クライアントの同時実行数を制限し、他のクライアントは処理を続けられる', async () => {
    let started = 0;
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    await withValidationDependencies({
        getZoneApex: async () => {
            started++;
            await gate;
            return { zoneApex: '', hasCnameOrDname: true };
        }
    }, async server => {
        const pending = [postValidate(server, 'example.test', '198.51.100.60'), postValidate(server, 'example.test', '198.51.100.60')];
        while (started < 2) await new Promise(resolve => setTimeout(resolve, 5));
        const rejected = await postValidate(server, 'example.test', '198.51.100.60');
        assert.equal(rejected.statusCode, 429);
        assert.match(JSON.parse(rejected.body).error, /同時に実行できる検証/);
        const otherClient = postValidate(server, 'example.test', '198.51.100.61');
        while (started < 3) await new Promise(resolve => setTimeout(resolve, 5));
        release();
        for (const response of await Promise.all([...pending, otherClient])) assert.equal(response.statusCode, 200);
    });
});

test('制限時間を超えて中断された検証は以降のDNS問い合わせを送信しない', async () => {
    const controller = new AbortController();
    controller.abort();
    const result = await validationContext.run({ signal: controller.signal }, () =>
        queryPublicNameserverUDP('example.test', '198.41.0.4', new Map(), 'SOA'));
    assert.equal(result.error, 'ABORTED');
});

test('DNAME による名前の書き換えと合成 CNAME の突き合わせを判定する', () => {
    assert.equal(applyDnameSubstitution('www.old.example.test', 'old.example.test', 'new.example.net'), 'www.new.example.net');
    assert.equal(applyDnameSubstitution('A.B.Old.Example.Test.', 'old.example.test', 'New.Example.Net.'), 'a.b.new.example.net');
    assert.equal(applyDnameSubstitution('www.old.example.test', 'old.example.test', '.'), 'www');
    // DNAME は所有者名そのものや、配下でない名前には適用されない
    assert.equal(applyDnameSubstitution('old.example.test', 'old.example.test', 'new.example.net'), null);
    assert.equal(applyDnameSubstitution('wwwold.example.test', 'old.example.test', 'new.example.net'), null);

    const dname = [{ name: 'old.example.test', type: 'DNAME', data: 'New.Example.Net' }];
    const analyze = (cnames, records = dname, name = 'www.old.example.test') =>
        analyzeDnameSynthesis(name, 'old.example.test', records, cnames.map(data => ({ name, type: 'CNAME', data })));

    const matched = analyze(['WWW.new.example.net.']);
    assert.deepEqual(
        [matched.target, matched.synthesizedName, matched.cnameMatches, matched.synthesisVerified],
        ['new.example.net', 'www.new.example.net', true, true]
    );
    assert.deepEqual([analyze([]).cnameMatches, analyze([]).synthesisVerified], [null, true]);
    assert.deepEqual([analyze(['www.evil.example']).cnameMatches, analyze(['www.evil.example']).synthesisVerified], [false, false]);
    assert.equal(analyze([], [...dname, ...dname]).synthesisVerified, false);
    const tooLong = analyze([], [{ ...dname[0], data: `${'a'.repeat(60)}.${'b'.repeat(60)}.${'c'.repeat(60)}.example` }],
        `${'d'.repeat(60)}.${'e'.repeat(10)}.old.example.test`);
    assert.equal(tooLong.synthesisVerified, false);
    assert.match(tooLong.diagnostics[0], /YXDOMAIN/);
});

test('問い合わせ名の上位に DNAME がある場合は、DNAME を持つゾーンを検証対象にする', async () => {
    const queries = [];
    const result = await getZoneApex('www.old.example.test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async (name, serverIp, cache, type) => {
            queries.push(`${type} ${name}`);
            if (name === 'www.old.example.test') {
                return {
                    rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER,
                    answers: [
                        { name: 'Old.Example.Test', type: 'DNAME', data: 'new.example.net' },
                        { name: 'www.old.example.test', type: 'CNAME', data: 'www.new.example.net' }
                    ]
                };
            }
            return {
                rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER, answers: [],
                authorities: [{ name: 'example.test', type: 'SOA', data: {} }]
            };
        }
    });

    assert.deepEqual(queries, ['SOA www.old.example.test', 'SOA old.example.test']);
    assert.equal(result.zoneApex, 'example.test');
    assert.deepEqual(result.dname, { owner: 'old.example.test', target: 'new.example.net' });
    assert.equal(result.hasCnameOrDname, false);
});

test('書き換え後の名前が長すぎて YXDOMAIN が返る場合も、DNAME を持つゾーンを検証対象にする', async () => {
    const result = await getZoneApex('www.old.example.test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async (name) => name === 'www.old.example.test'
            ? {
                rcode: 'YXDOMAIN', flags: dnsPacket.AUTHORITATIVE_ANSWER,
                answers: [{ name: 'old.example.test', type: 'DNAME', data: 'new.example.net' }]
            }
            : {
                rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER, answers: [],
                authorities: [{ name: 'example.test', type: 'SOA', data: {} }]
            }
    });

    assert.equal(result.zoneApex, 'example.test');
    assert.deepEqual(result.dname, { owner: 'old.example.test', target: 'new.example.net' });
});

test('問い合わせ名の上位ではない DNAME や別の名前の CNAME では、従来どおり探索を打ち切る', async () => {
    for (const answers of [
        [{ name: 'other.example.test', type: 'DNAME', data: 'new.example.net' }],
        [{ name: 'other.example.test', type: 'CNAME', data: 'www.new.example.net' }]
    ]) {
        const result = await getZoneApex('www.old.example.test', {
            initialNameserver: '192.0.2.1',
            queryDirectlyUDP: async () => ({ rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER, answers })
        });
        assert.equal(result.zoneApex, '');
        assert.equal(result.hasCnameOrDname, true);
        assert.equal(result.dname, undefined);
        assert.equal(result.cname, undefined);
    }
});

test('問い合わせ名が CNAME の場合は、上位の名前から CNAME を持つゾーンを特定する', async () => {
    const soa = name => ({
        rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER,
        answers: [{ name, type: 'SOA', data: {} }]
    });
    const alias = (name, data) => ({
        rcode: 'NOERROR', flags: dnsPacket.AUTHORITATIVE_ANSWER,
        answers: [{ name, type: 'CNAME', data }]
    });
    const queries = [];
    const result = await getZoneApex('WWW.Alias.Example.Test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async (name) => {
            queries.push(name);
            // 1 つ上の名前も CNAME で、その上がゾーン頂点
            if (name === 'WWW.Alias.Example.Test') return alias(name, 'Target.Example.Net');
            if (name === 'alias.example.test') return alias(name, 'other.example.net');
            return soa(name);
        }
    });

    assert.deepEqual(queries, ['WWW.Alias.Example.Test', 'alias.example.test', 'example.test']);
    assert.equal(result.zoneApex, 'example.test');
    assert.deepEqual(result.cname, { owner: 'www.alias.example.test', target: 'target.example.net' });
    assert.equal(result.hasCnameOrDname, false);

    // 上位の名前のゾーンを特定できない場合は打ち切る
    const unresolved = await getZoneApex('www.example.test', {
        initialNameserver: '192.0.2.1',
        queryDirectlyUDP: async (name) => name === 'www.example.test'
            ? alias(name, 'target.example.net')
            : { rcode: 'REFUSED', flags: 0, answers: [] }
    });
    assert.equal(unresolved.zoneApex, '');
    assert.equal(unresolved.hasCnameOrDname, true);
});

test('DNAME 配下の名前は、署名済み DNAME と書き換え結果を API 経由で検証する', async () => {
    const zone = 'child.example.test';
    const parentZone = 'example.test';
    const owner = 'old.child.example.test';
    const domain = 'www.old.child.example.test';
    const parentIp = '192.0.2.1';
    const childIp = '192.0.2.2';
    const parentKey = makeSigningKey(15, 257);
    const childKsk = makeSigningKey(15, 257);
    const childZsk = makeSigningKey(15, 256);
    const parentDnskey = { name: parentZone, type: 'DNSKEY', data: parentKey.data };
    const childDnskeys = [
        { name: zone, type: 'DNSKEY', data: childKsk.data },
        { name: zone, type: 'DNSKEY', data: childZsk.data }
    ];
    const dsRecord = { name: zone, type: 'DS', data: makeDsForDnskey(zone, childKsk.data) };
    const dsSignature = makeSignedRrsig(zone, parentZone, 'DS', [dsRecord], parentKey);
    const dnskeySignature = makeSignedRrsig(zone, zone, 'DNSKEY', childDnskeys, childKsk);
    // 署名は小文字のターゲットで作り、応答は大文字を含むターゲットで返す (正規形での検証を確認する)
    const dnameSignature = makeSignedRrsig(owner, zone, 'DNAME', [{ data: 'new.example.net' }], childZsk);
    const dnameRecord = { name: owner, type: 'DNAME', data: 'New.Example.NET' };
    const response = (resourceRecords, rrsigRecords = []) => ({
        rcode: 'NOERROR', resourceRecords, rrsigRecords, denialRecords: [], denialRrsigRecords: []
    });
    let cnameTarget = 'www.new.example.net';
    let corruptSignature = false;
    const queried = [];
    const previousDependencies = app.locals.dnssecValidationDependencies;
    app.locals.dnssecValidationDependencies = {
        getZoneApex: async () => ({
            zoneApex: zone,
            parentNs: 'ns.example.test',
            currentNs: 'ns.child.example.test',
            parentNameservers: ['ns.example.test'],
            childNameservers: ['ns.child.example.test'],
            rcode: 'NOERROR',
            hasCnameOrDname: false,
            dname: { owner, target: 'new.example.net' }
        }),
        getARecord: async nameserver => nameserver === 'ns.example.test' ? parentIp : childIp,
        getResourceRecord: async (queryName, serverIp, recordType) => {
            if (recordType === 'DS') return response([dsRecord], [dsSignature]);
            if (recordType === 'DNSKEY' && serverIp === parentIp) return response([parentDnskey]);
            if (recordType === 'DNSKEY') return response(childDnskeys, [dnskeySignature]);
            queried.push(`${recordType} ${queryName}`);
            if (recordType === 'DNAME' && queryName === owner) {
                const signature = { ...dnameSignature, data: { ...dnameSignature.data, signature: Buffer.from(dnameSignature.data.signature) } };
                if (corruptSignature) signature.data.signature[0] ^= 1;
                return response([dnameRecord], [signature]);
            }
            if (recordType === 'CNAME' && queryName === domain) {
                return response(cnameTarget ? [{ name: domain, type: 'CNAME', data: cnameTarget }] : []);
            }
            throw new Error(`Unexpected query ${recordType} for ${queryName}`);
        },
        compareAuthorityRecordSets: async (zoneName, nameservers, recordType) => ({
            recordType, complete: true, consistent: true, hasDifferences: false, servers: []
        }),
        diagnoseDsProposals: async () => ({ parentDs: [], cds: null, cdnskey: null, notes: [] })
    };

    const server = app.listen(0);
    const validate = async () => JSON.parse((await request(server, {
        method: 'POST',
        path: '/api/validate',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain, recordType: 'A' })
    })).body);
    try {
        const secure = await validate();
        const validation = secure.diagram.child.aRecordValidation;
        assert.equal(secure.status, 'secure');
        assert.equal(secure.statusLabel, 'Secure（DNAMEによる書き換えを検証）');
        assert.equal(secure.success, true);
        assert.equal(secure.diagram.child.name, zone);
        assert.equal(validation.recordType, 'A');
        assert.equal(validation.signedRecordType, 'DNAME');
        assert.equal(validation.signatures[0].trustChainVerified, true);
        assert.deepEqual(
            [validation.dname.owner, validation.dname.target, validation.dname.synthesizedName, validation.dname.cnameMatches],
            [owner, 'new.example.net', 'www.new.example.net', true]
        );
        assert.ok(secure.logs.some(line => line.includes('www.new.example.net') && line.includes('改めて検証')));
        // 署名のない合成 CNAME ではなく DNAME RRset を検証対象にし、入力名の A は問い合わせない
        assert.deepEqual(queried, [`DNAME ${owner}`, `CNAME ${domain}`]);

        cnameTarget = '';
        const withoutCname = await validate();
        assert.equal(withoutCname.status, 'secure');
        assert.equal(withoutCname.diagram.child.aRecordValidation.dname.cnameMatches, null);

        cnameTarget = 'www.evil.example';
        const mismatched = await validate();
        assert.equal(mismatched.status, 'bogus');
        assert.equal(mismatched.statusLabel, 'Bogus（DNAMEと合成CNAMEの不一致）');
        assert.equal(mismatched.success, false);

        cnameTarget = 'www.new.example.net';
        corruptSignature = true;
        const tampered = await validate();
        assert.equal(tampered.status, 'bogus');
        assert.equal(tampered.success, false);
        assert.equal(tampered.diagram.child.aRecordValidation.signatures[0].trustChainVerified, false);
    } finally {
        if (previousDependencies === undefined) delete app.locals.dnssecValidationDependencies;
        else app.locals.dnssecValidationDependencies = previousDependencies;
        await new Promise(resolve => server.close(resolve));
    }
});

test('CNAME の名前は、署名済み CNAME RRset を API 経由で検証する', async () => {
    const zone = 'child.example.test';
    const parentZone = 'example.test';
    const domain = 'www.child.example.test';
    const parentIp = '192.0.2.1';
    const childIp = '192.0.2.2';
    const parentKey = makeSigningKey(15, 257);
    const childKsk = makeSigningKey(15, 257);
    const childZsk = makeSigningKey(15, 256);
    const parentDnskey = { name: parentZone, type: 'DNSKEY', data: parentKey.data };
    const childDnskeys = [
        { name: zone, type: 'DNSKEY', data: childKsk.data },
        { name: zone, type: 'DNSKEY', data: childZsk.data }
    ];
    const dsRecord = { name: zone, type: 'DS', data: makeDsForDnskey(zone, childKsk.data) };
    const dsSignature = makeSignedRrsig(zone, parentZone, 'DS', [dsRecord], parentKey);
    const dnskeySignature = makeSignedRrsig(zone, zone, 'DNSKEY', childDnskeys, childKsk);
    // 署名は小文字のターゲットで作り、応答は大文字を含むターゲットで返す (正規形での検証を確認する)
    const cnameSignature = makeSignedRrsig(domain, zone, 'CNAME', [{ data: 'target.example.net' }], childZsk);
    const cnameRecord = { name: domain, type: 'CNAME', data: 'Target.Example.NET' };
    const response = (resourceRecords, rrsigRecords = []) => ({
        rcode: 'NOERROR', resourceRecords, rrsigRecords, denialRecords: [], denialRrsigRecords: []
    });
    let cnameRecords = [cnameRecord];
    let corruptSignature = false;
    const queried = [];
    const previousDependencies = app.locals.dnssecValidationDependencies;
    app.locals.dnssecValidationDependencies = {
        getZoneApex: async () => ({
            zoneApex: zone,
            parentNs: 'ns.example.test',
            currentNs: 'ns.child.example.test',
            parentNameservers: ['ns.example.test'],
            childNameservers: ['ns.child.example.test'],
            rcode: 'NOERROR',
            hasCnameOrDname: false,
            cname: { owner: domain, target: 'target.example.net' }
        }),
        getARecord: async nameserver => nameserver === 'ns.example.test' ? parentIp : childIp,
        getResourceRecord: async (queryName, serverIp, recordType) => {
            if (recordType === 'DS') return response([dsRecord], [dsSignature]);
            if (recordType === 'DNSKEY' && serverIp === parentIp) return response([parentDnskey]);
            if (recordType === 'DNSKEY') return response(childDnskeys, [dnskeySignature]);
            queried.push(`${recordType} ${queryName}`);
            if (recordType === 'CNAME' && queryName === domain) {
                const signature = { ...cnameSignature, data: { ...cnameSignature.data, signature: Buffer.from(cnameSignature.data.signature) } };
                if (corruptSignature) signature.data.signature[0] ^= 1;
                return response(cnameRecords, [signature]);
            }
            throw new Error(`Unexpected query ${recordType} for ${queryName}`);
        },
        compareAuthorityRecordSets: async (zoneName, nameservers, recordType) => ({
            recordType, complete: true, consistent: true, hasDifferences: false, servers: []
        }),
        diagnoseDsProposals: async () => ({ parentDs: [], cds: null, cdnskey: null, notes: [] })
    };

    const server = app.listen(0);
    const validate = async (recordType = 'A') => JSON.parse((await request(server, {
        method: 'POST',
        path: '/api/validate',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain, recordType })
    })).body);
    try {
        const secure = await validate();
        const validation = secure.diagram.child.aRecordValidation;
        assert.equal(secure.status, 'secure');
        assert.equal(secure.statusLabel, 'Secure（CNAMEを検証）');
        assert.equal(secure.success, true);
        assert.equal(validation.recordType, 'A');
        assert.equal(validation.signedRecordType, 'CNAME');
        assert.equal(validation.signatures[0].trustChainVerified, true);
        assert.deepEqual(validation.cname, { owner: domain, target: 'target.example.net', valid: true });
        assert.ok(secure.logs.some(line => line.includes('target.example.net') && line.includes('改めて検証')));
        // 選択した A ではなく、入力名の CNAME RRset を検証対象にする
        assert.deepEqual(queried, [`CNAME ${domain}`]);

        // CNAME レコード自体の検証を選んだ場合は、通常の成功として扱う
        const explicit = await validate('CNAME');
        assert.equal(explicit.status, 'secure');
        assert.equal(explicit.statusLabel, 'Secure（検証成功）');

        corruptSignature = true;
        const tampered = await validate();
        assert.equal(tampered.status, 'bogus');
        assert.equal(tampered.success, false);
        assert.equal(tampered.diagram.child.aRecordValidation.signatures[0].trustChainVerified, false);

        corruptSignature = false;
        cnameRecords = [];
        const missing = await validate();
        assert.equal(missing.status, 'indeterminate');
        assert.match(missing.diagram.child.aRecordValidation.error, /CNAME レコードを取得できませんでした/);
    } finally {
        if (previousDependencies === undefined) delete app.locals.dnssecValidationDependencies;
        else app.locals.dnssecValidationDependencies = previousDependencies;
        await new Promise(resolve => server.close(resolve));
    }
});

test('CNAME RRset が複数レコードの場合は成功にしない', () => {
    const diagram = {
        checks: { dsSignature: true, dnskeySignature: true, dsKeyMatch: true },
        parent: { ds: [{}] },
        child: {
            dnskey: [{}],
            aRecordValidation: {
                queried: true, recordType: 'A', recordsFound: true,
                signatures: [{ trustChainVerified: true }],
                cname: { owner: 'www.example.test', target: '', valid: false }
            }
        }
    };
    assert.equal(isValidationSuccessful(diagram), false);
    assert.equal(classifyValidationResult(diagram).statusLabel, '判定不能（CNAME RRsetが不正）');
});

test('PORT 環境変数の値を検証し、未指定なら既定のポート番号を使う', async () => {
    const { parsePort } = await import('../dnssec-validator.js');
    assert.equal(parsePort(undefined, 3002), 3002);
    assert.equal(parsePort('', 3002), 3002);
    assert.equal(parsePort('8080', 3002), 8080);
    for (const value of ['0', '65536', 'abc', '80.5', ' 80', '-1']) {
        assert.throws(() => parsePort(value, 3002), /Invalid PORT/);
    }
});
