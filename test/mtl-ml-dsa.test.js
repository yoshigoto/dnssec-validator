import assert from 'node:assert/strict';
import test from 'node:test';

import { cshake128 } from '@noble/hashes/sha3-addons.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import dnsPacket from 'dns-packet';

import {
    buildDnskeyFullRdata,
    calculateKeyTag,
    encodeDomainNameCanonical,
    getResourceRecord,
    verifyMTLMLDSASignature,
    verifyRecordRrsig
} from '../dnssec-validator.js';

const signingKey = ml_dsa44.keygen(new Uint8Array(ml_dsa44.lengths.seed));
const dnskey = {
    name: 'example.test',
    type: 'DNSKEY',
    data: { flags: 256, protocol: 3, algorithm: 19, key: Buffer.from(signingKey.publicKey) }
};
const sid = Buffer.from('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex');
const randomizer = Buffer.from('00112233445566778899aabbccddeeff', 'hex');

function uint64(value) {
    const result = Buffer.alloc(8);
    result.writeBigUInt64BE(BigInt(value));
    return result;
}

function makeRrsig(owner, address, now = Math.floor(Date.now() / 1000)) {
    const record = { name: owner, type: 'A', ttl: 300, data: address };
    const keyTag = calculateKeyTag(dnskey.data.algorithm, buildDnskeyFullRdata(dnskey.data));
    const data = {
        typeCovered: 'A',
        algorithm: 19,
        labels: owner.split('.').length,
        originalTTL: 300,
        expiration: now + 3600,
        inception: now - 60,
        keyTag,
        signersName: 'example.test'
    };
    const header = Buffer.alloc(18);
    header.writeUInt16BE(1, 0);
    header.writeUInt8(data.algorithm, 2);
    header.writeUInt8(data.labels, 3);
    header.writeUInt32BE(data.originalTTL, 4);
    header.writeUInt32BE(data.expiration, 8);
    header.writeUInt32BE(data.inception, 12);
    header.writeUInt16BE(data.keyTag, 16);
    const rdata = Buffer.from(address.split('.').map(Number));
    const rrHeader = Buffer.alloc(10);
    rrHeader.writeUInt16BE(1, 0);
    rrHeader.writeUInt16BE(1, 2);
    rrHeader.writeUInt32BE(data.originalTTL, 4);
    rrHeader.writeUInt16BE(rdata.length, 8);
    const message = Buffer.concat([
        header,
        encodeDomainNameCanonical(data.signersName),
        encodeDomainNameCanonical(owner),
        rrHeader,
        rdata
    ]);
    return { record, data, message };
}

function leafHash(message, index) {
    return Buffer.from(cshake128(Buffer.concat([
        sid, randomizer, uint64(index), Buffer.from([0]), message
    ]), { dkLen: 16, personalization: Buffer.from('MTLLEAF') }));
}

function hashNode(left, right, leftHash, rightHash) {
    return Buffer.from(cshake128(Buffer.concat([
        sid, uint64(left), uint64(right), leftHash, rightHash
    ]), { dkLen: 16, personalization: Buffer.from('MTLINT') }));
}

function makeCondensed(message, leafIndex, rungLeft, rungRight, siblingHashes) {
    const header = Buffer.alloc(76 + siblingHashes.length * 16);
    sid.copy(header, 2);
    randomizer.copy(header, 34);
    header.writeBigUInt64BE(BigInt(leafIndex), 50);
    header.writeBigUInt64BE(BigInt(rungLeft), 58);
    header.writeBigUInt64BE(BigInt(rungRight), 66);
    header.writeUInt16BE(siblingHashes.length, 74);
    siblingHashes.forEach((hash, index) => hash.copy(header, 76 + index * 16));
    return header;
}

function makeLadder(rungs) {
    const signedData = Buffer.alloc(36 + rungs.length * 32);
    sid.copy(signedData, 2);
    signedData.writeUInt16BE(rungs.length, 34);
    rungs.forEach((rung, index) => {
        const offset = 36 + index * 32;
        signedData.writeBigUInt64BE(BigInt(rung.left), offset);
        signedData.writeBigUInt64BE(BigInt(rung.right), offset + 8);
        rung.hash.copy(signedData, offset + 16);
    });
    const signature = Buffer.from(ml_dsa44.sign(signedData, signingKey.secretKey));
    const signatureLength = Buffer.alloc(4);
    signatureLength.writeUInt32BE(signature.length);
    return Buffer.concat([signedData, signatureLength, signature]);
}

function makeRrsigSignature(message, leafIndex, rungLeft, rungRight, siblingHashes, ladder = Buffer.alloc(0)) {
    return Buffer.concat([makeCondensed(message, leafIndex, rungLeft, rungRight, siblingHashes), ladder]);
}

test('MTL-ML-DSA-44 verifies a single-leaf signed ladder and rejects malformed or tampered data', () => {
    const fixture = makeRrsig('www.example.test', '192.0.2.1');
    const root = leafHash(fixture.message, 0);
    const ladder = makeLadder([{ left: 0, right: 0, hash: root }]);
    const signature = makeRrsigSignature(fixture.message, 0, 0, 0, [], ladder);
    const rrsig = { name: fixture.record.name, type: 'RRSIG', data: { ...fixture.data, signature } };
    const verify = (record = fixture.record, candidate = rrsig) =>
        verifyRecordRrsig([record], candidate, dnskey, fixture.record.name);

    const decoded = dnsPacket.decode(dnsPacket.encode({
        type: 'response', id: 1, answers: [fixture.record, rrsig]
    }));
    const decodedRrsig = decoded.answers.find(record => record.type === 'RRSIG');
    assert.deepEqual(decodedRrsig.data.signature, signature);
    assert.equal(verifyRecordRrsig([fixture.record], decodedRrsig, dnskey, fixture.record.name).verified, true);
    assert.equal(verify().verified, true);
    assert.equal(verify({ ...fixture.record, data: '192.0.2.2' }).verified, false);
    assert.equal(verify(fixture.record, {
        ...rrsig, data: { ...rrsig.data, signature: signature.subarray(0, -1) }
    }).verified, false);
    assert.equal(verify(fixture.record, {
        ...rrsig, data: { ...rrsig.data, signature: Buffer.from(signature).fill(0, signature.length - 2420) }
    }).verified, false);
    assert.equal(verifyMTLMLDSASignature(dnskey.data.key, signature.subarray(0, 75), fixture.message, 19).verified, false);
});

test('MTL-ML-DSA-44 verifies a condensed signature using a deduplicated ladder in the same response', () => {
    const first = makeRrsig('a.example.test', '192.0.2.10');
    const second = makeRrsig('b.example.test', '192.0.2.11');
    const firstLeaf = leafHash(first.message, 0);
    const secondLeaf = leafHash(second.message, 1);
    const root = Buffer.from(cshake128(Buffer.concat([
        sid, uint64(0), uint64(1), firstLeaf, secondLeaf
    ]), { dkLen: 16, personalization: Buffer.from('MTLINT') }));
    const ladder = makeLadder([{ left: 0, right: 1, hash: root }]);
    const fullSignature = makeRrsigSignature(first.message, 0, 0, 1, [secondLeaf], ladder);
    const condensedSignature = makeRrsigSignature(second.message, 1, 0, 1, [firstLeaf]);
    const invalidRootLadder = makeLadder([{ left: 0, right: 1, hash: Buffer.alloc(16, 0xff) }]);
    const invalidRootFullSignature = makeRrsigSignature(first.message, 0, 0, 1, [secondLeaf], invalidRootLadder);
    const invalidSignatureLadder = Buffer.from(ladder);
    invalidSignatureLadder[invalidSignatureLadder.length - 1] ^= 1;
    const invalidSignatureFullSignature = makeRrsigSignature(first.message, 0, 0, 1, [secondLeaf], invalidSignatureLadder);
    const rrsig = {
        name: second.record.name,
        type: 'RRSIG',
        data: { ...second.data, signature: condensedSignature },
        mtlSignatureCandidates: [invalidRootFullSignature, invalidSignatureFullSignature, fullSignature]
    };

    const result = verifyRecordRrsig([second.record], rrsig, dnskey, second.record.name);
    assert.equal(result.verified, true, result.reason);
    assert.equal(verifyRecordRrsig([second.record], {
        ...rrsig, mtlSignatureCandidates: []
    }, dnskey, second.record.name).verified, false);
    const malformedFullSignature = Buffer.concat([condensedSignature, ladder.subarray(0, -1)]);
    assert.equal(verifyRecordRrsig([second.record], {
        ...rrsig,
        data: { ...rrsig.data, signature: malformedFullSignature }
    }, dnskey, second.record.name).verified, false);
});

test('MTL-ML-DSA-44 verifies a two-level path to a later rung and rejects altered or truncated proofs', () => {
    const messages = Array.from({ length: 14 }, (_, index) => Buffer.from(`rrset-${index}`));
    const leaves = messages.map((message, index) => leafHash(message, index));
    const rung8To9 = hashNode(8, 9, leaves[8], leaves[9]);
    const rung10To11 = hashNode(10, 11, leaves[10], leaves[11]);
    const targetRungHash = hashNode(8, 11, rung8To9, rung10To11);
    const ladder = makeLadder([
        { left: 0, right: 7, hash: Buffer.alloc(16, 1) },
        { left: 8, right: 11, hash: targetRungHash },
        { left: 12, right: 13, hash: Buffer.alloc(16, 2) }
    ]);
    const condensed = makeCondensed(messages[9], 9, 8, 11, [leaves[8], rung10To11]);
    const signature = Buffer.concat([condensed, ladder]);
    const verify = candidate => verifyMTLMLDSASignature(
        dnskey.data.key, candidate, messages[9], 19
    );

    assert.deepEqual(verify(signature), { verified: true, reason: '' });

    const alteredSibling = Buffer.from(signature);
    alteredSibling[76] ^= 1;
    assert.equal(verify(alteredSibling).verified, false);

    const truncatedLaterRung = Buffer.from(signature);
    truncatedLaterRung.writeUInt16BE(4, condensed.length + 34);
    assert.equal(verify(truncatedLaterRung).verified, false);
});

test('MTL-ML-DSA-44 verifies unaligned perfect rungs with full and shared ladders', () => {
    for (const left of [1n, (1n << 64n) - 5n]) {
        const messages = Array.from({ length: 4 }, (_, index) => Buffer.from(`unaligned-${left}-${index}`));
        const leaves = messages.map((message, index) => leafHash(message, left + BigInt(index)));
        const firstPair = hashNode(left, left + 1n, leaves[0], leaves[1]);
        const secondPair = hashNode(left + 2n, left + 3n, leaves[2], leaves[3]);
        const root = hashNode(left, left + 3n, firstPair, secondPair);
        const ladder = makeLadder([{ left, right: left + 3n, hash: root }]);
        const paths = [
            [leaves[1], secondPair],
            [leaves[0], secondPair],
            [leaves[3], firstPair],
            [leaves[2], firstPair]
        ];
        const signatures = paths.map((path, index) => makeRrsigSignature(
            messages[index], left + BigInt(index), left, left + 3n, path, ladder
        ));

        for (let index = 0; index < signatures.length; index++) {
            const full = signatures[index];
            const condensed = full.subarray(0, 76 + 2 * 16);
            assert.deepEqual(verifyMTLMLDSASignature(dnskey.data.key, full, messages[index], 19),
                { verified: true, reason: '' });
            assert.deepEqual(verifyMTLMLDSASignature(dnskey.data.key, condensed, messages[index], 19, [signatures[0]]),
                { verified: true, reason: '' });

            const altered = Buffer.from(full);
            altered[76] ^= 1;
            assert.equal(verifyMTLMLDSASignature(dnskey.data.key, altered, messages[index], 19).verified, false);
        }

        const invalidRange = Buffer.from(signatures[0]);
        invalidRange.writeBigUInt64BE(left + 2n, 66);
        assert.equal(verifyMTLMLDSASignature(dnskey.data.key, invalidRange, messages[0], 19).verified, false);

        const shortPath = makeRrsigSignature(messages[0], left, left, left + 3n, [paths[0][0]], ladder);
        assert.equal(verifyMTLMLDSASignature(dnskey.data.key, shortPath, messages[0], 19).verified, false);

        const outsideRung = Buffer.from(signatures[0]);
        outsideRung.writeBigUInt64BE(left + 4n, 50);
        assert.equal(verifyMTLMLDSASignature(dnskey.data.key, outsideRung, messages[0], 19).verified, false);
    }
});

test('getResourceRecord shares signed MTL ladders across RRSIGs in the same DNS response', async () => {
    const first = makeRrsig('a.example.test', '192.0.2.10');
    const second = makeRrsig('b.example.test', '192.0.2.11');
    const firstLeaf = leafHash(first.message, 0);
    const secondLeaf = leafHash(second.message, 1);
    const root = Buffer.from(cshake128(Buffer.concat([
        sid, uint64(0), uint64(1), firstLeaf, secondLeaf
    ]), { dkLen: 16, personalization: Buffer.from('MTLINT') }));
    const ladder = makeLadder([{ left: 0, right: 1, hash: root }]);
    const fullSignature = makeRrsigSignature(first.message, 0, 0, 1, [secondLeaf], ladder);
    const otherSignature = Buffer.alloc(2700, 2);
    const denialSignature = fullSignature;
    const targetRrsig = {
        name: second.record.name,
        type: 'RRSIG',
        data: { ...second.data, signature: makeRrsigSignature(second.message, 1, 0, 1, [firstLeaf]) }
    };
    const result = await getResourceRecord(second.record.name, '192.0.2.53', 'A', {
        queryDirectlyUDP: async () => ({
            rcode: 'NOERROR',
            answers: [
                first.record,
                { name: first.record.name, type: 'RRSIG', data: { ...first.data, signature: fullSignature } },
                { name: 'a.example.test', type: 'RRSIG', data: { typeCovered: 'MX', algorithm: 19, signature: otherSignature } },
                second.record,
                targetRrsig
            ],
            authorities: [
                { name: 'example.test', type: 'NSEC', data: { nextDomain: 'z.example.test', rrtypes: [] } },
                { name: 'example.test', type: 'RRSIG', data: { typeCovered: 'NSEC', algorithm: 19, signature: denialSignature } }
            ]
        })
    });

    assert.deepEqual(result.rrsigRecords[0].mtlSignatureCandidates, [
        fullSignature, otherSignature, denialSignature
    ]);
    assert.deepEqual(result.resourceRecords, [second.record]);
    assert.deepEqual(result.denialRrsigRecords[0].mtlSignatureCandidates, [
        fullSignature, otherSignature, denialSignature
    ]);
    assert.equal(verifyRecordRrsig(
        result.resourceRecords, result.rrsigRecords[0], dnskey, second.record.name
    ).verified, true);
});
