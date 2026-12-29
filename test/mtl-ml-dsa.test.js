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

function makeLadder(rungLeft, rungRight, hash) {
    const signedData = Buffer.alloc(68);
    sid.copy(signedData, 2);
    signedData.writeUInt16BE(1, 34);
    signedData.writeBigUInt64BE(BigInt(rungLeft), 36);
    signedData.writeBigUInt64BE(BigInt(rungRight), 44);
    hash.copy(signedData, 52);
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
    const ladder = makeLadder(0, 0, root);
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
    const ladder = makeLadder(0, 1, root);
    const fullSignature = makeRrsigSignature(first.message, 0, 0, 1, [secondLeaf], ladder);
    const condensedSignature = makeRrsigSignature(second.message, 1, 0, 1, [firstLeaf]);
    const invalidRootLadder = makeLadder(0, 1, Buffer.alloc(16, 0xff));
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

test('getResourceRecord shares signed MTL ladders across RRSIGs in the same DNS response', async () => {
    const fullSignature = Buffer.alloc(2700, 1);
    const otherSignature = Buffer.alloc(2700, 2);
    const denialSignature = Buffer.alloc(2700, 3);
    const result = await getResourceRecord('www.example.test', '192.0.2.53', 'A', {
        queryDirectlyUDP: async () => ({
            rcode: 'NOERROR',
            answers: [
                { name: 'www.example.test', type: 'A', data: '192.0.2.10' },
                { name: 'www.example.test', type: 'RRSIG', data: { typeCovered: 'A', algorithm: 19, signature: fullSignature } },
                { name: 'www.example.test', type: 'RRSIG', data: { typeCovered: 'MX', algorithm: 19, signature: otherSignature } }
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
    assert.deepEqual(result.denialRrsigRecords[0].mtlSignatureCandidates, [
        fullSignature, otherSignature, denialSignature
    ]);
});
