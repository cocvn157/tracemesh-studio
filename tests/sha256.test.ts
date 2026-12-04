import { describe, expect, it } from 'vitest';
import { GENESIS_HASH, canonicalStringify, sha256Hex, shortHash } from '@engine/sha256';

describe('FIPS 180-4 SHA-256 & Canonical JSON', () => {
  it('matches NIST vector for empty string', () => {
    expect(sha256Hex('')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
  });

  it('matches NIST vector for "abc"', () => {
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('matches NIST 448-bit two-block message vector', () => {
    expect(sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    );
  });

  it('matches NIST 896-bit vector', () => {
    expect(
      sha256Hex(
        'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu',
      ),
    ).toBe('cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1');
  });

  it('hashes multi-byte UTF-8 and zero-width characters deterministically', () => {
    const a = sha256Hex('trace\u200Bmesh-việt-nam');
    const b = sha256Hex('trace\u200Bmesh-việt-nam');
    const c = sha256Hex('tracemesh-việt-nam');
    expect(a).toBe(b);
    expect(a).toHaveLength(64);
    expect(a).not.toBe(c);
  });

  it('canonicalStringify sorts nested object keys deterministically', () => {
    const x = canonicalStringify({ z: 1, a: { d: 4, b: 2 }, arr: [{ y: 1, x: 2 }] });
    const y = canonicalStringify({ arr: [{ x: 2, y: 1 }], a: { b: 2, d: 4 }, z: 1 });
    expect(x).toBe(y);
    expect(x).toBe('{"a":{"b":2,"d":4},"arr":[{"x":2,"y":1}],"z":1}');
  });

  it('canonicalStringify preserves array ordering and skips undefined fields', () => {
    expect(canonicalStringify({ a: 1, b: undefined })).toBe('{"a":1}');
    expect(canonicalStringify([3, 1, 2])).toBe('[3,1,2]');
  });

  it('provides 64-zero genesis hash and shortHash prefix helper', () => {
    expect(GENESIS_HASH).toMatch(/^0{64}$/);
    expect(shortHash('abcdef1234567890', 10)).toBe('abcdef1234');
  });
});
