import { describe, expect, it } from 'vitest';
import { isNonRoutableIpv4, isNonRoutableIpv6, validateTarget } from '@/utils/validation';

describe('validateTarget', () => {
  it('accepts valid public domains and subdomains', () => {
    const apex = validateTarget('Example.COM');
    expect(apex.ok).toBe(true);
    expect(apex.target?.kind).toBe('domain');
    expect(apex.target?.normalized).toBe('example.com');
    expect(apex.target?.apexDomain).toBe('example.com');
    expect(apex.target?.isSubdomain).toBe(false);

    const sub = validateTarget('api.sub.example.co.uk.');
    expect(sub.ok).toBe(true);
    expect(sub.target?.normalized).toBe('api.sub.example.co.uk');
    expect(sub.target?.apexDomain).toBe('example.co.uk');
    expect(sub.target?.subdomain).toBe('api.sub');
    expect(sub.target?.isSubdomain).toBe(true);
  });

  it('accepts valid public IPv4 and IPv6 addresses', () => {
    const v4 = validateTarget('8.8.8.8');
    expect(v4.ok).toBe(true);
    expect(v4.target?.kind).toBe('ipv4');

    const v6 = validateTarget('2001:4860:4860::8888');
    expect(v6.ok).toBe(true);
    expect(v6.target?.kind).toBe('ipv6');
  });

  it('rejects URL schemes, credentials, ports, paths, and whitespace', () => {
    const invalidInputs = [
      '',
      '   ',
      'https://example.com',
      'http://example.com/path',
      'javascript:alert(1)',
      'user:pass@example.com',
      'example.com:8443',
      '8.8.8.8:53',
      '[2001:4860::8888]:443',
      'example.com/login?a=1',
      'example .com',
    ];
    for (const input of invalidInputs) {
      expect(validateTarget(input).ok, `Expected "${input}" to be rejected`).toBe(false);
    }
  });

  it('rejects localhost, local/reserved domains, and private/non-routable IPs', () => {
    const blockedTargets = [
      'localhost',
      'app.local',
      'service.internal',
      '127.0.0.1',
      '10.0.0.5',
      '172.16.5.1',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '224.0.0.1',
      '::1',
      'fe80::1',
      'fc00::1',
      'fd12:3456::1',
      '2001:db8::1',
      '::ffff:127.0.0.1',
    ];
    for (const target of blockedTargets) {
      expect(validateTarget(target).ok, `Expected "${target}" to be blocked`).toBe(false);
    }

    expect(isNonRoutableIpv4('1.1.1.1')).toBe(false);
    expect(isNonRoutableIpv6('2606:4700:4700::1111')).toBe(false);
  });
});
