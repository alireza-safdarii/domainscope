import type { DnsRecordEntry } from '@/types/intelligence';

export const DNS_TYPE_NAME_TO_CODE = new Map<string, number>([
  ['A', 1],
  ['NS', 2],
  ['CNAME', 5],
  ['SOA', 6],
  ['PTR', 12],
  ['MX', 15],
  ['TXT', 16],
  ['AAAA', 28],
  ['DS', 43],
  ['RRSIG', 46],
  ['DNSKEY', 48],
  ['TLSA', 52],
  ['CAA', 257],
]);

export const DNS_TYPE_CODE_TO_NAME = new Map<number, string>(
  Array.from(DNS_TYPE_NAME_TO_CODE.entries()).map(([name, code]) => [code, name]),
);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

/**
 * Encodes an RFC 1035 / RFC 8484 DNS wire query packet as unpadded base64url.
 */
export function encodeDnsQueryBase64Url(qname: string, typeName: string): string {
  const qtype = DNS_TYPE_NAME_TO_CODE.get(typeName.toUpperCase()) ?? 1;
  const cleanName = qname.trim().replace(/\.+$/, '');
  const labels = cleanName ? cleanName.split('.').filter(Boolean) : [];

  const encodedLabels: Uint8Array[] = [];
  let qnameByteLength = 1; // terminating 0x00 root label
  for (const label of labels) {
    const raw = textEncoder.encode(label);
    if (raw.length > 63) {
      throw new Error(`DNS label exceeds 63 bytes: ${label}`);
    }
    encodedLabels.push(raw);
    qnameByteLength += 1 + raw.length;
  }

  const packet = new Uint8Array(12 + qnameByteLength + 4);
  const view = new DataView(packet.buffer);

  // Header: ID = 0 (recommended for RFC 8484 HTTP cacheability), RD = 1, QDCOUNT = 1
  view.setUint16(0, 0);
  view.setUint16(2, 0x0100);
  view.setUint16(4, 1);
  view.setUint16(6, 0);
  view.setUint16(8, 0);
  view.setUint16(10, 0);

  let offset = 12;
  for (const raw of encodedLabels) {
    packet[offset] = raw.length;
    offset += 1;
    packet.set(raw, offset);
    offset += raw.length;
  }
  packet[offset] = 0;
  offset += 1;

  view.setUint16(offset, qtype);
  view.setUint16(offset + 2, 1); // IN class

  return toBase64Url(packet);
}

function readDnsName(
  packet: Uint8Array,
  startOffset: number,
  depth = 0,
): { name: string; nextOffset: number } {
  if (depth > 16 || startOffset >= packet.length) {
    throw new Error('Malformed DNS name compression pointer.');
  }

  const labels: string[] = [];
  let offset = startOffset;
  let nextOffset = startOffset;

  while (offset < packet.length) {
    const len = packet[offset] ?? 0;
    if (len === 0) {
      nextOffset = offset + 1;
      break;
    }

    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= packet.length) {
        throw new Error('Truncated DNS compression pointer.');
      }
      const pointer = ((len & 0x3f) << 8) | (packet[offset + 1] ?? 0);
      nextOffset = offset + 2;
      const target = readDnsName(packet, pointer, depth + 1);
      if (target.name) {
        labels.push(target.name);
      }
      break;
    }

    const labelEnd = offset + 1 + len;
    if (labelEnd > packet.length) {
      throw new Error('Truncated DNS label.');
    }
    labels.push(textDecoder.decode(packet.subarray(offset + 1, labelEnd)));
    offset = labelEnd;
    nextOffset = offset;
  }

  return {
    name: labels.join('.'),
    nextOffset,
  };
}

function decodeRdata(
  packet: Uint8Array,
  rdataOffset: number,
  rdlength: number,
  rrType: number,
): string {
  const end = rdataOffset + rdlength;
  if (end > packet.length) {
    throw new Error('Truncated DNS RDATA.');
  }
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);

  switch (rrType) {
    case 1: // A
      if (rdlength === 4) {
        return `${packet[rdataOffset]}.${packet[rdataOffset + 1]}.${packet[rdataOffset + 2]}.${packet[rdataOffset + 3]}`;
      }
      break;
    case 28: // AAAA
      if (rdlength === 16) {
        const groups: string[] = [];
        for (let i = 0; i < 16; i += 2) {
          groups.push(view.getUint16(rdataOffset + i).toString(16));
        }
        return groups.join(':');
      }
      break;
    case 2: // NS
    case 5: // CNAME
    case 12: // PTR
      return readDnsName(packet, rdataOffset).name;
    case 15: {
      // MX
      if (rdlength >= 3) {
        const preference = view.getUint16(rdataOffset);
        const exchange = readDnsName(packet, rdataOffset + 2).name;
        return `${preference} ${exchange}`;
      }
      break;
    }
    case 16: {
      // TXT
      let pos = rdataOffset;
      const chunks: string[] = [];
      while (pos < end) {
        const chunkLen = packet[pos] ?? 0;
        pos += 1;
        const sliceEnd = Math.min(pos + chunkLen, end);
        chunks.push(textDecoder.decode(packet.subarray(pos, sliceEnd)));
        pos = sliceEnd;
      }
      return chunks.join('');
    }
    case 6: {
      // SOA
      const mnameRes = readDnsName(packet, rdataOffset);
      const rnameRes = readDnsName(packet, mnameRes.nextOffset);
      if (rnameRes.nextOffset + 20 <= end) {
        const serial = view.getUint32(rnameRes.nextOffset);
        const refresh = view.getUint32(rnameRes.nextOffset + 4);
        const retry = view.getUint32(rnameRes.nextOffset + 8);
        const expire = view.getUint32(rnameRes.nextOffset + 12);
        const minimum = view.getUint32(rnameRes.nextOffset + 16);
        return `${mnameRes.name} ${rnameRes.name} ${serial} ${refresh} ${retry} ${expire} ${minimum}`;
      }
      break;
    }
    case 257: {
      // CAA
      if (rdlength >= 2) {
        const flags = packet[rdataOffset] ?? 0;
        const tagLen = packet[rdataOffset + 1] ?? 0;
        const tagStart = rdataOffset + 2;
        const tagEnd = Math.min(tagStart + tagLen, end);
        const tag = textDecoder.decode(packet.subarray(tagStart, tagEnd));
        const val = textDecoder.decode(packet.subarray(tagEnd, end));
        return `${flags} ${tag} "${val}"`;
      }
      break;
    }
    case 43: {
      // DS
      if (rdlength >= 4) {
        const keyTag = view.getUint16(rdataOffset);
        const algorithm = packet[rdataOffset + 2] ?? 0;
        const digestType = packet[rdataOffset + 3] ?? 0;
        const digest = bytesToHex(packet.subarray(rdataOffset + 4, end));
        return `${keyTag} ${algorithm} ${digestType} ${digest}`;
      }
      break;
    }
    case 48: {
      // DNSKEY
      if (rdlength >= 4) {
        const flags = view.getUint16(rdataOffset);
        const protocol = packet[rdataOffset + 2] ?? 0;
        const algorithm = packet[rdataOffset + 3] ?? 0;
        const pubKey = bytesToBase64(packet.subarray(rdataOffset + 4, end));
        return `${flags} ${protocol} ${algorithm} ${pubKey}`;
      }
      break;
    }
    default:
      break;
  }

  return bytesToHex(packet.subarray(rdataOffset, end));
}

export interface DecodedWireDnsResponse {
  status: number;
  adFlag: boolean;
  entries: DnsRecordEntry[];
}

/**
 * Decodes an RFC 1035 / RFC 8484 binary DNS response packet into structured entries.
 */
export function decodeDnsWireResponse(
  buffer: ArrayBuffer,
  resolverName: string,
): DecodedWireDnsResponse {
  const packet = new Uint8Array(buffer);
  if (packet.length < 12) {
    throw new Error('DNS wire response shorter than 12-byte header.');
  }

  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const flags = view.getUint16(2);
  const status = flags & 0x0f;
  const adFlag = Boolean(flags & 0x0020);
  const qdcount = view.getUint16(4);
  const ancount = view.getUint16(6);

  let offset = 12;
  for (let i = 0; i < qdcount; i += 1) {
    const q = readDnsName(packet, offset);
    offset = q.nextOffset + 4;
  }

  const entries: DnsRecordEntry[] = [];
  for (let i = 0; i < ancount; i += 1) {
    if (offset >= packet.length) break;
    const nameRes = readDnsName(packet, offset);
    offset = nameRes.nextOffset;
    if (offset + 10 > packet.length) break;

    const rrType = view.getUint16(offset);
    // skip class (2 bytes)
    const ttl = view.getUint32(offset + 4);
    const rdlength = view.getUint16(offset + 8);
    const rdataOffset = offset + 10;
    offset = rdataOffset + rdlength;

    const typeName = DNS_TYPE_CODE_TO_NAME.get(rrType) ?? `TYPE${rrType}`;
    const data = decodeRdata(packet, rdataOffset, rdlength, rrType);
    entries.push({
      name: nameRes.name,
      type: rrType,
      typeName,
      ttl,
      data,
      resolver: resolverName,
      adFlag,
    });
  }

  return { status, adFlag, entries };
}
