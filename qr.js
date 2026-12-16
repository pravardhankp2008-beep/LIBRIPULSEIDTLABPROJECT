/**
 * LibriPulse — qr.js
 * Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, EC Level M, Versions 1-10)
 * + Code-39 SVG 1D Barcode generator.
 */
(function (global) {
  'use strict';

  // GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (function initGF() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) {
      GF_EXP[i] = GF_EXP[i - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsEncode(data, ecCount) {
    const gen = rsGeneratorPoly(ecCount);
    const res = new Uint8Array(data.length + ecCount);
    res.set(data);
    for (let i = 0; i < data.length; i++) {
      const coef = res[i];
      if (coef !== 0) {
        for (let j = 0; j < gen.length; j++) {
          res[i + j] ^= gfMul(gen[j], coef);
        }
      }
    }
    return res.slice(data.length);
  }

  // Error Correction Level M specification for Versions 1..10
  // [totalCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data]
  const VERSION_SPECS_M = {
    1:  [26,  10, 1, 16, 0, 0],
    2:  [44,  16, 1, 28, 0, 0],
    3:  [70,  26, 1, 44, 0, 0],
    4:  [100, 18, 2, 32, 0, 0],
    5:  [134, 24, 2, 43, 0, 0],
    6:  [172, 16, 4, 27, 0, 0],
    7:  [196, 18, 4, 31, 0, 0],
    8:  [242, 22, 2, 38, 2, 39],
    9:  [292, 22, 3, 36, 2, 37],
    10: [346, 26, 4, 43, 1, 44],
    11: [404, 30, 1, 50, 4, 51],
    12: [466, 22, 6, 36, 2, 37]
  };

  const ALIGNMENT_POS = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
    11: [6, 30, 54],
    12: [6, 32, 58]
  };

  function getFormatBitsM(maskPattern) {
    // EC Level M = 00 (binary) -> 5-bit data = (0 << 3) | maskPattern
    const data = (0 << 3) | maskPattern;
    let rem = data << 10;
    const gen = 0x537; // x^10 + x^8 + x^5 + x^4 + x^2 + x + 1
    for (let bit = 14; bit >= 10; bit--) {
      if ((rem >> bit) & 1) {
        rem ^= gen << (bit - 10);
      }
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function getVersionBits(version) {
    if (version < 7) return 0;
    let rem = version << 12;
    const gen = 0x1f25;
    for (let bit = 17; bit >= 12; bit--) {
      if ((rem >> bit) & 1) {
        rem ^= gen << (bit - 12);
      }
    }
    return (version << 12) | rem;
  }

  function encodeData(bytes) {
    let version = 1;
    while (version <= 12) {
      const spec = VERSION_SPECS_M[version];
      const totalDataBytes = spec[2] * spec[3] + spec[4] * spec[5];
      const charCountBits = version >= 10 ? 16 : 8;
      const neededBits = 4 + charCountBits + bytes.length * 8;
      if (neededBits <= totalDataBytes * 8) break;
      version++;
    }
    if (version > 12) {
      throw new Error('Payload too long for QR encoder (max ~287 bytes).');
    }

    const spec = VERSION_SPECS_M[version];
    const [totalCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] = spec;
    const totalDataBytes = g1Blocks * g1Data + g2Blocks * g2Data;
    const charCountBits = version >= 10 ? 16 : 8;

    const bits = [];
    function pushBits(val, len) {
      for (let i = len - 1; i >= 0; i--) {
        bits.push((val >> i) & 1);
      }
    }

    // Mode: Byte (0100)
    pushBits(0b0100, 4);
    pushBits(bytes.length, charCountBits);
    for (let i = 0; i < bytes.length; i++) {
      pushBits(bytes[i], 8);
    }

    // Terminator (up to 4 zero bits)
    const maxBits = totalDataBytes * 8;
    const termLen = Math.min(4, maxBits - bits.length);
    pushBits(0, termLen);

    // Pad to byte boundary
    while (bits.length % 8 !== 0) bits.push(0);

    // Pad bytes 0xEC, 0x11
    const padBytes = [0xec, 0x11];
    let padIdx = 0;
    while (bits.length < maxBits) {
      pushBits(padBytes[padIdx % 2], 8);
      padIdx++;
    }

    const dataBytes = new Uint8Array(totalDataBytes);
    for (let i = 0; i < totalDataBytes; i++) {
      let b = 0;
      for (let j = 0; j < 8; j++) {
        b = (b << 1) | bits[i * 8 + j];
      }
      dataBytes[i] = b;
    }

    // Split into blocks & generate ECC
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;

    for (let i = 0; i < g1Blocks; i++) {
      const slice = dataBytes.slice(offset, offset + g1Data);
      dataBlocks.push(slice);
      ecBlocks.push(rsEncode(slice, ecPerBlock));
      offset += g1Data;
    }
    for (let i = 0; i < g2Blocks; i++) {
      const slice = dataBytes.slice(offset, offset + g2Data);
      dataBlocks.push(slice);
      ecBlocks.push(rsEncode(slice, ecPerBlock));
      offset += g2Data;
    }

    // Interleave data codewords, then ECC codewords
    const finalBytes = [];
    const maxDataLen = Math.max(g1Data, g2Data);
    for (let i = 0; i < maxDataLen; i++) {
      for (let b = 0; b < dataBlocks.length; b++) {
        if (i < dataBlocks[b].length) finalBytes.push(dataBlocks[b][i]);
      }
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (let b = 0; b < ecBlocks.length; b++) {
        finalBytes.push(ecBlocks[b][i]);
      }
    }

    // Convert to bit stream + remainder bits
    const finalBits = [];
    for (let i = 0; i < finalBytes.length; i++) {
      for (let j = 7; j >= 0; j--) {
        finalBits.push((finalBytes[i] >> j) & 1);
      }
    }
    return { version, finalBits };
  }

  function buildMatrix(version, finalBits) {
    const size = version * 4 + 17;
    const modules = Array.from({ length: size }, () => new Int8Array(size)); // 0/1
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

    function setFunc(r, c, val) {
      if (r >= 0 && r < size && c >= 0 && c < size) {
        modules[r][c] = val ? 1 : 0;
        isFunc[r][c] = 1;
      }
    }

    // Finder patterns + separators
    function placeFinder(top, left) {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = top + dr;
          const c = left + dc;
          if (r < 0 || r >= size || c < 0 || c >= size) continue;
          const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
          const inCore = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
          setFunc(r, c, inOuter && (onBorder || inCore) ? 1 : 0);
        }
      }
    }

    placeFinder(0, 0);
    placeFinder(0, size - 7);
    placeFinder(size - 7, 0);

    // Alignment patterns
    const alignCoords = ALIGNMENT_POS[version] || [];
    for (let i = 0; i < alignCoords.length; i++) {
      for (let j = 0; j < alignCoords.length; j++) {
        const cr = alignCoords[i];
        const cc = alignCoords[j];
        if (isFunc[cr][cc]) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const onEdge = Math.abs(dr) === 2 || Math.abs(dc) === 2;
            const center = dr === 0 && dc === 0;
            setFunc(cr + dr, cc + dc, onEdge || center ? 1 : 0);
          }
        }
      }
    }

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      if (!isFunc[6][i]) setFunc(6, i, i % 2 === 0 ? 1 : 0);
      if (!isFunc[i][6]) setFunc(i, 6, i % 2 === 0 ? 1 : 0);
    }

    // Dark module
    setFunc(size - 8, 8, 1);

    // Reserve format info areas
    for (let i = 0; i < 9; i++) {
      if (i !== 6) {
        setFunc(8, i, 0);
        setFunc(i, 8, 0);
      }
    }
    for (let i = 0; i < 8; i++) {
      setFunc(8, size - 1 - i, 0);
      setFunc(size - 1 - i, 8, 0);
    }

    // Version info for >= 7
    if (version >= 7) {
      const vBits = getVersionBits(version);
      for (let i = 0; i < 18; i++) {
        const bit = (vBits >> i) & 1;
        const a = Math.floor(i / 3);
        const b = size - 11 + (i % 3);
        setFunc(a, b, bit);
        setFunc(b, a, bit);
      }
    }

    // Place data bits in zig-zag
    let bitIdx = 0;
    let upward = true;
    for (let col = size - 1; col >= 1; col -= 2) {
      if (col === 6) col--;
      for (let step = 0; step < size; step++) {
        const row = upward ? size - 1 - step : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = col - dx;
          if (!isFunc[row][c]) {
            modules[row][c] = bitIdx < finalBits.length ? finalBits[bitIdx++] : 0;
          }
        }
      }
      upward = !upward;
    }

    // Evaluate masks 0..7 and pick lowest penalty
    function applyMask(maskId) {
      const m = modules.map((row) => new Int8Array(row));
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
          if (isFunc[r][c]) continue;
          let invert = false;
          switch (maskId) {
            case 0: invert = (r + c) % 2 === 0; break;
            case 1: invert = r % 2 === 0; break;
            case 2: invert = c % 3 === 0; break;
            case 3: invert = (r + c) % 3 === 0; break;
            case 4: invert = (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0; break;
            case 5: invert = ((r * c) % 2) + ((r * c) % 3) === 0; break;
            case 6: invert = (((r * c) % 2) + ((r * c) % 3)) % 2 === 0; break;
            case 7: invert = (((r + c) % 2) + ((r * c) % 3)) % 2 === 0; break;
          }
          if (invert) m[r][c] ^= 1;
        }
      }
      // Write format info
      const fmt = getFormatBitsM(maskId);
      for (let i = 0; i <= 5; i++) m[8][i] = (fmt >> i) & 1;
      m[8][7] = (fmt >> 6) & 1;
      m[8][8] = (fmt >> 7) & 1;
      m[7][8] = (fmt >> 8) & 1;
      for (let i = 9; i < 15; i++) m[14 - i][8] = (fmt >> i) & 1;

      for (let i = 0; i < 8; i++) m[size - 1 - i][8] = (fmt >> i) & 1;
      for (let i = 8; i < 15; i++) m[8][size - 15 + i] = (fmt >> i) & 1;
      m[size - 8][8] = 1;
      return m;
    }

    function scoreMask(m) {
      let penalty = 0;
      // Rule 1: 5+ consecutive modules in row/col
      for (let r = 0; r < size; r++) {
        let run = 1;
        for (let c = 1; c < size; c++) {
          if (m[r][c] === m[r][c - 1]) {
            run++;
            if (run === 5) penalty += 3;
            else if (run > 5) penalty += 1;
          } else run = 1;
        }
      }
      for (let c = 0; c < size; c++) {
        let run = 1;
        for (let r = 1; r < size; r++) {
          if (m[r][c] === m[r - 1][c]) {
            run++;
            if (run === 5) penalty += 3;
            else if (run > 5) penalty += 1;
          } else run = 1;
        }
      }
      // Rule 2: 2x2 blocks
      for (let r = 0; r < size - 1; r++) {
        for (let c = 0; c < size - 1; c++) {
          const sum = m[r][c] + m[r][c + 1] + m[r + 1][c] + m[r + 1][c + 1];
          if (sum === 0 || sum === 4) penalty += 3;
        }
      }
      // Rule 3: finder-like 1:1:3:1:1 patterns
      const p1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
      const p2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
      for (let r = 0; r < size; r++) {
        for (let c = 0; c <= size - 11; c++) {
          let m1 = true, m2 = true;
          for (let k = 0; k < 11; k++) {
            if (m[r][c + k] !== p1[k]) m1 = false;
            if (m[r][c + k] !== p2[k]) m2 = false;
          }
          if (m1 || m2) penalty += 40;
        }
      }
      for (let c = 0; c < size; c++) {
        for (let r = 0; r <= size - 11; r++) {
          let m1 = true, m2 = true;
          for (let k = 0; k < 11; k++) {
            if (m[r + k][c] !== p1[k]) m1 = false;
            if (m[r + k][c] !== p2[k]) m2 = false;
          }
          if (m1 || m2) penalty += 40;
        }
      }
      // Rule 4: dark ratio
      let dark = 0;
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
          if (m[r][c]) dark++;
        }
      }
      const pct = (dark * 100) / (size * size);
      penalty += Math.floor(Math.abs(pct - 50) / 5) * 10;
      return penalty;
    }

    let bestMatrix = null;
    let bestScore = Infinity;
    for (let maskId = 0; maskId < 8; maskId++) {
      const candidate = applyMask(maskId);
      const s = scoreMask(candidate);
      if (s < bestScore) {
        bestScore = s;
        bestMatrix = candidate;
      }
    }

    return { size, matrix: bestMatrix };
  }

  function utf8Bytes(str) {
    if (typeof TextEncoder !== 'undefined') {
      return Array.from(new TextEncoder().encode(str));
    }
    const utf8 = unescape(encodeURIComponent(str));
    const arr = [];
    for (let i = 0; i < utf8.length; i++) arr.push(utf8.charCodeAt(i));
    return arr;
  }

  function encode(text) {
    const bytes = utf8Bytes(String(text));
    const { version, finalBits } = encodeData(bytes);
    const { size, matrix } = buildMatrix(version, finalBits);
    return { version, size, matrix };
  }

  function renderCanvas(canvas, text, opts = {}) {
    const pixelSize = opts.size || 220;
    const quiet = opts.quiet ?? 4;
    const fg = opts.fg || '#111a2e';
    const bg = opts.bg || '#ffffff';

    const { size, matrix } = encode(text);
    const totalModules = size + quiet * 2;
    const scale = Math.max(2, Math.floor(pixelSize / totalModules));
    const actualSize = totalModules * scale;

    canvas.width = actualSize;
    canvas.height = actualSize;
    canvas.style.width = `${pixelSize}px`;
    canvas.style.height = `${pixelSize}px`;

    const ctx = canvas.getContext('2d');
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, actualSize, actualSize);

    ctx.fillStyle = fg;
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (matrix[r][c]) {
          ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
        }
      }
    }
    return { size, actualSize };
  }

  function toDataURL(text, opts = {}) {
    if (typeof document === 'undefined') return '';
    const canvas = document.createElement('canvas');
    renderCanvas(canvas, text, opts);
    return canvas.toDataURL('image/png');
  }

  function toSVG(text, opts = {}) {
    const pixelSize = opts.size || 240;
    const quiet = opts.quiet ?? 4;
    const fg = opts.fg || '#111a2e';
    const bg = opts.bg || '#ffffff';

    const { size, matrix } = encode(text);
    const total = size + quiet * 2;
    const rects = [];
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (matrix[r][c]) {
          rects.push(`<rect x="${c + quiet}" y="${r + quiet}" width="1" height="1" fill="${fg}"/>`);
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${pixelSize}" height="${pixelSize}" shape-rendering="crispEdges">
      <rect width="${total}" height="${total}" fill="${bg}"/>
      ${rects.join('')}
    </svg>`;
  }

  function renderLabelCanvas(canvas, text, opts = {}) {
    const qrSize = opts.size || 260;
    const quiet = opts.quiet ?? 4;
    const fg = opts.fg || '#111a2e';
    const bg = opts.bg || '#ffffff';
    const caption = (opts.caption || '').trim();
    const subcaption = (opts.subcaption || '').trim();

    const { size, matrix } = encode(text);
    const totalModules = size + quiet * 2;
    const scale = Math.max(2, Math.floor(qrSize / totalModules));
    const drawQrSize = totalModules * scale;

    const padX = 24;
    const padTop = 20;
    const footerH = caption || subcaption ? (caption && subcaption ? 58 : 36) : 16;
    const width = drawQrSize + padX * 2;
    const height = padTop + drawQrSize + footerH;

    canvas.width = width;
    canvas.height = height;

    const maxDisplay = 260;
    const ratio = height / width;
    const dispW = Math.min(maxDisplay, width);
    canvas.style.width = `${dispW}px`;
    canvas.style.height = `${Math.round(dispW * ratio)}px`;

    const ctx = canvas.getContext('2d');
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, width, height);

    ctx.strokeStyle = '#dce3f0';
    ctx.lineWidth = 2;
    ctx.strokeRect(1, 1, width - 2, height - 2);

    ctx.fillStyle = fg;
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (matrix[r][c]) {
          ctx.fillRect(padX + (c + quiet) * scale, padTop + (r + quiet) * scale, scale, scale);
        }
      }
    }

    if (caption || subcaption) {
      ctx.textAlign = 'center';
      let y = padTop + drawQrSize + 18;
      if (caption) {
        ctx.fillStyle = fg;
        ctx.font = 'bold 14px monospace';
        ctx.fillText(caption.slice(0, 34), width / 2, y);
        y += 20;
      }
      if (subcaption) {
        ctx.fillStyle = '#5b6780';
        ctx.font = '600 11px monospace';
        ctx.fillText(subcaption.slice(0, 40), width / 2, y);
      }
    }
    return { width, height };
  }

  // Code-39 1D Barcode Patterns (9 elements: bar, space alternating; 'w'=wide, 'n'=narrow)
  const CODE39 = {
    '0': 'nnnwwnwnn', '1': 'wnnwnnnnw', '2': 'nnwwnnnnw', '3': 'wnwwnnnnn',
    '4': 'nnnwwnnnw', '5': 'wnnwwnnnn', '6': 'nnwwwnnnn', '7': 'nnnwnnwnw',
    '8': 'wnnwnnwnn', '9': 'nnwwnnwnn', 'A': 'wnnnnwnnw', 'B': 'nnwnnwnnw',
    'C': 'wnwnnwnnn', 'D': 'nnnnwwnnw', 'E': 'wnnnwwnnn', 'F': 'nnwnwwnnn',
    'G': 'nnnnnwwnw', 'H': 'wnnnnwwnn', 'I': 'nnwnnwwnn', 'J': 'nnnnwwwnn',
    'K': 'wnnnnnnww', 'L': 'nnwnnnnww', 'M': 'wnwnnnnwn', 'N': 'nnnnwnnww',
    'O': 'wnnnwnnwn', 'P': 'nnwnwnnwn', 'Q': 'nnnnnnwww', 'R': 'wnnnnnwwn',
    'S': 'nnwnnnwwn', 'T': 'nnnnwnwwn', 'U': 'wwnnnnnnw', 'V': 'nwwnnnnnw',
    'W': 'wwwnnnnnn', 'X': 'nwnnwnnnw', 'Y': 'wwnnwnnnn', 'Z': 'nwwnwnnnn',
    '-': 'nwnnnnwnw', '.': 'wwnnnnwnn', ' ': 'nwwnnnwnn', '$': 'nwnwnwnnn',
    '/': 'nwnwnnnwn', '+': 'nwnnnwnwn', '%': 'nnnwnwnwn', '*': 'nwnnwnwnn'
  };

  function renderBarcodeSVG(value, opts = {}) {
    const clean = String(value || 'BK001').toUpperCase().replace(/[^0-9A-Z\-. $/+%]/g, '');
    const encoded = `*${clean}*`;
    const narrow = opts.narrow || 2;
    const wide = opts.wide || 5;
    const height = opts.height || 44;
    const fg = opts.fg || '#111a2e';

    let x = 8;
    const rects = [];
    for (let i = 0; i < encoded.length; i++) {
      const pattern = CODE39[encoded[i]] || CODE39['-'];
      for (let j = 0; j < 9; j++) {
        const w = pattern[j] === 'w' ? wide : narrow;
        if (j % 2 === 0) {
          rects.push(`<rect x="${x}" y="4" width="${w}" height="${height}" fill="${fg}"/>`);
        }
        x += w;
      }
      x += narrow; // inter-character gap
    }
    const totalW = x + 8;
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${totalW} ${height + 22}" width="${totalW}" height="${height + 22}" role="img" aria-label="Barcode ${clean}">
      <rect width="${totalW}" height="${height + 22}" rx="6" fill="#ffffff"/>
      ${rects.join('')}
      <text x="${totalW / 2}" y="${height + 17}" text-anchor="middle" font-family="monospace" font-size="11" font-weight="700" fill="${fg}">${clean}</text>
    </svg>`;
  }

  global.LibriQR = {
    encode,
    renderCanvas,
    renderLabelCanvas,
    toDataURL,
    toSVG,
    renderBarcodeSVG
  };
})(typeof window !== 'undefined' ? window : globalThis);
