#!/usr/bin/env node
// Neutralize the ctor chain that rustc synthesizes for wasm32-unknown-unknown
// when the link defines __cxa_atexit (aws-lc's C++ glue registers lazy static
// destructors through it). rustc then registers .Lregister_call_dtors as a
// constructor and wraps every export in a .command_export stub that calls
// __wasm_call_ctors first. wasm-bindgen's descriptor interpreter cannot
// execute those stubs, so the artifact build dies at the wasm-bindgen step.
//
// The dtor machinery is inert for a browser page anyway (destructors never
// need to run), so rewrite __wasm_call_ctors' single call to nops, in place,
// byte-for-byte. No section sizes change, nothing else moves.
//
// usage: node tools/patch-wasm-ctors.mjs <file.wasm> [--inspect]

import { readFileSync, writeFileSync } from 'node:fs';

const file = process.argv[2];
if (!file) {
  console.error('usage: node patch-wasm-ctors.mjs <file.wasm> [--inspect]');
  process.exit(2);
}
const inspect = process.argv.includes('--inspect');
const buf = readFileSync(file);

function leb(off) {
  let result = 0, shift = 0, b;
  do {
    b = buf[off++];
    result += (b & 0x7f) * 2 ** shift;
    shift += 7;
  } while (b & 0x80);
  return [result, off];
}
function readName(off) {
  const [len, o] = leb(off);
  return [buf.subarray(o, o + len).toString('utf8'), o + len];
}

if (buf.subarray(0, 4).toString('hex') !== '0061736d') {
  throw new Error('not a wasm module');
}

let importFuncs = 0;
let codeOff = -1;
let codeCount = 0;
let nameSubOff = -1;
let off = 8;
while (off < buf.length) {
  const id = buf[off++];
  const [size, o] = leb(off);
  const end = o + size;
  if (id === 2) {
    let p = o;
    const [cnt] = leb(p);
    p = leb(p)[1];
    for (let i = 0; i < cnt; i++) {
      p = readName(p)[1];
      p = readName(p)[1];
      const kind = buf[p++];
      if (kind === 0x00) {
        importFuncs++;
        p = leb(p)[1];
      } else if (kind === 0x01) {
        p++;
        const flags = buf[p++];
        if (flags & 1) p = leb(p)[1];
        p = leb(p)[1];
      } else if (kind === 0x02) {
        const flags = buf[p++];
        if (flags & 1) p = leb(p)[1];
        p = leb(p)[1];
      } else if (kind === 0x03) {
        p += 2;
      } else if (kind === 0x04) {
        p++;
        p = leb(p)[1];
      } else {
        throw new Error('bad import kind ' + kind);
      }
    }
  } else if (id === 10) {
    codeOff = o;
    [codeCount] = leb(o);
  } else if (id === 0) {
    const [nm, p] = readName(o);
    if (nm === 'name' && nameSubOff < 0) nameSubOff = p;
  }
  off = end;
}

let ctorIdx = -1;
if (nameSubOff >= 0) {
  let p = nameSubOff;
  while (p < buf.length) {
    const sub = buf[p++];
    const [sz, q] = leb(p);
    if (sub === 1) {
      let r = q;
      const [cnt] = leb(r);
      r = leb(r)[1];
      for (let i = 0; i < cnt; i++) {
        const [idx, r2] = leb(r);
        const [nm, r3] = readName(r2);
        if (nm === '__wasm_call_ctors') ctorIdx = idx;
        r = r3;
      }
      break;
    }
    p = q + sz;
  }
}
if (ctorIdx < 0) {
  console.log('no __wasm_call_ctors in module; nothing to do');
  process.exit(0);
}
const codeIdx = ctorIdx - importFuncs;
if (codeIdx < 0 || codeIdx >= codeCount) {
  throw new Error('bad code index ' + codeIdx);
}

let p = codeOff;
p = leb(p)[1]; // function body count
for (let i = 0; i < codeIdx; i++) {
  const [sz, q] = leb(p);
  p = q + sz;
}
const [bodySize, bodyOff] = leb(p);
const bodyEnd = bodyOff + bodySize;
const [localGroups, l0] = leb(bodyOff);
if (localGroups !== 0) throw new Error('unexpected locals in __wasm_call_ctors');
	if (buf[l0] === 0x01) {
		// nop where the call opcode was: this module was already patched
		console.log('already patched; nothing to do');
		process.exit(0);
	}
if (buf[l0] !== 0x10) {
  throw new Error(
    'expected call opcode in __wasm_call_ctors, got 0x' + buf[l0].toString(16)
  );
}
let q = l0 + 1;
let b;
do {
  b = buf[q++];
} while (b & 0x80);
const callEnd = q;
if (buf[callEnd] !== 0x0b) {
  throw new Error('expected end opcode after call');
}
if (callEnd + 1 !== bodyEnd) {
  throw new Error('unexpected trailing bytes in __wasm_call_ctors');
}

const bodyHex = buf.subarray(bodyOff, bodyEnd).toString('hex');
console.log(
  '__wasm_call_ctors func[' + ctorIdx + '] body ' + bodySize + 'B: ' + bodyHex
);
if (inspect) process.exit(0);
for (let i = l0; i < callEnd; i++) buf[i] = 0x01; // nop
writeFileSync(file, buf);
console.log('patched: call -> nops (' + (callEnd - l0) + ' bytes)');

