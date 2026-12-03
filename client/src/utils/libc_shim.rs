//! Freestanding libc shim for aws-lc's C objects.
//!
//! aws-lc's C code is compiled against WASI libc headers (zig cc maps
//! wasm32-unknown-unknown to wasm32-wasi for headers) but links into a
//! freestanding wasm32-unknown-unknown module that has no libc. This
//! module provides the exact symbol set those objects import, with the
//! exact wasm signatures observed in the disassembled objects:
//!
//! - the allocator family over the Rust global allocator (16-byte size
//!   header so realloc can recover the old layout);
//! - entropy via the getrandom crate (js feature, crypto.getRandomValues);
//! - time via js_sys::Date;
//! - compact string, sort and printf helpers in Rust;
//! - file and raw-I/O paths are structurally unreachable in a browser
//!   (there is no filesystem), so those stubs fail cleanly.
//!
//! Every C call site passes at most one integer-sized vararg to the
//! printf family (verified across all aws-lc objects), so the wasm
//! import arities are fixed and plain Rust signatures satisfy them.
//!
//! ponytail: hand-rolled libc shim; delete when aws-lc-sys grows a real
//! freestanding story.

use std::{
	alloc::{Layout, alloc, dealloc, handle_alloc_error},
	ptr,
};

const HEADER: usize = 16;
const ALIGN: usize = 16;

// ------------------------------------------------------------------
// allocator
// ------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn malloc(size: usize) -> *mut u8 {
	let total = match size.checked_add(HEADER) {
		Some(t) => t.max(HEADER + 1),
		None => return ptr::null_mut(),
	};
	let Ok(layout) = Layout::from_size_align(total, ALIGN) else {
		return ptr::null_mut();
	};
	let base = alloc(layout);
	if base.is_null() {
		handle_alloc_error(layout);
	}
	(base as *mut usize).write(size);
	base.add(HEADER)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn calloc(nmemb: usize, size: usize) -> *mut u8 {
	let Some(total) = nmemb.checked_mul(size) else {
		return ptr::null_mut();
	};
	let p = malloc(total);
	if !p.is_null() {
		ptr::write_bytes(p, 0, total);
	}
	p
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn realloc(ptr_in: *mut u8, size: usize) -> *mut u8 {
	if ptr_in.is_null() {
		return malloc(size);
	}
	let base = ptr_in.sub(HEADER);
	let old = (base as *const usize).read();
	if size <= old {
		(base as *mut usize).write(size);
		return ptr_in;
	}
	let new = malloc(size);
	if new.is_null() {
		return ptr::null_mut();
	}
	ptr::copy_nonoverlapping(ptr_in, new, old.min(size));
	free(ptr_in);
	new
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn free(ptr_in: *mut u8) {
	if ptr_in.is_null() {
		return;
	}
	let base = ptr_in.sub(HEADER);
	let old = (base as *const usize).read();
	let Ok(layout) = Layout::from_size_align(old + HEADER, ALIGN) else {
		return;
	};
	dealloc(base, layout);
}

// ------------------------------------------------------------------
// errno (referenced as an extern data symbol by err.o)
// ------------------------------------------------------------------

#[unsafe(no_mangle)]
pub static mut errno: i32 = 0;

// getentropy.o references stderr the same way (linking-section data
// relocation); its value is only ever passed to the stubbed stdio family.
#[unsafe(no_mangle)]
pub static mut stderr: usize = 0;

// ------------------------------------------------------------------
// process
// ------------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn abort() -> ! {
	std::process::abort()
}

#[unsafe(no_mangle)]
pub extern "C" fn __cxa_atexit(_dtor: usize, _obj: usize, _dso: usize) -> i32 {
	0
}

// ------------------------------------------------------------------
// entropy / time / environment
// ------------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn getentropy(buf: *mut u8, len: usize) -> i32 {
	unsafe {
		if buf.is_null() {
			return -1;
		}
		match getrandom::getrandom(std::slice::from_raw_parts_mut(buf, len)) {
			Ok(()) => 0,
			Err(_) => -1,
		}
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn time(out: *mut i64) -> i64 {
	unsafe {
		let now = (js_sys::Date::now() / 1000.0) as i64;
		if !out.is_null() {
			ptr::write_unaligned(out, now);
		}
		now
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn getenv(_name: *const u8) -> *const u8 {
	ptr::null()
}

// ------------------------------------------------------------------
// strings
// ------------------------------------------------------------------

unsafe fn cstrlen(s: *const u8) -> usize {
	let mut n = 0;
	while *s.add(n) != 0 {
		n += 1;
	}
	n
}

#[unsafe(no_mangle)]
pub extern "C" fn strlen(s: *const u8) -> usize {
	unsafe { cstrlen(s) }
}

#[unsafe(no_mangle)]
pub extern "C" fn strcmp(a: *const u8, b: *const u8) -> i32 {
	unsafe {
		let mut i = 0;
		loop {
			let (x, y) = (*a.add(i), *b.add(i));
			if x != y {
				return x as i32 - y as i32;
			}
			if x == 0 {
				return 0;
			}
			i += 1;
		}
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn strncmp(a: *const u8, b: *const u8, n: usize) -> i32 {
	unsafe {
		let (mut a, mut b) = (a, b);
		for _ in 0..n {
			let (x, y) = (*a, *b);
			if x != y {
				return x as i32 - y as i32;
			}
			if x == 0 {
				return 0;
			}
			a = a.add(1);
			b = b.add(1);
		}
		0
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn strchr(s: *const u8, c: i32) -> *const u8 {
	unsafe {
		let b = c as u8;
		let mut p = s;
		loop {
			if *p == b {
				return p;
			}
			if *p == 0 {
				return ptr::null();
			}
			p = p.add(1);
		}
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn strpbrk(s: *const u8, accept: *const u8) -> *const u8 {
	unsafe {
		let mut p = s;
		while *p != 0 {
			let mut a = accept;
			while *a != 0 {
				if *a == *p {
					return p;
				}
				a = a.add(1);
			}
			p = p.add(1);
		}
		ptr::null()
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn memchr(s: *const u8, c: i32, n: usize) -> *const u8 {
	unsafe {
		let b = c as u8;
		match std::slice::from_raw_parts(s, n)
			.iter()
			.position(|&x| x == b)
		{
			Some(i) => s.add(i),
			None => ptr::null(),
		}
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
	unsafe {
		for i in 0..n {
			let (x, y) = (*a.add(i), *b.add(i));
			if x != y {
				return x as i32 - y as i32;
			}
		}
		0
	}
}

static ERRSTR: &[u8] = b"unknown error\0";

#[unsafe(no_mangle)]
pub extern "C" fn strerror(_err: i32) -> *const u8 {
	ERRSTR.as_ptr()
}

// ------------------------------------------------------------------
// strtol / strtoul (long is 32-bit on wasm32)
// ------------------------------------------------------------------

unsafe fn strtox(s: *const u8, endptr: *mut *const u8, base: i32, signed: bool) -> i64 {
	let start = s;
	let mut p = s;
	while matches!(*p, 0x20 | 0x09 | 0x0a | 0x0d | 0x0b | 0x0c) {
		p = p.add(1);
	}
	let mut neg = false;
	if *p == b'+' {
		p = p.add(1);
	} else if *p == b'-' {
		neg = true;
		p = p.add(1);
	}
	let mut b = base as u32;
	if b == 16 || b == 0 {
		if *p == b'0' && (*p.add(1) | 0x20) == b'x' && (*p.add(2)).is_ascii_hexdigit() {
			p = p.add(2);
			b = 16;
		} else if b == 0 {
			b = if *p == b'0' { 8 } else { 10 };
		}
	}
	let mut acc: u64 = 0;
	let mut any = false;
	let mut over = false;
	loop {
		let c = *p;
		let d = match c {
			b'0'..=b'9' => (c - b'0') as u32,
			b'a'..=b'f' => (c - b'a') as u32 + 10,
			b'A'..=b'F' => (c - b'A') as u32 + 10,
			_ => break,
		};
		if d >= b {
			break;
		}
		any = true;
		let (a2, o1) = acc.overflowing_mul(b as u64);
		let (a3, o2) = a2.overflowing_add(d as u64);
		if o1 || o2 {
			over = true;
		} else {
			acc = a3;
		}
		p = p.add(1);
	}
	if !endptr.is_null() {
		ptr::write_unaligned(endptr, if any { p } else { start });
	}
	if signed {
		if over {
			return if neg { i64::MIN } else { i64::MAX };
		}
		let v = acc as i64;
		if neg { v.wrapping_neg() } else { v }
	} else if over {
		-1
	} else if neg {
		(acc as i64).wrapping_neg()
	} else {
		acc as i64
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn strtol(s: *const u8, endptr: *mut *const u8, base: i32) -> i32 {
	unsafe { strtox(s, endptr, base, true).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32 }
}

#[unsafe(no_mangle)]
pub extern "C" fn strtoul(s: *const u8, endptr: *mut *const u8, base: i32) -> u32 {
	unsafe { strtox(s, endptr, base, false) as u32 }
}

// ------------------------------------------------------------------
// qsort / bsearch (function pointers are i32 table indices on wasm32)
// ------------------------------------------------------------------

unsafe fn sift_down(
	base: *mut u8,
	root0: usize,
	end: usize,
	size: usize,
	cmp: unsafe extern "C" fn(*const u8, *const u8) -> i32,
	tmp: *mut u8,
) {
	let mut root = root0;
	loop {
		let mut child = 2 * root + 1;
		if child >= end {
			return;
		}
		if child + 1 < end && cmp(base.add(child * size), base.add((child + 1) * size)) < 0 {
			child += 1;
		}
		if cmp(base.add(root * size), base.add(child * size)) >= 0 {
			return;
		}
		ptr::copy_nonoverlapping(base.add(root * size), tmp, size);
		ptr::copy_nonoverlapping(base.add(child * size), base.add(root * size), size);
		ptr::copy_nonoverlapping(tmp, base.add(child * size), size);
		root = child;
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn qsort(
	base: *mut u8,
	nmemb: usize,
	size: usize,
	cmp: unsafe extern "C" fn(*const u8, *const u8) -> i32,
) {
	unsafe {
		if nmemb < 2 || size == 0 {
			return;
		}
		let tmp = malloc(size);
		if tmp.is_null() {
			return;
		}
		let mut i = nmemb / 2;
		while i > 0 {
			i -= 1;
			sift_down(base, i, nmemb, size, cmp, tmp);
		}
		let mut n = nmemb;
		while n > 1 {
			n -= 1;
			ptr::copy_nonoverlapping(base, tmp, size);
			ptr::copy_nonoverlapping(base.add(n * size), base, size);
			ptr::copy_nonoverlapping(tmp, base.add(n * size), size);
			sift_down(base, 0, n, size, cmp, tmp);
		}
		free(tmp);
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn bsearch(
	key: *const u8,
	base: *const u8,
	nmemb: usize,
	size: usize,
	cmp: unsafe extern "C" fn(*const u8, *const u8) -> i32,
) -> *const u8 {
	unsafe {
		let (mut lo, mut hi) = (0, nmemb);
		while lo < hi {
			let mid = lo + (hi - lo) / 2;
			let c = cmp(key, base.add(mid * size));
			if c == 0 {
				return base.add(mid * size);
			}
			if c < 0 {
				hi = mid;
			} else {
				lo = mid + 1;
			}
		}
		ptr::null()
	}
}

// ------------------------------------------------------------------
// printf family (compact formatter; diagnostics paths only)
// ------------------------------------------------------------------

struct Out<'a> {
	buf: &'a mut [u8],
	pos: usize,
	total: usize,
}

impl Out<'_> {
	fn byte(&mut self, b: u8) {
		if self.pos < self.buf.len() {
			self.buf[self.pos] = b;
			self.pos += 1;
		}
		self.total += 1;
	}

	fn bytes(&mut self, s: &[u8]) {
		for &b in s {
			self.byte(b);
		}
	}
}

struct Va {
	p: *const u8,
	off: usize,
}

impl Va {
	unsafe fn align(&mut self, a: usize) {
		self.off = (self.off + a - 1) & !(a - 1);
	}

	unsafe fn next_i32(&mut self) -> i32 {
		self.align(4);
		let v = ptr::read_unaligned(self.p.add(self.off).cast::<i32>());
		self.off += 4;
		v
	}

	unsafe fn next_i64(&mut self) -> i64 {
		self.align(8);
		let v = ptr::read_unaligned(self.p.add(self.off).cast::<i64>());
		self.off += 8;
		v
	}

	unsafe fn next_f64(&mut self) -> f64 {
		self.align(8);
		let v = ptr::read_unaligned(self.p.add(self.off).cast::<f64>());
		self.off += 8;
		v
	}

	unsafe fn next_ptr(&mut self) -> *const u8 {
		self.next_i32() as *const u8
	}
}

fn to_digits(mut v: u64, base: u32, upper: bool) -> ([u8; 32], usize) {
	let mut buf = [0u8; 32];
	let mut i = buf.len();
	if v == 0 {
		i -= 1;
		buf[i] = b'0';
	}
	while v > 0 {
		i -= 1;
		let d = (v % base as u64) as u8;
		buf[i] = if d < 10 {
			b'0' + d
		} else if upper {
			b'A' + d - 10
		} else {
			b'a' + d - 10
		};
		v /= base as u64;
	}
	(buf, i)
}

fn emit_sign(out: &mut Out, sign: u8) {
	if sign != 0 {
		out.byte(sign);
	}
}

fn emit_num(
	out: &mut Out,
	neg: bool,
	digits: &[u8],
	width: usize,
	prec: Option<usize>,
	left: bool,
	zero: bool,
	plus: bool,
	space: bool,
) {
	let zeros = prec.map_or(0, |p| p.saturating_sub(digits.len()));
	let sign = if neg {
		b'-'
	} else if plus {
		b'+'
	} else if space {
		b' '
	} else {
		0
	};
	let body = (sign != 0) as usize + zeros + digits.len();
	let pad = width.saturating_sub(body);
	if left {
		emit_sign(out, sign);
		for _ in 0..zeros {
			out.byte(b'0');
		}
		out.bytes(digits);
		for _ in 0..pad {
			out.byte(b' ');
		}
	} else if zero && prec.is_none() {
		emit_sign(out, sign);
		for _ in 0..pad + zeros {
			out.byte(b'0');
		}
		out.bytes(digits);
	} else {
		for _ in 0..pad {
			out.byte(b' ');
		}
		emit_sign(out, sign);
		for _ in 0..zeros {
			out.byte(b'0');
		}
		out.bytes(digits);
	}
}

fn pad_str(out: &mut Out, s: &[u8], width: usize, left: bool, zero: bool) {
	let pad = width.saturating_sub(s.len());
	if left {
		out.bytes(s);
		for _ in 0..pad {
			out.byte(b' ');
		}
	} else {
		for _ in 0..pad {
			out.byte(if zero { b'0' } else { b' ' });
		}
		out.bytes(s);
	}
}

unsafe fn vformat(out: &mut Out, fmt: *const u8, va: &mut Va) {
	let mut i = 0;
	loop {
		let c = *fmt.add(i);
		if c == 0 {
			return;
		}
		i += 1;
		if c != b'%' {
			out.byte(c);
			continue;
		}
		let (mut left, mut zero, mut plus, mut space, mut alt) =
			(false, false, false, false, false);
		loop {
			match *fmt.add(i) {
				b'-' => left = true,
				b'0' => zero = true,
				b'+' => plus = true,
				b' ' => space = true,
				b'#' => alt = true,
				_ => break,
			}
			i += 1;
		}
		let mut width = 0;
		if *fmt.add(i) == b'*' {
			width = va.next_i32().max(0) as usize;
			i += 1;
		} else {
			while (*fmt.add(i)).is_ascii_digit() {
				width = width * 10 + (*fmt.add(i) - b'0') as usize;
				i += 1;
			}
		}
		let mut prec: Option<usize> = None;
		if *fmt.add(i) == b'.' {
			i += 1;
			if *fmt.add(i) == b'*' {
				prec = Some(va.next_i32().max(0) as usize);
				i += 1;
			} else {
				let mut p = 0;
				while (*fmt.add(i)).is_ascii_digit() {
					p = p * 10 + (*fmt.add(i) - b'0') as usize;
					i += 1;
				}
				prec = Some(p);
			}
		}
		// length modifiers: on wasm32 only %ll and %j are 64-bit
		// (long, size_t and ptrdiff_t are all 32-bit)
		let (mut longs, mut intmax) = (0, false);
		loop {
			match *fmt.add(i) {
				b'l' => longs += 1,
				b'j' => intmax = true,
				b'z' | b't' | b'h' => {}
				_ => break,
			}
			i += 1;
		}
		let conv = *fmt.add(i);
		if conv == 0 {
			return;
		}
		i += 1;
		let wide = longs >= 2 || intmax;
		match conv {
			b'%' => out.byte(b'%'),
			b'c' => {
				let ch = [va.next_i32() as u8];
				pad_str(out, &ch, width, left, false);
			}
			b's' => {
				let p = va.next_ptr();
				let s: &[u8] = if p.is_null() {
					b"(null)"
				} else {
					std::slice::from_raw_parts(p, cstrlen(p))
				};
				let s = prec.map_or(s, |pr| &s[..pr.min(s.len())]);
				pad_str(out, s, width, left, false);
			}
			b'd' | b'i' => {
				let v = if wide {
					va.next_i64()
				} else {
					va.next_i32() as i64
				};
				let (neg, mag) = if v < 0 {
					(true, v.unsigned_abs())
				} else {
					(false, v as u64)
				};
				let (buf, st) = to_digits(mag, 10, false);
				emit_num(out, neg, &buf[st..], width, prec, left, zero, plus, space);
			}
			b'u' => {
				let v = if wide {
					va.next_i64() as u64
				} else {
					va.next_i32() as u32 as u64
				};
				let (buf, st) = to_digits(v, 10, false);
				emit_num(out, false, &buf[st..], width, prec, left, zero, plus, space);
			}
			b'x' | b'X' => {
				let v = if wide {
					va.next_i64() as u64
				} else {
					va.next_i32() as u32 as u64
				};
				if alt && v != 0 {
					out.bytes(if conv == b'X' { b"0X" } else { b"0x" });
				}
				let (buf, st) = to_digits(v, 16, conv == b'X');
				emit_num(out, false, &buf[st..], width, prec, left, zero, plus, space);
			}
			b'p' => {
				let v = va.next_i32() as u32 as u64;
				out.bytes(b"0x");
				let (buf, st) = to_digits(v, 16, false);
				emit_num(
					out,
					false,
					&buf[st..],
					width.saturating_sub(2),
					prec,
					left,
					zero,
					plus,
					space,
				);
			}
			b'f' => {
				let v = va.next_f64();
				let s = format!("{:.*}", prec.unwrap_or(6), v).into_bytes();
				pad_str(out, &s, width, left, zero);
			}
			b'e' | b'g' => {
				let v = va.next_f64();
				let s = format!("{:e}", v).into_bytes();
				pad_str(out, &s, width, left, zero);
			}
			_ => {}
		}
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn vsnprintf(s: *mut u8, n: usize, fmt: *const u8, ap: *const u8) -> i32 {
	unsafe {
		let cap = if s.is_null() { 0 } else { n.saturating_sub(1) };
		let mut out = Out {
			buf: if cap == 0 {
				&mut []
			} else {
				std::slice::from_raw_parts_mut(s, cap)
			},
			pos: 0,
			total: 0,
		};
		let mut va = Va { p: ap, off: 0 };
		vformat(&mut out, fmt, &mut va);
		if !s.is_null() && n > 0 {
			*s.add(out.pos.min(n - 1)) = 0;
		}
		out.total as i32
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn snprintf(s: *mut u8, n: usize, fmt: *const u8, a0: i32) -> i32 {
	let ap: *const i32 = &a0;
	unsafe { vsnprintf(s, n, fmt, ap.cast::<u8>()) }
}

#[unsafe(no_mangle)]
pub extern "C" fn fprintf(_f: *mut u8, _fmt: *const u8, _a0: i32) -> i32 {
	-1
}

// ------------------------------------------------------------------
// file and raw-I/O stubs: unreachable in a browser, fail cleanly
// ------------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn fopen(_path: *const u8, _mode: *const u8) -> *mut u8 {
	ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "C" fn fclose(_f: *mut u8) -> i32 {
	-1
}

#[unsafe(no_mangle)]
pub extern "C" fn fread(_dst: *mut u8, _size: usize, _nmemb: usize, _f: *mut u8) -> usize {
	0
}

#[unsafe(no_mangle)]
pub extern "C" fn fwrite(_src: *const u8, _size: usize, _nmemb: usize, _f: *mut u8) -> usize {
	0
}

#[unsafe(no_mangle)]
pub extern "C" fn fgets(dst: *mut u8, _n: i32, _f: *mut u8) -> *mut u8 {
	dst
}

#[unsafe(no_mangle)]
pub extern "C" fn fseek(_f: *mut u8, _off: i32, _whence: i32) -> i32 {
	-1
}

#[unsafe(no_mangle)]
pub extern "C" fn ftell(_f: *mut u8) -> i32 {
	-1
}

#[unsafe(no_mangle)]
pub extern "C" fn feof(_f: *mut u8) -> i32 {
	1
}

#[unsafe(no_mangle)]
pub extern "C" fn ferror(_f: *mut u8) -> i32 {
	1
}

#[unsafe(no_mangle)]
pub extern "C" fn fflush(_f: *mut u8) -> i32 {
	-1
}

#[unsafe(no_mangle)]
pub extern "C" fn fputs(_s: *const u8, _f: *mut u8) -> i32 {
	0
}

#[unsafe(no_mangle)]
pub extern "C" fn read(_fd: i32, _buf: *mut u8, _n: usize) -> isize {
	-1
}

#[unsafe(no_mangle)]
pub extern "C" fn write(_fd: i32, _buf: *const u8, _n: usize) -> isize {
	-1
}

#[unsafe(no_mangle)]
pub extern "C" fn close(_fd: i32) -> i32 {
	-1
}

#[unsafe(no_mangle)]
pub extern "C" fn lseek(_fd: i32, _off: i64, _whence: i32) -> i64 {
	-1
}

#[unsafe(no_mangle)]
pub extern "C" fn __wasilibc_tell(_fd: i32) -> i64 {
	-1
}
