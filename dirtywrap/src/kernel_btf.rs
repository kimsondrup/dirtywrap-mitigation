// SPDX-License-Identifier: MIT
//! Byte offsets of kernel struct members, read from the kernel's BTF
//! (/sys/kernel/btf/vmlinux, format: https://docs.kernel.org/bpf/btf.html),
//! for the eBPF program to read kernel structs on any kernel version.

use anyhow::{Context, Result, bail};

const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_TYPE_TAG: u32 = 18;

pub struct KernelBtf {
    data: Vec<u8>,
    strings: usize,
    /// Where each type's record starts; type IDs count from 1.
    types: Vec<usize>,
}

fn u32_at(data: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?))
}

impl KernelBtf {
    pub fn from_sys_fs() -> Result<Self> {
        let path = "/sys/kernel/btf/vmlinux";
        Self::parse(std::fs::read(path).with_context(|| format!("reading {path}"))?)
    }

    pub fn parse(data: Vec<u8>) -> Result<Self> {
        if data.get(0..2) != Some(&[0x9f, 0xeb]) {
            bail!("not little-endian BTF");
        }
        let field = |pos| u32_at(&data, pos).map(|v| v as usize).context("truncated BTF header");
        let (header, type_off, type_len, str_off) = (field(4)?, field(8)?, field(12)?, field(16)?);
        let (mut pos, end) = (header + type_off, header + type_off + type_len);
        let mut types = vec![0];
        while pos < end {
            let info = u32_at(&data, pos + 4).context("truncated BTF type")?;
            let vlen = (info & 0xffff) as usize;
            let extra = match (info >> 24) & 0x1f {
                1 | 14 | 17 => 4,              // int, var, decl tag
                3 => 12,                       // array
                4 | 5 | 15 | 19 => 12 * vlen,  // struct, union, datasec, enum64
                6 | 13 => 8 * vlen,            // enum, function prototype
                2 | 7..=12 | 16 | 18 => 0,     // pointer, forward, typedef, qualifiers, function, float, type tag
                kind => bail!("unknown BTF kind {kind}"),
            };
            types.push(pos);
            pos += 12 + extra;
        }
        Ok(Self { strings: header + str_off, data, types })
    }

    fn u32(&self, pos: usize) -> u32 {
        u32_at(&self.data, pos).unwrap_or(0)
    }

    fn name(&self, offset: u32) -> &[u8] {
        let rest = self.data.get(self.strings + offset as usize..).unwrap_or_default();
        &rest[..rest.iter().position(|&b| b == 0).unwrap_or(rest.len())]
    }

    fn kind(&self, id: u32) -> u32 {
        self.types.get(id as usize).map_or(0, |&pos| (self.u32(pos + 4) >> 24) & 0x1f)
    }

    /// Skips typedefs and qualifiers such as const.
    fn resolve(&self, mut id: u32) -> u32 {
        for _ in 0..32 {
            match self.kind(id) {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => {
                    id = self.u32(self.types[id as usize] + 8)
                }
                _ => break,
            }
        }
        id
    }

    /// The byte offset of `member` in `struct strukt`, also inside anonymous
    /// struct and union members.
    pub fn offset(&self, strukt: &str, member: &str) -> Result<u64> {
        let id = (1..self.types.len() as u32)
            .find(|&id| {
                let pos = self.types[id as usize];
                self.kind(id) == KIND_STRUCT
                    && self.u32(pos + 4) & 0xffff > 0
                    && self.name(self.u32(pos)) == strukt.as_bytes()
            })
            .with_context(|| format!("struct {strukt} is not in the kernel's BTF"))?;
        let bits = self
            .member_bits(id, member)
            .with_context(|| format!("{strukt}.{member} is not in the kernel's BTF"))?;
        if bits % 8 != 0 {
            bail!("{strukt}.{member} is a bit field");
        }
        Ok(bits / 8)
    }

    fn member_bits(&self, id: u32, member: &str) -> Option<u64> {
        let pos = *self.types.get(id as usize)?;
        let info = self.u32(pos + 4);
        let bit_fields = info >> 31 == 1;
        for i in 0..(info & 0xffff) as usize {
            let at = pos + 12 + 12 * i;
            let (name, ty, raw) = (self.u32(at), self.u32(at + 4), self.u32(at + 8));
            let bits = u64::from(if bit_fields { raw & 0xff_ffff } else { raw });
            if name == 0 {
                let inner = self.resolve(ty);
                if matches!(self.kind(inner), KIND_STRUCT | KIND_UNION)
                    && let Some(offset) = self.member_bits(inner, member)
                {
                    return Some(bits + offset);
                }
            } else if self.name(name) == member.as_bytes() {
                return Some(bits);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// struct task { int pad; union { long x; struct cred *cred; }; } with an
    /// int, a pointer and a typedef'd anonymous union.
    fn sample() -> Vec<u8> {
        let strings = b"\0int\0task\0pad\0x\0cred\0u_t\0";
        let name = |s: &str| {
            let needle = [s.as_bytes(), b"\0"].concat();
            strings.windows(needle.len()).position(|w| w == needle.as_slice()).unwrap() as u32
        };
        let mut types: Vec<u32> = Vec::new();
        // 1: int (4 bytes)
        types.extend([name("int"), 1 << 24, 4, 32]);
        // 2: pointer to 1
        types.extend([0, 2 << 24, 1]);
        // 3: anonymous union { x at 0, cred at 0 }, size 8
        types.extend([0, (5 << 24) | 2, 8, name("x"), 1, 0, name("cred"), 2, 0]);
        // 4: typedef u_t = 3
        types.extend([name("u_t"), 8 << 24, 3]);
        // 5: struct task { pad at 0, <anonymous u_t> at 64 bits }, size 16
        types.extend([name("task"), (4 << 24) | 2, 16, name("pad"), 1, 0, 0, 4, 64]);
        let type_bytes: Vec<u8> = types.iter().flat_map(|v| v.to_le_bytes()).collect();
        let mut out = vec![0x9f, 0xeb, 1, 0];
        for v in [24u32, 0, type_bytes.len() as u32, type_bytes.len() as u32, strings.len() as u32] {
            out.extend(v.to_le_bytes());
        }
        out.extend(type_bytes);
        out.extend(strings);
        out
    }

    #[test]
    fn finds_members() {
        let btf = KernelBtf::parse(sample()).unwrap();
        assert_eq!(btf.offset("task", "pad").unwrap(), 0);
        assert_eq!(btf.offset("task", "cred").unwrap(), 8);
        assert!(btf.offset("task", "nope").is_err());
        assert!(btf.offset("nope", "cred").is_err());
    }
}
