//! 版の扱い。パッケージの版 (epoch・ディストリの改訂番号つき) から上流の版を取り出し、数字の並びで比べる。

use std::cmp::Ordering;

/// パッケージの版 → 上流の版。`1:9.6p1-3ubuntu13.5` → `9.6p1`、`5:27.3.1-1~ubuntu.24.04~noble` → `27.3.1`、
/// `9.0p1-24.el9` → `9.0p1`、`27.5.1+dfsg4-2` → `27.5.1`
pub fn upstream(v: &str) -> String {
    let v = v.trim();
    let v = match v.split_once(':') {
        Some((e, rest)) if !e.is_empty() && e.chars().all(|c| c.is_ascii_digit()) => rest,
        _ => v,
    };
    let v = match v.rfind('-') {
        Some(i) if i > 0 => &v[..i],
        _ => v,
    };
    v.split(['+', '~']).next().unwrap_or(v).to_string()
}

/// 先頭の `数字(.数字)*` だけを数字の並びにする。`9.6p1` → [9, 6]、`1.24.0` → [1, 24, 0]、`16.4` → [16, 4]
pub fn nums(v: &str) -> Vec<u32> {
    let mut out = vec![];
    for part in v.trim().trim_start_matches(['v', 'V']).split('.') {
        let d: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if d.is_empty() {
            break;
        }
        out.push(d.parse().unwrap_or(u32::MAX));
        if d.len() != part.len() {
            break;
        }
    }
    out
}

/// 数字の並びで比べる。足りない桁は 0 とみなす (`9.0` == `9`)
pub fn cmp(a: &str, b: &str) -> Ordering {
    let (x, y) = (nums(a), nums(b));
    for i in 0..x.len().max(y.len()) {
        let o = x.get(i).unwrap_or(&0).cmp(y.get(i).unwrap_or(&0));
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

pub fn ge(a: &str, b: &str) -> bool {
    cmp(a, b) != Ordering::Less
}

pub fn lt(a: &str, b: &str) -> bool {
    cmp(a, b) == Ordering::Less
}

/// 版として読めるか (先頭が数字)
pub fn valid(v: &str) -> bool {
    !nums(v).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_versions() {
        assert_eq!(upstream("1:9.6p1-3ubuntu13.5"), "9.6p1");
        assert_eq!(upstream("5:27.3.1-1~ubuntu.24.04~noble"), "27.3.1");
        assert_eq!(upstream("9.0p1-24.el9"), "9.0p1");
        assert_eq!(upstream("27.5.1+dfsg4-2"), "27.5.1");
        assert_eq!(upstream("16.6-0ubuntu0.24.04.1"), "16.6");
        assert_eq!(upstream("1.7.24~ds1-1"), "1.7.24");
        assert_eq!(upstream("10.0"), "10.0");
    }

    #[test]
    fn compare() {
        assert_eq!(nums("9.6p1"), vec![9, 6]);
        assert_eq!(nums("v1.31.2"), vec![1, 31, 2]);
        assert!(lt("9.6p1", "9.8"));
        assert!(ge("10.0", "9.9"));
        assert!(ge("9.0", "9"));
        assert!(lt("1.24.0", "1.25.1"));
        assert!(ge("1.25.1", "1.25.1"));
        assert!(lt("8.0.40", "8.4"));
        assert!(ge("2.4.58", "2.4.3"));
        assert!(!valid("unknown"));
    }
}
