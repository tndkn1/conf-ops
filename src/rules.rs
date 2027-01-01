//! 規則集。ソフトウェアの設定の鍵ごとに「版ごとの既定値」「危ない値」「非推奨・削除の版」を YAML で持ち、
//! 読んだ設定 (`Doc`) と入っている版・次の版の候補・前回の版から検出を作る。
//!
//! 検出の種類 (`code`):
//! - `insecure`            今の版で、実効値 (明示した値か、未設定ならその版の既定値) が危ない
//! - `deprecated`          今の版で非推奨の書き方をしている
//! - `removed`             今の版では削除された書き方をしている (無視されるか、起動に失敗する)
//! - `upcoming-deprecated` 次の版の候補で非推奨になる
//! - `upcoming-removed`    次の版の候補で削除される
//! - `upcoming-default`    未設定 (既定に頼っている) で、次の版の候補で既定値が変わる
//! - `upcoming-insecure`   次の版の候補で、実効値が危ないと判定されるようになる
//! - `default-changed`     前回の版からの更新で、既定に頼っている設定の既定値が変わった (更新のあと一定期間)
//! - `overridden`          書いた値が、同じ鍵の別の出現 (先に読まれる Include 先など) に上書きされて効いていない

use crate::parse::{Doc, Semantics, Setting};
use crate::version;
use anyhow::{Context, Result, anyhow, bail};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const SEVERITIES: &[&str] = &["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

pub fn sev_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(SEVERITIES.len())
}

/// 組み込みの規則 (rules/*.yaml)。足したらここにも足す
pub const BUILTIN: &[(&str, &str)] = &[
    ("openssh.yaml", include_str!("../rules/openssh.yaml")),
    ("nginx.yaml", include_str!("../rules/nginx.yaml")),
    ("apache.yaml", include_str!("../rules/apache.yaml")),
    ("postgresql.yaml", include_str!("../rules/postgresql.yaml")),
    ("mysql.yaml", include_str!("../rules/mysql.yaml")),
    ("docker.yaml", include_str!("../rules/docker.yaml")),
    ("containerd.yaml", include_str!("../rules/containerd.yaml")),
    ("kubelet.yaml", include_str!("../rules/kubelet.yaml")),
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub software: String,
    /// 設定の鍵 (大文字小文字は区別しない)。key_regex とどちらか一方
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_regex: Option<String>,
    /// この規則が見る出現を、値がこの正規表現に一致するものに絞る (`listen ... http2` など)
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub value_match: Option<String>,
    pub title: String,
    /// 規則を使う版の範囲 [since, until)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// 版ごとの既定値 (from の昇順)。未設定のとき、その版で最後に当たるものが既定
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defaults: Vec<DefaultAt>,
    /// 既定値が変わることの説明 (upcoming-default / default-changed に使う)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_change: Option<Note>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub insecure: Vec<Insecure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<Deprecation>,
    /// 同じ鍵を何度も書き、効かない出現の値が効いている値と違うときに知らせる (`overridden`)。
    /// 最初の値が効く (sshd) か最後の値が効く (postgresql.conf / my.cnf) 読み方の設定だけで見る
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overridden: Option<Note>,
    /// 他の鍵がある (値が一致する) ときだけ使う。全て満たすこと
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only_if: Vec<Cond>,
    /// 他の鍵がある (値が一致する) ときは使わない。どれか 1 つで外す
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unless: Vec<Cond>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DefaultAt {
    pub from: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Insecure {
    /// 実効値がこれに一致し (大文字小文字は区別しない)、
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// これに一致しないとき危ない
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_match: Option<String>,
    pub severity: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// 明示した値だけを見る (既定値の説明が値そのものでない規則)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub explicit_only: bool,
    /// この版から危ないと判定する
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    /// この版より前だけ危ないと判定する ([since, until))。版が分からないときは判定する
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Deprecation {
    /// 非推奨になった版 (なければ全ての版で非推奨)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    /// 削除された版
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    /// 非推奨のときの重大度 (既定 LOW)。削除された版では HIGH
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Note {
    #[serde(default = "medium")]
    pub severity: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

fn medium() -> String {
    "MEDIUM".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cond {
    pub key: String,
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
}

/// 正規表現を前もって作った規則
#[derive(Debug, Clone)]
pub struct Compiled {
    pub rule: Rule,
    /// どのファイルから読んだか
    pub source: String,
    key_re: Option<Regex>,
    val_re: Option<Regex>,
    insecure: Vec<(Option<Regex>, Option<Regex>)>,
    only_if: Vec<Option<Regex>>,
    unless: Vec<Option<Regex>>,
}

fn re(p: &str) -> Result<Regex> {
    RegexBuilder::new(p).case_insensitive(true).build().with_context(|| format!("正規表現が不正: {p:?}"))
}

fn opt_re(p: &Option<String>) -> Result<Option<Regex>> {
    p.as_deref().map(re).transpose()
}

fn check_version(field: &str, v: &Option<String>) -> Result<()> {
    if let Some(v) = v
        && !version::valid(v)
    {
        bail!("{field} の版が不正: {v:?}");
    }
    Ok(())
}

fn check_sev(s: &str) -> Result<()> {
    if !SEVERITIES.contains(&s) {
        bail!("重大度が不正: {s:?} (CRITICAL / HIGH / MEDIUM / LOW / INFO)");
    }
    Ok(())
}

impl Compiled {
    pub fn new(rule: Rule, source: &str) -> Result<Self> {
        let r = &rule;
        let ctx = || format!("規則 {} ({source})", r.id);
        (|| -> Result<()> {
            if r.id.trim().is_empty() || !r.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                bail!("id は英数字と - _ だけにする");
            }
            if crate::software::get(&r.software).is_none() {
                bail!("software が不明: {} (使えるもの: {})", r.software, crate::software::ids().join(", "));
            }
            if r.key.is_some() == r.key_regex.is_some() {
                bail!("key と key_regex のどちらか一方を書く");
            }
            check_version("since", &r.since)?;
            check_version("until", &r.until)?;
            let mut prev: Option<&str> = None;
            for d in &r.defaults {
                check_version("defaults.from", &Some(d.from.clone()))?;
                if let Some(p) = prev
                    && !version::lt(p, &d.from)
                {
                    bail!("defaults は from の昇順に書く ({p} の次に {})", d.from);
                }
                prev = Some(&d.from);
            }
            for i in &r.insecure {
                check_sev(&i.severity)?;
                check_version("insecure.since", &i.since)?;
                check_version("insecure.until", &i.until)?;
                if let (Some(a), Some(b)) = (&i.since, &i.until)
                    && !version::lt(a, b)
                {
                    bail!("insecure.since ({a}) は until ({b}) より前にする");
                }
                if i.pattern.is_none() && i.not_match.is_none() {
                    bail!("insecure には match か not_match を書く");
                }
            }
            if let Some(d) = &r.deprecated {
                check_version("deprecated.since", &d.since)?;
                check_version("deprecated.removed", &d.removed)?;
                if let Some(s) = &d.severity {
                    check_sev(s)?;
                }
                if let (Some(a), Some(b)) = (&d.since, &d.removed)
                    && !version::lt(a, b)
                {
                    bail!("deprecated.since ({a}) は removed ({b}) より前にする");
                }
            }
            if let Some(n) = &r.default_change {
                check_sev(&n.severity)?;
            }
            if let Some(n) = &r.overridden {
                check_sev(&n.severity)?;
            }
            if r.insecure.is_empty() && r.deprecated.is_none() && r.overridden.is_none() && r.defaults.len() < 2 {
                bail!("insecure・deprecated・overridden・版で変わる defaults のどれかが要る");
            }
            Ok(())
        })()
        .with_context(ctx)?;
        Ok(Compiled {
            key_re: opt_re(&r.key_regex).with_context(ctx)?,
            val_re: opt_re(&r.value_match).with_context(ctx)?,
            insecure: r
                .insecure
                .iter()
                .map(|i| Ok((opt_re(&i.pattern)?, opt_re(&i.not_match)?)))
                .collect::<Result<_>>()
                .with_context(ctx)?,
            only_if: r.only_if.iter().map(|c| opt_re(&c.pattern)).collect::<Result<_>>().with_context(ctx)?,
            unless: r.unless.iter().map(|c| opt_re(&c.pattern)).collect::<Result<_>>().with_context(ctx)?,
            source: source.into(),
            rule,
        })
    }

    pub fn key_matches(&self, k: &str) -> bool {
        match (&self.rule.key, &self.key_re) {
            (Some(x), _) => x.eq_ignore_ascii_case(k),
            (_, Some(r)) => r.is_match(k),
            _ => false,
        }
    }

    pub fn key_label(&self) -> String {
        self.rule.key.clone().or_else(|| self.rule.key_regex.clone()).unwrap_or_default()
    }

    fn val_ok(&self, s: &Setting) -> bool {
        self.val_re.as_ref().is_none_or(|r| r.is_match(&s.value))
    }

    fn applies(&self, v: Option<&str>) -> bool {
        let Some(v) = v else { return self.rule.since.is_none() && self.rule.until.is_none() };
        self.rule.since.as_deref().is_none_or(|s| version::ge(v, s))
            && self.rule.until.as_deref().is_none_or(|u| version::lt(v, u))
    }

    fn conds_ok(&self, doc: &Doc) -> bool {
        let hit = |c: &Cond, r: &Option<Regex>| {
            doc.settings
                .iter()
                .any(|s| s.key.eq_ignore_ascii_case(&c.key) && r.as_ref().is_none_or(|r| r.is_match(&s.value)))
        };
        self.rule.only_if.iter().zip(&self.only_if).all(|(c, r)| hit(c, r))
            && !self.rule.unless.iter().zip(&self.unless).any(|(c, r)| hit(c, r))
    }

    pub fn default_at(&self, v: &str) -> Option<&str> {
        self.rule.defaults.iter().rev().find(|d| version::ge(v, &d.from)).map(|d| d.value.as_str())
    }
}

pub fn parse_rules(text: &str, source: &str) -> Result<Vec<Compiled>> {
    let v: Vec<Rule> = serde_yaml::from_str(text).with_context(|| format!("規則のファイルを読めない: {source}"))?;
    v.into_iter().map(|r| Compiled::new(r, source)).collect()
}

/// 組み込みの規則と、extra_dirs の *.yaml / *.yml を読む。同じ id は後から読んだもの (自作) で置き換える。
/// disable (glob) に当たるものは外す
pub fn load(extra_dirs: &[String], disable: &[String]) -> Result<Vec<Compiled>> {
    let mut all: Vec<Compiled> = vec![];
    let mut add = |v: Vec<Compiled>| {
        for c in v {
            all.retain(|x| x.rule.id != c.rule.id);
            all.push(c);
        }
    };
    for (name, text) in BUILTIN {
        add(parse_rules(text, &format!("builtin:{name}"))?);
    }
    for d in extra_dirs {
        let Ok(rd) = std::fs::read_dir(d) else {
            log::debug!("規則のディレクトリがない: {d}");
            continue;
        };
        let mut files: Vec<_> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml"))
            .collect();
        files.sort();
        for f in files {
            let text = std::fs::read_to_string(&f).with_context(|| format!("{} を読めない", f.display()))?;
            add(parse_rules(&text, &f.display().to_string())?);
        }
    }
    all.retain(|c| !disable.iter().any(|p| crate::util::fnmatch(&c.rule.id, p)));
    let mut seen = HashSet::new();
    if let Some(d) = all.iter().find(|c| !seen.insert(c.rule.id.clone())) {
        return Err(anyhow!("規則の id が重複: {}", d.rule.id));
    }
    Ok(all)
}

// ------------------------------------------------------------------ 評価
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// software:設定ファイル
    pub instance: String,
    pub software: String,
    pub rule: String,
    pub code: String,
    pub severity: String,
    pub title: String,
    pub key: String,
    /// 実効値 (未設定なら既定値)
    pub value: String,
    /// 明示した値か (false: 未設定で既定値に頼っている)
    pub explicit: bool,
    /// ファイル:行。未設定なら 設定ファイル (未設定)
    pub location: String,
    pub detail: String,
    pub fix: String,
    /// 入っている版 (上流の版)
    pub version: String,
    /// 比べた版 (次の版の候補 / 前回の版)
    pub target: String,
    pub refs: Vec<String>,
}

impl Finding {
    /// 検出の同一性: 対象 + 規則 + 種類 + 場所 (版は含めない。候補が 10.0 → 10.1 に変わっても同じ検出)
    pub fn key(&self) -> String {
        format!("{}|{}|{}|{}", self.instance, self.rule, self.code, self.location)
    }

    pub fn upcoming(&self) -> bool {
        self.code.starts_with("upcoming-")
    }

    /// 版の変化の知らせ (次の更新で変わる・前回の更新で変わった)
    pub fn version_change(&self) -> bool {
        self.upcoming() || self.code == "default-changed"
    }
}

pub struct Ctx<'a> {
    pub doc: &'a Doc,
    /// 設定ファイル (ホスト上のパス)
    pub main: &'a str,
    pub instance: &'a str,
    /// 入っている版 (上流)。分からなければ None (明示した値だけを、版によらない判定で見る)
    pub version: Option<&'a str>,
    /// 次の版の候補 (上流)
    pub candidate: Option<&'a str>,
    /// 前回の版 (上流)。更新から changed_window の間だけ
    pub previous: Option<&'a str>,
}

struct Hit<'a> {
    idx: usize,
    key: String,
    value: String,
    explicit: bool,
    location: String,
    ins: &'a Insecure,
}

impl Compiled {
    fn insecure_hits(&self, ctx: &Ctx, v: Option<&str>) -> Vec<Hit<'_>> {
        let mut out = vec![];
        if !self.applies(v) {
            return out;
        }
        let present = !ctx.doc.occurrences(&|k| self.key_matches(k)).is_empty();
        let gate = |i: &Insecure| {
            let since = match (&i.since, v) {
                (None, _) => true,
                (Some(s), Some(v)) => version::ge(v, s),
                (Some(_), None) => false,
            };
            let until = match (&i.until, v) {
                (Some(u), Some(v)) => version::lt(v, u),
                _ => true,
            };
            since && until
        };
        let matches = |idx: usize, val: &str| {
            let (m, n) = &self.insecure[idx];
            m.as_ref().is_none_or(|r| r.is_match(val)) && n.as_ref().is_none_or(|r| !r.is_match(val))
        };
        if present {
            for s in ctx.doc.effective(&|k| self.key_matches(k)).into_iter().filter(|s| self.val_ok(s)) {
                for (idx, ins) in self.rule.insecure.iter().enumerate() {
                    if gate(ins) && matches(idx, &s.value) {
                        out.push(Hit {
                            idx,
                            key: s.key.clone(),
                            value: s.value.clone(),
                            explicit: true,
                            location: s.location(),
                            ins,
                        });
                    }
                }
            }
        } else if let Some(dv) = v.and_then(|v| self.default_at(v)) {
            for (idx, ins) in self.rule.insecure.iter().enumerate() {
                if !ins.explicit_only && gate(ins) && matches(idx, dv) {
                    out.push(Hit {
                        idx,
                        key: self.key_label(),
                        value: dv.into(),
                        explicit: false,
                        location: unset(ctx.main),
                        ins,
                    });
                }
            }
        }
        out
    }

    fn base(&self, ctx: &Ctx, code: &str, sev: &str) -> Finding {
        Finding {
            instance: ctx.instance.into(),
            software: self.rule.software.clone(),
            rule: self.rule.id.clone(),
            code: code.into(),
            severity: sev.into(),
            title: self.rule.title.clone(),
            key: self.key_label(),
            version: ctx.version.unwrap_or("").into(),
            refs: self.rule.refs.clone(),
            ..Default::default()
        }
    }

    pub fn eval(&self, ctx: &Ctx) -> Vec<Finding> {
        let mut out = vec![];
        if !self.conds_ok(ctx.doc) {
            return out;
        }
        let v = ctx.version;
        let r = &self.rule;
        let present = !ctx.doc.occurrences(&|k| self.key_matches(k)).is_empty();
        let implicit = |val: &str, ver: &str| format!("未設定 ({ver} の既定値 `{val}` に頼っている)");

        // 今の版で危ない値
        let now = self.insecure_hits(ctx, v);
        for h in &now {
            let mut f = self.base(ctx, "insecure", &h.ins.severity);
            f.key = h.key.clone();
            f.value = h.value.clone();
            f.explicit = h.explicit;
            f.location = h.location.clone();
            f.detail = if h.explicit {
                h.ins.detail.clone()
            } else {
                format!("{}。{}", implicit(&h.value, v.unwrap_or("")), h.ins.detail)
            };
            f.fix = h.ins.fix.clone().unwrap_or_default();
            out.push(f);
        }

        // 非推奨・削除
        if let (Some(d), Some(v)) = (&r.deprecated, v) {
            let since_ok = |x: &str| d.since.as_deref().is_none_or(|s| version::ge(x, s));
            let removed_ok = |x: &str| d.removed.as_deref().is_some_and(|s| version::ge(x, s));
            let repl = d.replacement.as_deref().map(|x| format!("代わりに `{x}`。")).unwrap_or_default();
            for s in ctx.doc.occurrences(&|k| self.key_matches(k)).into_iter().filter(|s| self.val_ok(s)) {
                let mk = |code: &str, sev: &str, detail: String, target: &str| {
                    let mut f = self.base(ctx, code, sev);
                    f.key = s.key.clone();
                    f.value = s.value.clone();
                    f.explicit = true;
                    f.location = s.location();
                    f.detail = format!("{}{repl}", sentence(&detail));
                    f.fix = d.fix.clone().unwrap_or_default();
                    f.target = target.into();
                    f
                };
                if removed_ok(v) {
                    let rv = d.removed.as_deref().unwrap_or("");
                    out.push(mk(
                        "removed",
                        "HIGH",
                        format!("{rv} で削除された (この版 {v} では使えない)。{}", d.detail),
                        "",
                    ));
                    continue;
                }
                let upcoming_removed = ctx.candidate.is_some_and(removed_ok);
                // 次の更新で削除されるなら、そちらを出す (今の版での非推奨は重ねて出さない)
                if since_ok(v) && !upcoming_removed {
                    let sv =
                        d.since.as_deref().map(|x| format!("{x} から非推奨。")).unwrap_or_else(|| "非推奨。".into());
                    out.push(mk("deprecated", d.severity.as_deref().unwrap_or("LOW"), format!("{sv}{}", d.detail), ""));
                }
                if let Some(c) = ctx.candidate {
                    if upcoming_removed {
                        let rv = d.removed.as_deref().unwrap_or("");
                        out.push(mk(
                            "upcoming-removed",
                            "MEDIUM",
                            format!("次の更新 ({v} → {c}) で削除される ({rv} から)。{}", d.detail),
                            c,
                        ));
                    } else if !since_ok(v) && since_ok(c) {
                        let sv = d.since.as_deref().unwrap_or("");
                        out.push(mk(
                            "upcoming-deprecated",
                            "LOW",
                            format!("次の更新 ({v} → {c}) で非推奨になる ({sv} から)。{}", d.detail),
                            c,
                        ));
                    }
                }
            }
        }

        // 上書きされて効いていない出現
        if let Some(n) = &r.overridden
            && ctx.doc.semantics != Semantics::All
        {
            let order =
                if ctx.doc.semantics == Semantics::FirstWins { "先に読まれた" } else { "後に読まれた" };
            let name = |k: &str| setting_name(&r.software, k, v);
            let mut seen = HashSet::new();
            for eff in ctx.doc.effective(&|k| self.key_matches(k)) {
                // 別名どうしは 1 つの設定。effective は書いた順なので、最初のものが効いている (別名があるのは sshd だけ)
                if !seen.insert(name(&eff.key)) {
                    continue;
                }
                if ctx.doc.multi.iter().any(|m| m.eq_ignore_ascii_case(&eff.key)) {
                    continue;
                }
                for s in ctx.doc.occurrences(&|k| name(k) == name(&eff.key)) {
                    if std::ptr::eq(s, eff) || same_value(&r.software, &s.key, &s.value, &eff.value) || !self.val_ok(s)
                    {
                        continue;
                    }
                    // 別名に上書きされているときは、どの鍵の値かも示す
                    let winner = if s.key.eq_ignore_ascii_case(&eff.key) {
                        eff.value.clone()
                    } else {
                        format!("{} {}", eff.key, eff.value)
                    };
                    let mut f = self.base(ctx, "overridden", &n.severity);
                    f.key = s.key.clone();
                    f.value = s.value.clone();
                    f.explicit = true;
                    f.location = s.location();
                    f.detail = format!(
                        "`{} {}` と書いているが、{order} {} の `{}` が効いている。{}",
                        s.key,
                        s.value,
                        eff.location(),
                        winner,
                        sentence(&n.detail)
                    );
                    f.fix = n.fix.clone().unwrap_or_default();
                    out.push(f);
                }
            }
        }

        // 既定値の変化 (未設定のときだけ)
        let note = r.default_change.as_ref();
        let change = |code: &str, from_v: &str, to_v: &str, a: &str, b: &str, lead: &str| {
            let mut f = self.base(ctx, code, note.map(|n| n.severity.as_str()).unwrap_or("MEDIUM"));
            f.value = b.into();
            f.location = unset(ctx.main);
            f.target = if code == "default-changed" { from_v.into() } else { to_v.into() };
            let verb = if code == "default-changed" { "変わった" } else { "変わる" };
            f.detail = format!(
                "{lead}: 未設定 (既定に頼っている) なので、既定値が `{a}` ({from_v}) → `{b}` ({to_v}) に{verb}。{}",
                sentence(note.map(|n| n.detail.as_str()).unwrap_or(""))
            );
            f.fix = note.and_then(|n| n.fix.clone()).unwrap_or_default();
            f
        };
        let mut default_upcoming = false;
        if !present && let Some(v) = v {
            if let Some(c) = ctx.candidate
                && self.applies(Some(c))
                && let (Some(a), Some(b)) = (self.default_at(v), self.default_at(c))
                && a != b
            {
                out.push(change("upcoming-default", v, c, a, b, &format!("次の更新 ({v} → {c}) で")));
                default_upcoming = true;
            }
            if let Some(p) = ctx.previous
                && version::lt(p, v)
                && self.applies(Some(v))
                && let (Some(a), Some(b)) = (self.default_at(p), self.default_at(v))
                && a != b
            {
                out.push(change("default-changed", p, v, a, b, &format!("前回の更新 ({p} → {v}) で")));
            }
        }

        // 次の版で危ないと判定されるようになるもの
        if let Some(c) = ctx.candidate {
            let seen: HashSet<(usize, String)> = now.iter().map(|h| (h.idx, h.location.clone())).collect();
            for h in self.insecure_hits(ctx, Some(c)) {
                if seen.contains(&(h.idx, h.location.clone())) || (!h.explicit && default_upcoming) {
                    continue;
                }
                let mut f = self.base(ctx, "upcoming-insecure", &h.ins.severity);
                f.key = h.key.clone();
                f.value = h.value.clone();
                f.explicit = h.explicit;
                f.location = h.location.clone();
                f.target = c.into();
                let vv = v.unwrap_or("?");
                f.detail = format!("次の更新 ({vv} → {c}) のあと: {}", h.ins.detail);
                f.fix = h.ins.fix.clone().unwrap_or_default();
                out.push(f);
            }
        }
        out
    }
}

/// 同じ設定を指す鍵に同じ名前を返す。ソフトウェアごとの別名があればそれを使い、なければ大文字小文字だけを問わない
fn setting_name(software: &str, key: &str, version: Option<&str>) -> String {
    match software {
        "openssh" => crate::parse::sshd::setting_name(key, version),
        _ => key.to_ascii_lowercase(),
    }
}

/// 同じ鍵の 2 つの値が同じ意味か。ソフトウェアごとの揃え方があればそれを使い、なければ大文字小文字だけを問わない
fn same_value(software: &str, key: &str, a: &str, b: &str) -> bool {
    match software {
        "openssh" => crate::parse::sshd::same_value(key, a, b),
        _ => a.trim().eq_ignore_ascii_case(b.trim()),
    }
}

/// 文の終わりに 。 を付ける
fn sentence(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() || s.ends_with(['。', '.']) { s.to_string() } else { format!("{s}。") }
}

pub fn unset(main: &str) -> String {
    format!("{main} (未設定)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{Doc, Semantics};

    fn rule(y: &str) -> Compiled {
        parse_rules(y, "test").unwrap().remove(0)
    }

    fn ctx<'a>(d: &'a Doc, v: Option<&'a str>, c: Option<&'a str>, p: Option<&'a str>) -> Ctx<'a> {
        Ctx {
            doc: d,
            main: "/etc/ssh/sshd_config",
            instance: "openssh:/etc/ssh/sshd_config",
            version: v,
            candidate: c,
            previous: p,
        }
    }

    const ROOT: &str = r#"
- id: T-ROOT
  software: openssh
  key: PermitRootLogin
  title: root
  defaults: [{from: "0", value: "yes"}, {from: "7.0", value: "prohibit-password"}]
  insecure: [{match: "^yes$", severity: HIGH, detail: "root でパスワード"}]
"#;

    #[test]
    fn insecure_explicit_and_default() {
        let r = rule(ROOT);
        let mut d = Doc::new(Semantics::FirstWins);
        let f = r.eval(&ctx(&d, Some("6.9"), None, None));
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].code.as_str(), f[0].explicit, f[0].value.as_str()), ("insecure", false, "yes"));
        assert!(f[0].location.ends_with("(未設定)"));
        assert!(r.eval(&ctx(&d, Some("9.6p1"), None, None)).is_empty());
        d.push("permitrootlogin", "Yes", "/etc/ssh/sshd_config", 3);
        let f = r.eval(&ctx(&d, Some("9.6p1"), None, None));
        assert_eq!((f[0].explicit, f[0].location.as_str()), (true, "/etc/ssh/sshd_config:3"));
        // 版が分からなくても明示した値は見る
        assert_eq!(r.eval(&ctx(&d, None, None, None)).len(), 1);
    }

    #[test]
    fn upcoming_and_changed_defaults() {
        let r = rule(ROOT);
        let d = Doc::new(Semantics::FirstWins);
        let f = r.eval(&ctx(&d, Some("6.9"), Some("7.4"), None));
        let codes: Vec<_> = f.iter().map(|x| x.code.as_str()).collect();
        assert_eq!(codes, vec!["insecure", "upcoming-default"]);
        assert!(f[1].detail.contains("`yes` (6.9) → `prohibit-password` (7.4)"), "{}", f[1].detail);
        let f = r.eval(&ctx(&d, Some("7.4"), None, Some("6.9")));
        assert_eq!(f.iter().map(|x| x.code.as_str()).collect::<Vec<_>>(), vec!["default-changed"]);
        assert_eq!(f[0].target, "6.9");
        // 明示していれば既定の変化は関係しない
        let mut d = Doc::new(Semantics::FirstWins);
        d.push("PermitRootLogin", "no", "/etc/ssh/sshd_config", 1);
        assert!(r.eval(&ctx(&d, Some("6.9"), Some("7.4"), Some("6.0"))).is_empty());
    }

    #[test]
    fn deprecation_lifecycle() {
        let r = rule(
            r#"
- id: T-SSL
  software: nginx
  key: ssl
  match: "^on$"
  title: ssl
  deprecated: {since: "1.15.0", removed: "1.25.1", replacement: "listen ... ssl", detail: "x"}
"#,
        );
        let mut d = Doc::new(Semantics::All);
        d.push("ssl", "on", "/etc/nginx/nginx.conf", 9);
        let codes = |d: &Doc, v: &str, c: Option<&str>| {
            r.eval(&Ctx { doc: d, main: "/n", instance: "i", version: Some(v), candidate: c, previous: None })
                .into_iter()
                .map(|f| (f.code, f.severity))
                .collect::<Vec<_>>()
        };
        let s = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(codes(&d, "1.14.0", Some("1.18.0")), vec![s("upcoming-deprecated", "LOW")]);
        assert_eq!(codes(&d, "1.18.0", Some("1.26.0")), vec![s("upcoming-removed", "MEDIUM")]);
        assert_eq!(codes(&d, "1.18.0", Some("1.20.0")), vec![s("deprecated", "LOW")]);
        assert_eq!(codes(&d, "1.26.0", None), vec![s("removed", "HIGH")]);
        d.settings[0].value = "off".into();
        assert!(codes(&d, "1.26.0", None).is_empty(), "値が match に当たらないものは見ない");
    }

    #[test]
    fn conditions_and_version_gates() {
        let r = rule(
            r#"
- id: T-KEX
  software: openssh
  key: KexAlgorithms
  title: kex
  insecure:
    - {not_match: "mlkem768x25519|sntrup761x25519", severity: LOW, detail: "耐量子なし", since: "9.0", explicit_only: true}
  only_if: [{key: UsePAM}]
"#,
        );
        let mut d = Doc::new(Semantics::FirstWins);
        d.push("KexAlgorithms", "curve25519-sha256", "/etc/ssh/sshd_config", 2);
        assert!(r.eval(&ctx(&d, Some("9.6"), None, None)).is_empty(), "only_if を満たさない");
        d.push("UsePAM", "yes", "/etc/ssh/sshd_config", 3);
        assert_eq!(r.eval(&ctx(&d, Some("9.6"), None, None)).len(), 1);
        let f = r.eval(&ctx(&d, Some("8.9"), Some("9.6"), None));
        assert_eq!(f.iter().map(|x| x.code.as_str()).collect::<Vec<_>>(), vec!["upcoming-insecure"]);
    }

    #[test]
    fn overridden_first_wins() {
        let r = rule(
            r#"
- id: T-OVR
  software: openssh
  key_regex: "^(PasswordAuthentication|PermitRootLogin)$"
  title: ovr
  overridden: {severity: HIGH, detail: "効いていない", fix: "直す"}
"#,
        );
        let mut d = Doc::new(Semantics::FirstWins);
        d.push("PasswordAuthentication", "yes", "/etc/ssh/sshd_config.d/50-cloud-init.conf", 1);
        d.push("PasswordAuthentication", "no", "/etc/ssh/sshd_config", 57);
        d.push("PermitRootLogin", "no", "/etc/ssh/sshd_config.d/10-a.conf", 1);
        d.push("permitrootlogin", "No", "/etc/ssh/sshd_config", 30);
        let f = r.eval(&ctx(&d, Some("9.6p1"), None, None));
        assert_eq!(f.len(), 1, "同じ値の重複は知らせない: {f:?}");
        assert_eq!((f[0].code.as_str(), f[0].severity.as_str()), ("overridden", "HIGH"));
        assert_eq!(f[0].location, "/etc/ssh/sshd_config:57");
        assert_eq!(f[0].value, "no");
        assert!(
            f[0].detail.contains("先に読まれた /etc/ssh/sshd_config.d/50-cloud-init.conf:1 の `yes`"),
            "{}",
            f[0].detail
        );
        // 全ての出現が効く読み方では見ない
        d.semantics = Semantics::All;
        assert!(r.eval(&ctx(&d, Some("9.6p1"), None, None)).is_empty());
        // 最後の値が効く読み方では、前の出現が効いていない
        d.semantics = Semantics::LastWins;
        let f = r.eval(&ctx(&d, Some("9.6p1"), None, None));
        assert_eq!(f[0].location, "/etc/ssh/sshd_config.d/50-cloud-init.conf:1");
        assert!(f[0].detail.contains("後に読まれた"));
    }

    #[test]
    fn overridden_by_alias() {
        let r = rule(
            r#"
- id: T-OVR
  software: openssh
  key_regex: "^(KbdInteractiveAuthentication|ChallengeResponseAuthentication)$"
  title: ovr
  overridden: {severity: HIGH, detail: "効いていない"}
"#,
        );
        let mut d = Doc::new(Semantics::FirstWins);
        d.push("ChallengeResponseAuthentication", "yes", "/etc/ssh/sshd_config.d/10-a.conf", 1);
        d.push("KbdInteractiveAuthentication", "no", "/etc/ssh/sshd_config", 5);
        d.push("ChallengeResponseAuthentication", "no", "/etc/ssh/sshd_config", 6);
        let f = r.eval(&ctx(&d, Some("9.9p1"), None, None));
        let at: Vec<&str> = f.iter().map(|x| x.location.as_str()).collect();
        assert_eq!(at, ["/etc/ssh/sshd_config:5", "/etc/ssh/sshd_config:6"], "1 行に 1 件: {f:?}");
        assert!(f[0].detail.contains("10-a.conf:1 の `ChallengeResponseAuthentication yes` が"), "{}", f[0].detail);
        assert!(f[1].detail.contains("10-a.conf:1 の `yes` が"), "{}", f[1].detail);
        let f = r.eval(&ctx(&d, Some("8.6p1"), None, None));
        assert_eq!(f.len(), 1, "8.7 より前は旧名どうしだけ: {f:?}");
        assert_eq!(f[0].location, "/etc/ssh/sshd_config:6");
    }

    #[test]
    fn insecure_until() {
        let r = rule(
            r#"
- id: T-LGT
  software: openssh
  key: LoginGraceTime
  title: lgt
  insecure:
    - {match: "^0$", severity: LOW, detail: "暫定対策", until: "9.8"}
    - {match: "^0$", severity: MEDIUM, detail: "修正済みなのに残っている", since: "9.8"}
"#,
        );
        let mut d = Doc::new(Semantics::FirstWins);
        d.push("LoginGraceTime", "0", "/etc/ssh/sshd_config", 5);
        let sev = |v: Option<&str>, c: Option<&str>| {
            r.eval(&ctx(&d, v, c, None)).into_iter().map(|f| (f.code, f.severity)).collect::<Vec<_>>()
        };
        let s = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(sev(Some("9.6p1"), None), vec![s("insecure", "LOW")]);
        assert_eq!(sev(Some("9.8p1"), None), vec![s("insecure", "MEDIUM")]);
        assert_eq!(sev(Some("9.6p1"), Some("10.0")), vec![s("insecure", "LOW"), s("upcoming-insecure", "MEDIUM")]);
        // 版が分からないときは until の側だけ (since は判定しない)
        assert_eq!(sev(None, None), vec![s("insecure", "LOW")]);
        assert!(parse_rules(
            "- {id: X, software: openssh, key: a, title: t, insecure: [{match: a, severity: LOW, detail: d, since: '2', until: '1'}]}",
            "t"
        )
        .is_err());
    }

    #[test]
    fn validation() {
        let bad = [
            "- {id: X, software: nope, key: a, title: t, insecure: [{match: a, severity: LOW, detail: d}]}",
            "- {id: X, software: openssh, title: t, insecure: [{match: a, severity: LOW, detail: d}]}",
            "- {id: X, software: openssh, key: a, title: t, insecure: [{match: '(', severity: LOW, detail: d}]}",
            "- {id: X, software: openssh, key: a, title: t, insecure: [{match: a, severity: BAD, detail: d}]}",
            "- {id: X, software: openssh, key: a, title: t, defaults: [{from: '2', value: a}, {from: '1', value: b}]}",
            "- {id: X, software: openssh, key: a, title: t}",
            "- {id: X, software: openssh, key: a, title: t, typo: 1, insecure: [{match: a, severity: LOW, detail: d}]}",
        ];
        for b in bad {
            assert!(parse_rules(b, "t").is_err(), "{b}");
        }
    }

    #[test]
    fn builtin_rules_load() {
        let all = load(&[], &[]).unwrap();
        assert!(all.len() >= 30, "{}", all.len());
        for c in &all {
            assert!(!c.rule.refs.is_empty(), "組み込みの規則には根拠 (refs) を書く: {}", c.rule.id);
        }
        let n = load(&[], &["OPENSSH-*".into()]).unwrap();
        assert!(n.iter().all(|c| c.rule.software != "openssh"));
    }
}
