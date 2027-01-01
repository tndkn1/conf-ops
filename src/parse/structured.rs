//! JSON (Docker の daemon.json)・TOML (containerd の config.toml)・YAML (kubelet の config.yaml)。
//! 入れ子を `.` でつないだ鍵にする (`authentication.anonymous.enabled`)。配列は JSON の文字列にする (`["tcp://0.0.0.0:2375"]`)。
//! 行番号は、鍵の最後の部分が最初に現れる行 (目安)

use super::{Doc, Kind, Semantics};
use crate::host::hpath;
use serde_json::Value;

pub fn parse(kind: Kind, main: &str) -> Doc {
    let mut d = Doc::new(Semantics::All);
    let Some(text) = d.read(&hpath(main)) else { return d };
    let v: Result<Value, String> = match kind {
        Kind::Json => serde_json::from_str(&text).map_err(|e| e.to_string()),
        Kind::Toml => toml::from_str::<toml::Value>(&text)
            .map_err(|e| e.to_string())
            .and_then(|t| serde_json::to_value(t).map_err(|e| e.to_string())),
        _ => serde_yaml::from_str::<serde_yaml::Value>(&text)
            .map_err(|e| e.to_string())
            .and_then(|y| serde_json::to_value(y).map_err(|e| e.to_string())),
    };
    match v {
        Ok(v) => {
            let mut out = vec![];
            flatten("", &v, &mut out);
            for (k, val) in out {
                let last = k.rsplit('.').next().unwrap_or(&k);
                let line = find_line(&text, last);
                d.push(&k, &val, main, line);
            }
        }
        Err(e) => {
            // 読めたが形式が誤っている。設定として使われていないかもしれないが、評価できないので記録する
            d.files.retain(|f| f != main);
            d.unreadable.push((main.into(), format!("形式の誤り: {e}")));
        }
    }
    d
}

pub fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let key = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                flatten(&key, x, out);
            }
        }
        Value::String(s) => out.push((prefix.into(), s.clone())),
        Value::Null => out.push((prefix.into(), String::new())),
        other => out.push((prefix.into(), other.to_string())),
    }
}

fn find_line(text: &str, key: &str) -> usize {
    let quoted = [format!("\"{key}\""), format!("'{key}'")];
    for (n, l) in text.lines().enumerate() {
        let t = l.trim_start();
        if quoted.iter().any(|q| t.contains(q.as_str()))
            || t.strip_prefix(key).is_some_and(|r| r.trim_start().starts_with(['=', ':']))
        {
            return n + 1;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        let t = tempfile::tempdir().unwrap();
        let j = t.path().join("daemon.json");
        std::fs::write(
            &j,
            "{\n  \"hosts\": [\"unix:///var/run/docker.sock\", \"tcp://0.0.0.0:2375\"],\n  \"icc\": false\n}\n",
        )
        .unwrap();
        let d = parse(Kind::Json, &j.display().to_string());
        let s: Vec<_> = d.settings.iter().map(|s| (s.key.as_str(), s.value.as_str(), s.line)).collect();
        assert!(s.contains(&("hosts", "[\"unix:///var/run/docker.sock\",\"tcp://0.0.0.0:2375\"]", 2)));
        assert!(s.contains(&("icc", "false", 3)));

        let tm = t.path().join("config.toml");
        std::fs::write(
            &tm,
            "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry.mirrors.\"docker.io\"]\n  endpoint = [\"https://m.example\"]\n",
        )
        .unwrap();
        let d = parse(Kind::Toml, &tm.display().to_string());
        let keys: Vec<_> = d.settings.iter().map(|s| (s.key.as_str(), s.line)).collect();
        assert!(
            keys.contains(&("plugins.io.containerd.grpc.v1.cri.registry.mirrors.docker.io.endpoint", 3)),
            "{keys:?}"
        );

        let y = t.path().join("config.yaml");
        std::fs::write(
            &y,
            "kind: KubeletConfiguration\nauthentication:\n  anonymous:\n    enabled: true\nreadOnlyPort: 10255\n",
        )
        .unwrap();
        let d = parse(Kind::Yaml, &y.display().to_string());
        let s: Vec<_> = d.settings.iter().map(|s| (s.key.as_str(), s.value.as_str(), s.line)).collect();
        assert!(s.contains(&("authentication.anonymous.enabled", "true", 4)));
        assert!(s.contains(&("readOnlyPort", "10255", 5)));

        std::fs::write(&j, "{ bad").unwrap();
        let d = parse(Kind::Json, &j.display().to_string());
        assert!(d.settings.is_empty() && d.files.is_empty() && d.unreadable.len() == 1);
    }
}
