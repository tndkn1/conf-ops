//! 対応するソフトウェアの一覧 (パッケージ名・設定ファイルの場所・読み方) と、入っている版・次の版の候補の検出

use crate::parse::Kind;
use crate::version;
use regex::Regex;

#[derive(Debug)]
pub struct Def {
    pub id: &'static str,
    pub name: &'static str,
    /// パッケージ名の正規表現 (dpkg / rpm)。複数が入っていれば版の大きいもの
    pub packages: &'static [&'static str],
    /// 設定ファイル (ホスト上のパスの glob)。一致したものそれぞれが 1 つの対象 (PostgreSQL のクラスタなど)
    pub files: &'static [&'static str],
    pub kind: Kind,
    /// 設定ファイルがなくてもよい (既定値で動く)。ないときは既定値だけで評価する
    pub optional_config: bool,
}

pub const CATALOG: &[Def] = &[
    Def {
        id: "openssh",
        name: "OpenSSH",
        packages: &["^openssh-server$"],
        files: &["/etc/ssh/sshd_config"],
        optional_config: false,
        kind: Kind::Sshd,
    },
    Def {
        id: "nginx",
        name: "nginx",
        packages: &["^nginx(-core|-full|-light|-extras|-mainline)?$"],
        files: &["/etc/nginx/nginx.conf"],
        optional_config: false,
        kind: Kind::Nginx,
    },
    Def {
        id: "apache",
        name: "Apache httpd",
        packages: &["^apache2$", "^httpd$"],
        files: &["/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"],
        optional_config: false,
        kind: Kind::Apache,
    },
    Def {
        id: "postgresql",
        name: "PostgreSQL",
        // Debian: postgresql-16 / RHEL: postgresql-server / PGDG: postgresql16-server
        packages: &["^postgresql-[0-9]+$", "^postgresql[0-9]*-server$"],
        files: &[
            "/etc/postgresql/*/main/postgresql.conf",
            "/var/lib/pgsql/data/postgresql.conf",
            "/var/lib/pgsql/*/data/postgresql.conf",
        ],
        optional_config: false,
        kind: Kind::Postgres,
    },
    Def {
        id: "mysql",
        name: "MySQL",
        // MariaDB は版と既定が別の系統なので対象外
        packages: &["^mysql-server(-core)?(-[0-9.]+)?$", "^mysql-community-server(-core)?$"],
        files: &["/etc/mysql/my.cnf", "/etc/my.cnf"],
        optional_config: false,
        kind: Kind::Mysql,
    },
    Def {
        id: "docker",
        name: "Docker Engine",
        packages: &["^docker-ce$", "^docker\\.io$", "^moby-engine$"],
        files: &["/etc/docker/daemon.json"],
        optional_config: true,
        kind: Kind::Json,
    },
    Def {
        id: "containerd",
        name: "containerd",
        packages: &["^containerd\\.io$", "^containerd$"],
        files: &["/etc/containerd/config.toml"],
        optional_config: true,
        kind: Kind::Toml,
    },
    Def {
        id: "kubelet",
        name: "kubelet",
        packages: &["^kubelet$"],
        files: &["/var/lib/kubelet/config.yaml"],
        optional_config: false,
        kind: Kind::Yaml,
    },
];

pub fn get(id: &str) -> Option<&'static Def> {
    CATALOG.iter().find(|d| d.id == id)
}

pub fn ids() -> Vec<&'static str> {
    CATALOG.iter().map(|d| d.id).collect()
}

/// 入っているパッケージ (名前, パッケージの版)。版の大きいもの。
/// hint (PostgreSQL の /etc/postgresql/16/main の 16 など) があれば、その主版のものを選ぶ
pub fn installed(def: &Def, pkgs: &[(String, String)], hint: Option<&str>) -> Option<(String, String)> {
    let res: Vec<Regex> = def.packages.iter().filter_map(|p| Regex::new(p).ok()).collect();
    let mut hits: Vec<&(String, String)> = pkgs.iter().filter(|(n, _)| res.iter().any(|r| r.is_match(n))).collect();
    if let Some(h) = hint {
        let same: Vec<_> = hits
            .iter()
            .copied()
            .filter(|(_, v)| version::nums(&version::upstream(v)).first() == version::nums(h).first())
            .collect();
        if !same.is_empty() {
            hits = same;
        }
    }
    hits.into_iter().max_by(|a, b| version::cmp(&version::upstream(&a.1), &version::upstream(&b.1))).cloned()
}

/// 設定ファイルのパスから主版の手がかり (/etc/postgresql/16/main/... → 16)
pub fn path_hint(path: &str) -> Option<String> {
    path.split('/').find(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())).map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn picks_packages() {
        let pkgs = p(&[
            ("openssh-server", "1:9.6p1-3ubuntu13.5"),
            ("openssh-client", "1:9.6p1-3ubuntu13.5"),
            ("postgresql-common", "257build1"),
            ("postgresql-14", "14.15-1.pgdg24.04+1"),
            ("postgresql-16", "16.6-0ubuntu0.24.04.1"),
            ("postgresql-16-pgvector", "0.6.0-1"),
            ("nginx", "1.24.0-2ubuntu7.1"),
        ]);
        let ssh = get("openssh").unwrap();
        assert_eq!(installed(ssh, &pkgs, None).unwrap().0, "openssh-server");
        let pg = get("postgresql").unwrap();
        assert_eq!(installed(pg, &pkgs, None).unwrap().0, "postgresql-16");
        assert_eq!(installed(pg, &pkgs, Some("14")).unwrap().0, "postgresql-14");
        assert_eq!(path_hint("/etc/postgresql/14/main/postgresql.conf").as_deref(), Some("14"));
        assert!(installed(get("docker").unwrap(), &pkgs, None).is_none());
    }
}
