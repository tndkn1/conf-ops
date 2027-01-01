# confops

[日本語](README.md) · [Security reports](SECURITY.md) · [Contributing](CONTRIBUTING.md)

confops evaluates server configuration files on Linux against versioned rules.
It reports insecure settings, and settings whose default, recommended value or
syntax changes when the package is upgraded. Settings you never wrote are
evaluated too, using the default of the installed version.
It covers OpenSSH, nginx, Apache httpd, PostgreSQL, MySQL, Docker Engine,
containerd and kubelet, and can send findings, reminders and resolution notices
to Slack. Messages, rules and the detailed documentation are in Japanese.

## Try it on a sample file

Use Rust 1.94.1 or later on Linux. Run the following as an ordinary user from
the repository root. It reads only the sample file and needs no credentials.

```sh
work=$(mktemp -d) || exit 1
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > "$work/sshd_config"
cat > "$work/config.yaml" <<EOF
data_dir: "$work/data"
secrets_file: ""
rules: {extra_dirs: []}
notify: {suppress_file: "", slack: {enabled: false}}
software:
  openssh: {files: ["$work/sshd_config"], version: "9.6p1"}
EOF
cargo run --locked -- -c "$work/config.yaml" check --only openssh --min-severity INFO
cargo run --locked -- -c "$work/config.yaml" preview openssh 10.0
```

## Data handling

confops reads configuration files and package metadata and does not modify them.
Slack messages include the host label, file paths, setting values, versions and
warnings. Fetching release notes is off by default. When enabled, confops
contacts the configured feeds and sends release note titles and excerpts, not
your host's settings, to the Claude API. Keep results, notifications and
credentials private.

## License

[Apache License 2.0](LICENSE)
