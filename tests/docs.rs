//! 案内しているコマンドが、書いてあるとおりに動くこと

/// RHEL 系の sudo の secure_path には /usr/local/bin がなく、`sudo confops` は command not found になる
#[test]
fn sudo_examples_use_the_full_path() {
    for (name, text) in [("README.md", include_str!("../README.md")), ("install.sh", include_str!("../install.sh"))] {
        assert!(!text.contains("sudo confops"), "{name}: sudo /usr/local/bin/confops と書く");
        assert!(text.contains("sudo /usr/local/bin/confops check"), "{name}");
    }
}

/// リポジトリの外への相対リンクは、公開した先では開けない
#[test]
fn readme_links_stay_inside_the_repository() {
    for (name, text) in [("README.md", include_str!("../README.md")), ("README.en.md", include_str!("../README.en.md"))]
    {
        assert!(!text.contains("](../"), "{name}: 他のリポジトリは https の URL で書く");
    }
}
