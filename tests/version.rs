#[test]
fn cargo_version_matches_spec_tag() {
    let spec = include_str!("../ha-remote.spec");
    let tag = spec
        .lines()
        .find_map(|line| line.strip_prefix("%global tag"))
        .map(str::trim);
    assert_eq!(tag, Some(env!("CARGO_PKG_VERSION")));
}
