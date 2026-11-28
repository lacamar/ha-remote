#[test]
fn spec_tag_is_the_only_version() {
    assert_eq!(env!("CARGO_PKG_VERSION"), "0.0.0");
}
