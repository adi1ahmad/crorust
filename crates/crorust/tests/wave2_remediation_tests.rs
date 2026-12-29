use crorust::parse_toc_metadata_for_fuzz;

#[test]
fn test_sec12_xar_toc_rejects_invalid_base64_cert() {
    let xml = r#"<xar><toc><signature style="CMS"><KeyInfo><X509Data><X509Certificate>!!!not_base64!!!</X509Certificate></X509Data></KeyInfo></signature></toc></xar>"#;
    assert!(
        parse_toc_metadata_for_fuzz(xml).is_err(),
        "invalid base64 X509Certificate must fail closed"
    );
}
