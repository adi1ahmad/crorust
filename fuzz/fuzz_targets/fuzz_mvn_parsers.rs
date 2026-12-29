#![no_main]

use crorust_mvn::model::pom::try_interpolate_properties;
use crorust_mvn::{
    parse_version_constraint, DependencyRequirement, GradleModuleMetadata, MavenLockfile,
    MavenMetadataDocument, ProjectObjectModel, SemverVersion,
};
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;
use std::str::FromStr;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(pom) = ProjectObjectModel::from_xml(s) {
            let _ = pom.dependencies();
        }
        if let Ok(meta) = GradleModuleMetadata::from_json(s) {
            let _ = meta.select_android_jvm_variant();
        }
        let _ = quick_xml::de::from_str::<MavenMetadataDocument>(s);
        let _ = toml::from_str::<MavenLockfile>(s);
        let mut props = HashMap::new();
        props.insert("a".to_owned(), "${b}".to_owned());
        props.insert("b".to_owned(), "1.0.0".to_owned());
        props.insert("project.version".to_owned(), "2.3.4".to_owned());
        let _ = try_interpolate_properties(s, &props);
        let _ = parse_version_constraint(s);
        let _ = SemverVersion::from_str(s);
        let _ = DependencyRequirement::from_str(s);
    }
});
