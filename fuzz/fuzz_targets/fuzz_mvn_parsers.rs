#![no_main]

use crorust_mvn::{
    parse_version_constraint, DependencyRequirement, GradleModuleMetadata, ProjectObjectModel,
    SemverVersion,
};
use libfuzzer_sys::fuzz_target;
use std::str::FromStr;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(pom) = ProjectObjectModel::from_xml(s) {
            let _ = pom.dependencies();
        }
        if let Ok(meta) = GradleModuleMetadata::from_json(s) {
            let _ = meta.select_android_jvm_variant();
        }
        let _ = parse_version_constraint(s);
        let _ = SemverVersion::from_str(s);
        let _ = DependencyRequirement::from_str(s);
    }
});
