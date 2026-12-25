pub mod aapt_attr;
pub mod attribute_index;
pub mod config_qualifier;
pub(crate) mod framework_ids_gen;
pub mod ir;
pub mod nine_patch;
pub mod symbol_catalog;
pub mod table_compiler;
pub mod tree_ir;
pub mod values_parser;
pub mod xml_resource_compiler;

pub use aapt_attr::{clean_android_string, effective_style_parent, expand_macros};
pub use attribute_index::{
    lookup_framework_attribute, lookup_framework_color, lookup_framework_id,
    lookup_framework_resource,
};
pub use config_qualifier::{
    ProtoConfiguration, ResourceConfig, CONFIG_COLOR_MODE, CONFIG_DENSITY, CONFIG_KEYBOARD,
    CONFIG_KEYBOARD_HIDDEN, CONFIG_LAYOUTDIR, CONFIG_LOCALE, CONFIG_MCC, CONFIG_MNC,
    CONFIG_NAVIGATION, CONFIG_ORIENTATION, CONFIG_SCREEN_LAYOUT, CONFIG_SCREEN_ROUND,
    CONFIG_SCREEN_SIZE, CONFIG_SMALLEST_SCREEN_SIZE, CONFIG_TOUCHSCREEN, CONFIG_UI_MODE,
    CONFIG_VERSION,
};
pub use ir::{
    res_make_array, AttrDefIr, ResourceTableIr, ResourceValueIr, ATTR_FORMAT_ANY,
    ATTR_TYPE_MAP_KEY, PLURAL_FEW, PLURAL_MANY, PLURAL_ONE, PLURAL_OTHER, PLURAL_TWO, PLURAL_ZERO,
};
pub use nine_patch::crunch_nine_patch_png;
pub use symbol_catalog::{ResourceIdentifierReference, ResourceSymbols};
pub use table_compiler::{
    compile_mipmap_resources, compile_resources, compile_resources_with_framework,
    MipmapResourceRecord, ResourceCatalogEntry, ResourceCatalogTable,
};
pub use tree_ir::ResourceTreeIr;
pub use xml_resource_compiler::{
    axml_chunk_to_proto_xml, compile_xml_resource_for_aab, compile_xml_resource_for_apk,
    is_binary_axml, split_aapt_inline_attrs, SplitXmlResources, AAPT_RES_NAMESPACE,
};
